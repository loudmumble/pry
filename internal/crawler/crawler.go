// Package crawler implements a web spider/crawler for discovering
// links, forms, endpoints, and other resources by following a site's structure.
package crawler

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

// CrawlConfig configures crawler behaviour.
type CrawlConfig struct {
	Seeds            []string          // starting URLs
	MaxDepth         int               // max link-following depth (0 = unlimited)
	MaxPages         int               // max pages to crawl
	Concurrency      int               // parallel workers
	Timeout          time.Duration     // per-request timeout
	ScopePatterns    []string          // regex patterns for in-scope URLs
	ExcludePatterns  []string          // regex patterns to exclude
	UserAgent        string            // custom user-agent
	RespectRobotsTxt bool              // honour robots.txt
	FollowRedirects  bool              // follow HTTP redirects
	MaxRedirects     int               // max redirect hops
	Headers          map[string]string // custom headers per request
}

// CrawlResult holds data extracted from a single crawled page.
type CrawlResult struct {
	URL           string     `json:"url"`
	Depth         int        `json:"depth"`
	StatusCode    int        `json:"status_code"`
	ContentType   string     `json:"content_type"`
	Title         string     `json:"title"`
	Links         []string   `json:"links"`
	ExternalLinks []string   `json:"external_links"`
	Forms         []FormInfo `json:"forms"`
	Comments      []string   `json:"comments"`
	Scripts       []string   `json:"scripts"`
	Timestamp     time.Time  `json:"timestamp"`
	DurationMs    int64      `json:"duration_ms"`
	Error         string     `json:"error,omitempty"`
}

// FormInfo describes an HTML form element.
type FormInfo struct {
	Action string      `json:"action"`
	Method string      `json:"method"`
	Fields []FormField `json:"fields"`
}

// FormField describes a single form input/select/textarea field.
type FormField struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// CrawlGraph is the full result graph produced by a crawl.
type CrawlGraph struct {
	Nodes map[string]*CrawlResult `json:"nodes"`
	Edges map[string][]string     `json:"edges"` // URL → linked URLs
}

// queueItem is an internal work-queue entry.
type queueItem struct {
	url   string
	depth int
}

// Crawler is the web spider engine.
type Crawler struct {
	config      CrawlConfig
	client      *http.Client
	scope       []*regexp.Regexp
	excludes    []*regexp.Regexp
	visited     map[string]bool
	visitedMu   sync.Mutex
	graph       *CrawlGraph
	graphMu     sync.Mutex
	queue       chan queueItem
	pageCount   int
	pageCountMu sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	cancelMu    sync.Mutex
	robotsCache map[string]*robotsData
	robotsMu    sync.Mutex
}

// robotsData caches parsed robots.txt rules for a host.
type robotsData struct {
	disallow []string
	allow    []string
}

// New creates a new Crawler with the given configuration.
func New(config CrawlConfig) *Crawler {
	if config.Concurrency <= 0 {
		config.Concurrency = 5
	}
	if config.Timeout <= 0 {
		config.Timeout = 10 * time.Second
	}
	if config.UserAgent == "" {
		config.UserAgent = "pry-crawler/1.0"
	}
	if config.MaxRedirects <= 0 {
		config.MaxRedirects = 10
	}

	c := &Crawler{
		config:      config,
		visited:     make(map[string]bool),
		robotsCache: make(map[string]*robotsData),
		graph: &CrawlGraph{
			Nodes: make(map[string]*CrawlResult),
			Edges: make(map[string][]string),
		},
	}

	// Compile scope patterns
	for _, p := range config.ScopePatterns {
		if re, err := regexp.Compile(p); err == nil {
			c.scope = append(c.scope, re)
		}
	}
	for _, p := range config.ExcludePatterns {
		if re, err := regexp.Compile(p); err == nil {
			c.excludes = append(c.excludes, re)
		}
	}

	// Build HTTP client
	transport := &http.Transport{
		MaxIdleConns:        config.Concurrency * 2,
		MaxIdleConnsPerHost: config.Concurrency,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	c.client = &http.Client{
		Transport: transport,
		Timeout:   config.Timeout,
	}
	if !config.FollowRedirects {
		c.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		c.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= config.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", config.MaxRedirects)
			}
			return nil
		}
	}

	return c
}

// Start runs the crawler and returns the complete graph.
func (c *Crawler) Start(ctx context.Context) (*CrawlGraph, error) {
	return c.StartWithCallback(ctx, nil)
}

// StartWithCallback runs the crawler, calling cb for each result as it arrives.
func (c *Crawler) StartWithCallback(ctx context.Context, cb func(CrawlResult)) (*CrawlGraph, error) {
	ctx, cancel := context.WithCancel(ctx)
	c.ctx = ctx
	c.cancelMu.Lock()
	c.cancel = cancel
	c.cancelMu.Unlock()
	defer cancel()

	// Buffered queue — large enough to avoid blocking in most cases
	c.queue = make(chan queueItem, c.config.Concurrency*100)

	// WaitGroup tracks in-flight work: Add(1) before enqueue, Done() after processing.
	// This avoids the race where a worker receives an item but hasn't signalled yet.
	var itemWg sync.WaitGroup

	// Enqueue seeds
	for _, seed := range c.config.Seeds {
		norm := normalizeURL(seed)
		if norm == "" {
			continue
		}
		c.markVisited(norm)
		itemWg.Add(1)
		c.queue <- queueItem{url: norm, depth: 0}
	}

	// Close the queue channel once all work is done so workers exit.
	go func() {
		itemWg.Wait()
		close(c.queue)
	}()

	var workerWg sync.WaitGroup
	for i := 0; i < c.config.Concurrency; i++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case item, ok := <-c.queue:
					if !ok {
						return
					}

					result := c.crawlPage(ctx, item)

					// Skip pages that weren't actually fetched (e.g. max pages exceeded)
					if result.Error == "max pages reached" {
						itemWg.Done()
						continue
					}

					c.graphMu.Lock()
					c.graph.Nodes[result.URL] = &result
					c.graph.Edges[result.URL] = result.Links
					c.graphMu.Unlock()

					if cb != nil {
						cb(result)
					}

					for _, link := range result.Links {
						c.enqueueIfNew(link, item.depth+1, &itemWg)
					}
					for _, s := range result.Scripts {
						c.enqueueIfNew(s, item.depth+1, &itemWg)
					}
					for _, f := range result.Forms {
						if f.Action != "" {
							c.enqueueIfNew(f.Action, item.depth+1, &itemWg)
						}
					}

					itemWg.Done()
				}
			}
		}()
	}

	workerWg.Wait()
	return c.graph, nil
}

// Stop gracefully stops the crawler.
func (c *Crawler) Stop() {
	c.cancelMu.Lock()
	cancel := c.cancel
	c.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// markVisited returns true if the URL was already visited.
func (c *Crawler) markVisited(u string) bool {
	c.visitedMu.Lock()
	defer c.visitedMu.Unlock()
	if c.visited[u] {
		return true
	}
	c.visited[u] = true
	return false
}

// enqueueIfNew adds a URL to the queue if it hasn't been visited and is in scope.
// It calls wg.Add(1) before enqueuing so the WaitGroup tracks all pending work.
func (c *Crawler) enqueueIfNew(rawURL string, depth int, wg *sync.WaitGroup) {
	norm := normalizeURL(rawURL)
	if norm == "" {
		return
	}
	// Depth check
	if c.config.MaxDepth > 0 && depth > c.config.MaxDepth {
		return
	}
	// Scope check first — don't waste pageCount budget on out-of-scope URLs
	if !c.inScope(norm) {
		return
	}
	// Dedup
	if c.markVisited(norm) {
		return
	}
	// MaxPages check — only increment after scope and dedup pass
	if c.config.MaxPages > 0 {
		c.pageCountMu.Lock()
		if c.pageCount >= c.config.MaxPages {
			c.pageCountMu.Unlock()
			return
		}
		c.pageCount++
		c.pageCountMu.Unlock()
	}

	// Signal pending work before enqueuing to prevent premature completion.
	// Use a select with context to prevent deadlock when the channel buffer is full
	// and all workers are simultaneously trying to enqueue discovered links.
	wg.Add(1)
	select {
	case c.queue <- queueItem{url: norm, depth: depth}:
	case <-c.ctx.Done():
		wg.Done()
	}
}

// inScope checks if a URL matches scope/exclude patterns.
func (c *Crawler) inScope(u string) bool {
	// Exclude always wins
	for _, re := range c.excludes {
		if re.MatchString(u) {
			return false
		}
	}
	// If no scope patterns, everything is in scope
	if len(c.scope) == 0 {
		return true
	}
	for _, re := range c.scope {
		if re.MatchString(u) {
			return true
		}
	}
	return false
}

// crawlPage fetches a single URL and extracts all relevant data.
func (c *Crawler) crawlPage(ctx context.Context, item queueItem) CrawlResult {
	result := CrawlResult{
		URL:       item.url,
		Depth:     item.depth,
		Timestamp: time.Now(),
	}
	start := time.Now()

	// MaxPages already reserved in enqueue(); just verify we haven't exceeded
	if c.config.MaxPages > 0 {
		c.pageCountMu.Lock()
		over := c.pageCount > c.config.MaxPages
		c.pageCountMu.Unlock()
		if over {
			result.Error = "max pages reached"
			result.DurationMs = time.Since(start).Milliseconds()
			return result
		}
	}

	// robots.txt check
	if c.config.RespectRobotsTxt && c.isDisallowedByRobots(item.url) {
		result.Error = "disallowed by robots.txt"
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, item.url, nil)
	if err != nil {
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	req.Header.Set("User-Agent", c.config.UserAgent)
	for k, v := range c.config.Headers {
		req.Header.Set(k, v)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	result.ContentType = resp.Header.Get("Content-Type")

	// Only parse HTML content
	if !isHTMLContent(result.ContentType) {
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}

	// Parse HTML body — limit read to 10MB
	bodyReader := io.LimitReader(resp.Body, 10*1024*1024)
	baseURL, _ := url.Parse(item.url)
	links, externalLinks, forms, comments, scripts, pageTitle := parseHTML(bodyReader, baseURL)

	result.Title = pageTitle
	result.Links = links
	result.ExternalLinks = externalLinks
	result.Forms = forms
	result.Comments = comments
	result.Scripts = scripts
	result.DurationMs = time.Since(start).Milliseconds()
	return result
}

// isDisallowedByRobots checks robots.txt for the given URL.
func (c *Crawler) isDisallowedByRobots(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := parsed.Scheme + "://" + parsed.Host

	c.robotsMu.Lock()
	data, exists := c.robotsCache[host]
	c.robotsMu.Unlock()

	if !exists {
		data = c.fetchRobotsTxt(host)
		c.robotsMu.Lock()
		c.robotsCache[host] = data
		c.robotsMu.Unlock()
	}

	if data == nil {
		return false
	}

	path := parsed.Path
	if path == "" {
		path = "/"
	}

	// Check allow first (more specific)
	for _, a := range data.allow {
		if strings.HasPrefix(path, a) {
			return false
		}
	}
	for _, d := range data.disallow {
		if d == "/" {
			return true
		}
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// fetchRobotsTxt fetches and parses robots.txt for a host.
func (c *Crawler) fetchRobotsTxt(host string) *robotsData {
	robotsURL := host + "/robots.txt"
	req, err := http.NewRequest(http.MethodGet, robotsURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", c.config.UserAgent)

	resp, err := c.client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return nil
	}
	defer resp.Body.Close()

	data := &robotsData{}
	scanner := bufio.NewScanner(resp.Body)
	inUserAgent := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "user-agent:") {
			agent := strings.TrimSpace(line[len("user-agent:"):])
			inUserAgent = agent == "*" || strings.Contains(strings.ToLower(c.config.UserAgent), strings.ToLower(agent))
		} else if inUserAgent && strings.HasPrefix(lower, "disallow:") {
			path := strings.TrimSpace(line[len("disallow:"):])
			if path != "" {
				data.disallow = append(data.disallow, path)
			}
		} else if inUserAgent && strings.HasPrefix(lower, "allow:") {
			path := strings.TrimSpace(line[len("allow:"):])
			if path != "" {
				data.allow = append(data.allow, path)
			}
		}
	}
	return data
}

// parseHTML extracts links, forms, comments, and scripts from HTML content.
func parseHTML(r io.Reader, baseURL *url.URL) (links []string, externalLinks []string, forms []FormInfo, comments []string, scripts []string, title string) {
	tokenizer := html.NewTokenizer(r)
	seen := make(map[string]bool)
	var currentForm *FormInfo
	var inTitle bool

	for {
		tt := tokenizer.Next()
		switch tt {
		case html.ErrorToken:
			if currentForm != nil {
				forms = append(forms, *currentForm)
				currentForm = nil
			}
			return
		case html.TextToken:
			if inTitle && title == "" {
				title = strings.TrimSpace(tokenizer.Token().Data)
			}
		case html.CommentToken:
			text := strings.TrimSpace(tokenizer.Token().Data)
			if text != "" {
				comments = append(comments, text)
			}
		case html.EndTagToken:
			endTag := tokenizer.Token().Data
			if endTag == "title" {
				inTitle = false
			}
			if endTag == "form" && currentForm != nil {
				forms = append(forms, *currentForm)
				currentForm = nil
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			token := tokenizer.Token()
			tagName := token.Data

			switch tagName {
			case "title":
				inTitle = true
			case "a":
				if href := getAttr(token, "href"); href != "" {
					if resolved := resolveURL(href, baseURL); resolved != "" && !seen[resolved] {
						seen[resolved] = true
						parsedResolved, err := url.Parse(resolved)
						if err == nil && parsedResolved.Host != baseURL.Host {
							externalLinks = append(externalLinks, resolved)
						} else {
							links = append(links, resolved)
						}
					}
				}
			case "link":
				if href := getAttr(token, "href"); href != "" {
					if resolved := resolveURL(href, baseURL); resolved != "" && !seen[resolved] {
						seen[resolved] = true
						links = append(links, resolved)
					}
				}
			case "img", "iframe", "embed", "source", "video", "audio":
				if src := getAttr(token, "src"); src != "" {
					if resolved := resolveURL(src, baseURL); resolved != "" && !seen[resolved] {
						seen[resolved] = true
						links = append(links, resolved)
					}
				}
			case "script":
				if src := getAttr(token, "src"); src != "" {
					if resolved := resolveURL(src, baseURL); resolved != "" {
						scripts = append(scripts, resolved)
					}
				}
			case "form":
				// Flush previous unclosed form
				if currentForm != nil {
					forms = append(forms, *currentForm)
				}
				action := getAttr(token, "action")
				if action != "" {
					action = resolveURL(action, baseURL)
				} else {
					// default action is current page
					action = baseURL.String()
				}
				method := strings.ToUpper(getAttr(token, "method"))
				if method == "" {
					method = "GET"
				}
				currentForm = &FormInfo{
					Action: action,
					Method: method,
				}
			case "input", "select", "textarea":
				if currentForm != nil {
					field := FormField{
						Name:  getAttr(token, "name"),
						Type:  getAttr(token, "type"),
						Value: getAttr(token, "value"),
					}
					if field.Name != "" {
						currentForm.Fields = append(currentForm.Fields, field)
					}
				}
			}
		}
	}
}

// getAttr returns the value of a named attribute on an HTML token.
func getAttr(t html.Token, name string) string {
	for _, a := range t.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

// resolveURL resolves a potentially relative URL against a base URL.
// Returns empty string for non-HTTP(S) schemes and fragment-only refs.
func resolveURL(raw string, base *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Fragment-only references point to same page
	if strings.HasPrefix(raw, "#") {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "javascript:") ||
		strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "tel:") {
		return ""
	}

	ref, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	resolved := base.ResolveReference(ref)
	// Only keep http/https
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return ""
	}
	// Remove fragment
	resolved.Fragment = ""
	return resolved.String()
}

// normalizeURL normalises a URL for deduplication.
// Removes fragments, normalizes scheme, trims trailing slash inconsistencies.
func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// If no scheme, prepend https://
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	parsed.Fragment = ""

	// Lowercase host
	parsed.Host = strings.ToLower(parsed.Host)

	// Ensure path is at least "/"
	if parsed.Path == "" {
		parsed.Path = "/"
	}

	return parsed.String()
}

// isHTMLContent checks if a Content-Type header indicates HTML.
func isHTMLContent(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml")
}
