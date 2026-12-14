// Package crawler implements a web spider/crawler for discovering
// links, forms, endpoints, and other resources by following a site's structure.
package crawler

import (
	"bufio"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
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

	// Session management (7.4)
	Cookies   []*http.Cookie // initial cookies to set
	CookieJar http.CookieJar // cookie jar for session persistence

	// Rate limiting (7.5)
	RequestDelay         time.Duration // fixed delay between requests per worker
	MaxRequestsPerSecond float64       // max requests/sec (0 = unlimited)

	// Form submission (7.1)
	SubmitForms bool // populate and submit discovered forms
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

// maxVisitedSize is the upper bound on the visited set (7.8).
const maxVisitedSize = 1_000_000

// Crawler is the web spider engine.
type Crawler struct {
	config      CrawlConfig
	client      *http.Client
	scope       []*regexp.Regexp
	excludes    []*regexp.Regexp
	visited     map[string]bool
	visitedMu   sync.Mutex
	visitedFull bool // true once visited map hit maxVisitedSize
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

	// Rate limiting (7.5)
	rateTicker     *time.Ticker
	currentDelay   time.Duration
	currentDelayMu sync.Mutex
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
		config:       config,
		visited:      make(map[string]bool),
		robotsCache:  make(map[string]*robotsData),
		currentDelay: config.RequestDelay,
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

	// Session management (7.4): set up cookie jar
	jar := config.CookieJar
	if jar == nil && len(config.Cookies) > 0 {
		jar, _ = cookiejar.New(nil)
	}
	if jar != nil && len(config.Cookies) > 0 {
		// Group cookies by their domain and add to jar
		bySeed := make(map[string][]*http.Cookie)
		for _, seed := range config.Seeds {
			if u, err := url.Parse(seed); err == nil {
				key := u.Scheme + "://" + u.Host
				bySeed[key] = config.Cookies
			}
		}
		for rawURL, cookies := range bySeed {
			if u, err := url.Parse(rawURL); err == nil {
				jar.SetCookies(u, cookies)
			}
		}
	}

	// Rate limiting (7.5): set up rate ticker
	if config.MaxRequestsPerSecond > 0 {
		interval := time.Duration(float64(time.Second) / config.MaxRequestsPerSecond)
		c.rateTicker = time.NewTicker(interval)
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
		Jar:       jar,
	}
	if !config.FollowRedirects {
		c.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		// Redirect scope enforcement (7.7)
		c.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= config.MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", config.MaxRedirects)
			}
			if !c.inScope(req.URL.String()) {
				return fmt.Errorf("redirect to out-of-scope URL: %s", req.URL)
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

	// Clean up rate ticker on exit
	if c.rateTicker != nil {
		defer c.rateTicker.Stop()
	}

	// Buffered queue — large enough to avoid blocking in most cases
	c.queue = make(chan queueItem, c.config.Concurrency*100)

	// WaitGroup tracks in-flight work: Add(1) before enqueue, Done() after processing.
	// This avoids the race where a worker receives an item but hasn't signalled yet.
	var itemWg sync.WaitGroup
	// Hold one sentinel count until seeding completes so itemWg.Wait() cannot
	// fire before seeds are enqueued.
	itemWg.Add(1)

	var workerWg sync.WaitGroup
	for i := 0; i < c.config.Concurrency; i++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			for item := range c.queue {
				if ctx.Err() != nil {
					itemWg.Done()
					continue
				}

				// Rate limiting (7.5)
				c.applyRateLimit(ctx)
				if ctx.Err() != nil {
					itemWg.Done()
					continue
				}

				result := c.crawlPage(ctx, item)

				// Skip pages that weren't actually fetched (e.g. max pages exceeded)
				if result.Error == "max pages reached" || ctx.Err() != nil {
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

				// Form submission (7.1)
				if c.config.SubmitForms && ctx.Err() == nil {
					for _, f := range result.Forms {
						formURLs := c.submitForm(ctx, f, item.url)
						for _, fu := range formURLs {
							c.enqueueIfNew(fu, item.depth+1, &itemWg)
						}
					}
				}

				itemWg.Done()
			}
		}()
	}

	// Seed the initial URLs, then sitemap entries, now that workers are
	// actively draining c.queue. Seeds count toward MaxPages like any page.
	for _, seed := range c.config.Seeds {
		if ctx.Err() != nil {
			break
		}
		norm := normalizeURL(seed)
		if norm == "" {
			continue
		}
		c.markVisited(norm)
		if c.config.MaxPages > 0 {
			c.pageCountMu.Lock()
			c.pageCount++
			c.pageCountMu.Unlock()
		}
		itemWg.Add(1)
		c.queue <- queueItem{url: norm, depth: 0}
	}
	for _, seed := range c.config.Seeds {
		if ctx.Err() != nil {
			break
		}
		c.fetchSitemap(seed, &itemWg)
	}
	// Release sentinel count so itemWg can reach zero once all work completes.
	itemWg.Done()

	// Close the queue channel once all work is done (or drained on cancel) so workers exit.
	go func() {
		itemWg.Wait()
		close(c.queue)
	}()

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

// markVisited returns true if the URL was already visited or if
// the visited set has reached its upper bound (7.8).
func (c *Crawler) markVisited(u string) bool {
	c.visitedMu.Lock()
	defer c.visitedMu.Unlock()
	if c.visited[u] {
		return true
	}
	if len(c.visited) >= maxVisitedSize {
		if !c.visitedFull {
			c.visitedFull = true
			log.Printf("crawler: visited set reached %d entries, stopping new URL discovery", maxVisitedSize)
		}
		return true // treat as already visited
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

	// Rate limiting (7.5): handle HTTP 429 with Retry-After and delay doubling
	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter := resp.Header.Get("Retry-After")
		wait := c.getDelay() * 2
		if wait == 0 {
			wait = time.Second
		}
		if retryAfter != "" {
			if secs, err := strconv.Atoi(retryAfter); err == nil {
				wait = time.Duration(secs) * time.Second
			}
		}
		c.setDelay(wait)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			result.Error = ctx.Err().Error()
			result.DurationMs = time.Since(start).Milliseconds()
			return result
		}
		// Retry the request once
		resp.Body.Close()
		req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, item.url, nil)
		if req2 != nil {
			req2.Header.Set("User-Agent", c.config.UserAgent)
			for k, v := range c.config.Headers {
				req2.Header.Set(k, v)
			}
			resp, err = c.client.Do(req2)
			if err != nil {
				result.Error = err.Error()
				result.DurationMs = time.Since(start).Milliseconds()
				return result
			}
			defer resp.Body.Close()
		}
	}

	result.StatusCode = resp.StatusCode
	result.ContentType = resp.Header.Get("Content-Type")

	// Read body — limit to 10MB
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}

	// JS endpoint extraction (7.2)
	if isJSContent(result.ContentType) || strings.HasSuffix(strings.ToLower(item.url), ".js") {
		baseURL, _ := url.Parse(item.url)
		jsEndpoints := extractJSEndpoints(string(bodyBytes), baseURL)
		result.Links = append(result.Links, jsEndpoints...)
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}

	// Only parse HTML content
	if !isHTMLContent(result.ContentType) {
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}

	// Parse HTML body
	baseURL, _ := url.Parse(item.url)
	links, externalLinks, forms, comments, scripts, pageTitle := parseHTML(strings.NewReader(string(bodyBytes)), baseURL)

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

	// Check allow first (more specific) — supports wildcards (7.6)
	for _, a := range data.allow {
		if robotsPatternMatch(a, path) {
			return false
		}
	}
	for _, d := range data.disallow {
		if robotsPatternMatch(d, path) {
			return true
		}
	}
	return false
}

// fetchRobotsTxt fetches and parses robots.txt for a host.
// Uses a 5-second timeout to avoid blocking the crawl (7.9).
func (c *Crawler) fetchRobotsTxt(host string) *robotsData {
	robotsURL := host + "/robots.txt"
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, robotsURL, nil)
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

// isJSContent checks if a Content-Type header indicates JavaScript.
func isJSContent(ct string) bool {
	ct = strings.ToLower(ct)
	return strings.Contains(ct, "javascript") || strings.Contains(ct, "application/ecmascript")
}

// ---- 7.1: Form submission ----

// formFieldDefault returns an intelligent default value for a form field.
func formFieldDefault(f FormField) string {
	if f.Value != "" {
		return f.Value
	}
	switch strings.ToLower(f.Type) {
	case "email":
		return "test@test.com"
	case "password":
		return "test123"
	case "number":
		return "1"
	case "hidden":
		return f.Value // keep existing (already returned above if non-empty)
	default:
		// text, search, textarea, and everything else
		return "test"
	}
}

// submitForm constructs a request from a form and returns any discovered URLs.
func (c *Crawler) submitForm(ctx context.Context, form FormInfo, pageURL string) []string {
	if form.Action == "" {
		return nil
	}

	values := url.Values{}
	for _, f := range form.Fields {
		if f.Name == "" {
			continue
		}
		values.Set(f.Name, formFieldDefault(f))
	}

	method := strings.ToUpper(form.Method)
	if method == "" {
		method = "GET"
	}

	var req *http.Request
	var err error

	if method == "GET" {
		actionURL, parseErr := url.Parse(form.Action)
		if parseErr != nil {
			return nil
		}
		actionURL.RawQuery = values.Encode()
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, actionURL.String(), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, form.Action, strings.NewReader(values.Encode()))
		if req != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return nil
	}

	req.Header.Set("User-Agent", c.config.UserAgent)
	for k, v := range c.config.Headers {
		req.Header.Set(k, v)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// Collect the final URL after redirects
	var discovered []string
	finalURL := resp.Request.URL.String()
	if finalURL != form.Action && finalURL != pageURL {
		discovered = append(discovered, finalURL)
	}

	// If HTML response, extract links from it
	ct := resp.Header.Get("Content-Type")
	if isHTMLContent(ct) {
		bodyReader := io.LimitReader(resp.Body, 10*1024*1024)
		baseURL, _ := url.Parse(finalURL)
		links, _, _, _, _, _ := parseHTML(bodyReader, baseURL)
		discovered = append(discovered, links...)
	}

	return discovered
}

// ---- 7.2: JS endpoint extraction ----

// jsEndpointPatterns are compiled regexes for extracting URLs from JavaScript.
var jsEndpointPatterns = []*regexp.Regexp{
	// String literals containing paths
	regexp.MustCompile(`["'](/[a-zA-Z0-9_\-./]+)["']`),
	// fetch() calls
	regexp.MustCompile(`fetch\(\s*["']([^"']+)["']`),
	// axios calls
	regexp.MustCompile(`axios\.(?:get|post|put|patch|delete|request)\(\s*["']([^"']+)["']`),
	// XMLHttpRequest open
	regexp.MustCompile(`\.open\(\s*["'](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']\s*,\s*["']([^"']+)["']`),
	// React/Vue Router path definitions
	regexp.MustCompile(`path:\s*["'](/[^"']+)["']`),
	// Angular route definitions
	regexp.MustCompile(`(?:component|loadChildren|redirectTo).*?path:\s*["'](/[^"']+)["']`),
	// Programmatic navigation (React Router, Vue Router)
	regexp.MustCompile(`(?:navigate|push|replace)\(\s*["'](/[^"']+)["']`),
	// window.location assignments
	regexp.MustCompile(`window\.location(?:\.href)?\s*=\s*["']([^"']+)["']`),
	// API base URL definitions
	regexp.MustCompile(`(?:baseURL|apiUrl|API_URL|BASE_URL|API_BASE)\s*[:=]\s*["']([^"']+)["']`),
	// WebSocket URL patterns
	regexp.MustCompile(`new\s+WebSocket\(\s*["']([^"']+)["']`),
	// Template literals with API paths (captures the literal part)
	regexp.MustCompile("`(/api/[^`]+)`"),
	// href/src assignments in JS
	regexp.MustCompile(`\.(?:href|src|action)\s*=\s*["']([^"']+)["']`),
}

// extractJSEndpoints extracts URL patterns from JavaScript source code.
func extractJSEndpoints(body string, baseURL *url.URL) []string {
	seen := make(map[string]bool)
	var results []string

	for _, re := range jsEndpointPatterns {
		matches := re.FindAllStringSubmatch(body, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			raw := m[1]
			// Skip very short or single-char paths and common non-URL patterns
			if len(raw) < 2 || raw == "//" {
				continue
			}
			resolved := resolveURL(raw, baseURL)
			if resolved == "" {
				continue
			}
			if !seen[resolved] {
				seen[resolved] = true
				results = append(results, resolved)
			}
		}
	}

	return results
}

// ---- 7.3: Sitemap fetching ----

// sitemapURLSet is the XML structure for sitemap.xml.
type sitemapURLSet struct {
	XMLName xml.Name     `xml:"urlset"`
	URLs    []sitemapURL `xml:"url"`
}

type sitemapURL struct {
	Loc string `xml:"loc"`
}

// sitemapIndex is the XML structure for sitemap_index.xml.
type sitemapIndex struct {
	XMLName  xml.Name       `xml:"sitemapindex"`
	Sitemaps []sitemapEntry `xml:"sitemap"`
}

type sitemapEntry struct {
	Loc string `xml:"loc"`
}

// fetchSitemap tries to fetch and parse sitemap.xml and sitemap_index.xml
// from the base URL, enqueuing discovered URLs.
func (c *Crawler) fetchSitemap(seedURL string, wg *sync.WaitGroup) {
	parsed, err := url.Parse(seedURL)
	if err != nil {
		return
	}
	base := parsed.Scheme + "://" + parsed.Host

	sitemapURLs := []string{
		base + "/sitemap.xml",
		base + "/sitemap_index.xml",
	}

	for _, smURL := range sitemapURLs {
		c.parseSitemapURL(smURL, base, wg, 0)
	}
}

// parseSitemapURL fetches a single sitemap URL and enqueues its entries.
// depth prevents infinite recursion on sitemap indexes.
func (c *Crawler) parseSitemapURL(smURL string, base string, wg *sync.WaitGroup, depth int) {
	if depth > 2 {
		return
	}

	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, smURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", c.config.UserAgent)
	for k, v := range c.config.Headers {
		req.Header.Set(k, v)
	}

	resp, err := c.client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return
	}

	// Try as sitemap index first
	var idx sitemapIndex
	if xml.Unmarshal(bodyBytes, &idx) == nil && len(idx.Sitemaps) > 0 {
		for _, entry := range idx.Sitemaps {
			if entry.Loc != "" {
				c.parseSitemapURL(entry.Loc, base, wg, depth+1)
			}
		}
		return
	}

	// Try as regular urlset
	var urlset sitemapURLSet
	if xml.Unmarshal(bodyBytes, &urlset) == nil {
		for _, u := range urlset.URLs {
			norm := normalizeURL(u.Loc)
			if norm != "" {
				c.enqueueIfNew(norm, 0, wg)
			}
		}
	}
}

// ---- 7.5: Rate limiting ----

// applyRateLimit enforces the configured rate limit / request delay.
func (c *Crawler) applyRateLimit(ctx context.Context) {
	delay := c.getDelay()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return
		}
	}
	if c.rateTicker != nil {
		select {
		case <-c.rateTicker.C:
		case <-ctx.Done():
			return
		}
	}
}

func (c *Crawler) getDelay() time.Duration {
	c.currentDelayMu.Lock()
	defer c.currentDelayMu.Unlock()
	return c.currentDelay
}

func (c *Crawler) setDelay(d time.Duration) {
	c.currentDelayMu.Lock()
	defer c.currentDelayMu.Unlock()
	c.currentDelay = d
}

// ---- 7.6: robots.txt wildcard matching ----

// robotsPatternMatch converts a robots.txt pattern (with * and $) to a regex
// and tests it against the given path.
func robotsPatternMatch(pattern, path string) bool {
	if pattern == "" {
		return false
	}

	// Build regex from robots.txt pattern:
	// Split on *, quote each segment, rejoin with .*
	hasEndAnchor := strings.HasSuffix(pattern, "$")
	pat := pattern
	if hasEndAnchor {
		pat = pat[:len(pat)-1]
	}

	parts := strings.Split(pat, "*")
	var regexParts []string
	for _, p := range parts {
		regexParts = append(regexParts, regexp.QuoteMeta(p))
	}
	expr := "^" + strings.Join(regexParts, ".*")
	if hasEndAnchor {
		expr += "$"
	}

	re, err := regexp.Compile(expr)
	if err != nil {
		// Fallback to prefix match
		return strings.HasPrefix(path, pattern)
	}
	return re.MatchString(path)
}
