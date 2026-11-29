package crawler

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// HeadlessCrawlConfig extends CrawlConfig with settings for enhanced JS-aware crawling.
// Instead of launching a headless browser, this uses the existing HTTP crawler
// with enhanced JavaScript endpoint extraction: fetching external <script> sources,
// parsing inline scripts, and detecting SPA router patterns.
type HeadlessCrawlConfig struct {
	CrawlConfig                  // embed the regular config
	BrowserTimeout time.Duration // timeout for JS file fetches (default 10s)
	WaitForIdle    time.Duration // reserved for future headless browser support
}

// spaRoutePatterns detect framework-specific route definitions in JS source.
var spaRoutePatterns = []*regexp.Regexp{
	// React Router / Vue Router path definitions
	regexp.MustCompile(`path:\s*["'](/[^"']+)["']`),
	// Angular route definitions
	regexp.MustCompile(`component.*?path:\s*["'](/[^"']+)["']`),
	// Programmatic navigation: navigate("/foo"), push("/foo"), replace("/foo")
	regexp.MustCompile(`(?:navigate|push|replace)\(\s*["'](/[^"']+)["']\s*\)`),
	// window.location assignment
	regexp.MustCompile(`window\.location(?:\.href)?\s*=\s*["']([^"']+)["']`),
	// Generic .get() / .post() on HTTP clients (axios, superagent, etc.)
	regexp.MustCompile(`\.get\(\s*["']((?:/|https?://)[^"']+)["']\s*\)`),
	regexp.MustCompile(`\.post\(\s*["']((?:/|https?://)[^"']+)["']\s*\)`),
	regexp.MustCompile(`\.put\(\s*["']((?:/|https?://)[^"']+)["']\s*\)`),
	regexp.MustCompile(`\.delete\(\s*["']((?:/|https?://)[^"']+)["']\s*\)`),
	regexp.MustCompile(`\.patch\(\s*["']((?:/|https?://)[^"']+)["']\s*\)`),
	// WebSocket URLs
	regexp.MustCompile(`new\s+WebSocket\(\s*["'](wss?://[^"']+)["']\s*\)`),
	// API base URL assignments
	regexp.MustCompile(`(?:baseURL|apiUrl|API_URL|api_base|BASE_URL)\s*[:=]\s*["']((?:/|https?://)[^"']+)["']`),
	// Template literal API paths: `/${path}`
	regexp.MustCompile("`(/[^`]+)`"),
}

// CrawlHeadless runs an enhanced JS-aware crawl. It uses the standard HTTP crawler
// but adds a post-processing step: for each discovered HTML page, all <script src>
// URLs are fetched and analyzed for SPA routes and API endpoints. Discovered URLs
// are fed back into the crawl.
func CrawlHeadless(ctx context.Context, config HeadlessCrawlConfig) (*CrawlGraph, error) {
	if config.BrowserTimeout <= 0 {
		config.BrowserTimeout = 10 * time.Second
	}

	c := New(config.CrawlConfig)

	// Track which script URLs we've already fetched and analyzed, plus discovered JS routes
	var scriptsMu sync.Mutex
	scriptsSeen := make(map[string]bool)
	discoveredByParent := make(map[string][]string)

	// Use callback to intercept results and fetch external scripts
	graph, err := c.StartWithCallback(ctx, func(result CrawlResult) {
		if result.Error != "" {
			return
		}

		baseURL, parseErr := url.Parse(result.URL)
		if parseErr != nil {
			return
		}

		// Process external script sources
		for _, scriptSrc := range result.Scripts {
			scriptsMu.Lock()
			if scriptsSeen[scriptSrc] {
				scriptsMu.Unlock()
				continue
			}
			scriptsSeen[scriptSrc] = true
			scriptsMu.Unlock()

			// Fetch and analyze JS file
			jsURLs := fetchAndExtractJS(ctx, c.client, scriptSrc, baseURL, config.BrowserTimeout)
			var inScopeURLs []string
			for _, discovered := range jsURLs {
				if c.inScope(discovered) {
					inScopeURLs = append(inScopeURLs, discovered)
				}
			}
			if len(inScopeURLs) > 0 {
				scriptsMu.Lock()
				discoveredByParent[result.URL] = append(discoveredByParent[result.URL], inScopeURLs...)
				scriptsMu.Unlock()
			}
		}
	})

	if graph != nil {
		if graph.Nodes == nil {
			graph.Nodes = make(map[string]*CrawlResult)
		}
		if graph.Edges == nil {
			graph.Edges = make(map[string][]string)
		}
		for parent, urls := range discoveredByParent {
			for _, u := range urls {
				if _, exists := graph.Nodes[u]; !exists {
					graph.Nodes[u] = &CrawlResult{URL: u}
				}
				graph.Edges[parent] = append(graph.Edges[parent], u)
			}
		}
	}

	return graph, err
}

// extractSPARoutes extracts SPA framework routes and API endpoints from JavaScript source code.
// This supplements the base extractJSEndpoints with framework-specific patterns.
func extractSPARoutes(jsSource string, baseURL *url.URL) []string {
	seen := make(map[string]bool)
	var results []string

	for _, re := range spaRoutePatterns {
		matches := re.FindAllStringSubmatch(jsSource, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			raw := m[1]
			if len(raw) < 2 {
				continue
			}
			// Skip template literal expressions that are clearly not URLs
			if strings.Contains(raw, "${") {
				// Try to extract the static prefix before the template variable
				if idx := strings.Index(raw, "${"); idx > 1 {
					raw = raw[:idx]
				} else {
					continue
				}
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

// fetchAndExtractJS fetches a JavaScript file and extracts all endpoint URLs
// using both the base JS patterns and SPA route patterns.
func fetchAndExtractJS(ctx context.Context, client *http.Client, jsURL string, baseURL *url.URL, timeout time.Duration) []string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", jsURL, nil)
	if err != nil {
		return nil
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	// Limit JS file read to 5MB
	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return nil
	}

	jsSource := string(body)
	jsBase, _ := url.Parse(jsURL)
	if jsBase == nil {
		jsBase = baseURL
	}

	// Combine results from base extraction and SPA route extraction
	seen := make(map[string]bool)
	var results []string

	for _, u := range extractJSEndpoints(jsSource, jsBase) {
		if !seen[u] {
			seen[u] = true
			results = append(results, u)
		}
	}
	for _, u := range extractSPARoutes(jsSource, jsBase) {
		if !seen[u] {
			seen[u] = true
			results = append(results, u)
		}
	}

	return results
}
