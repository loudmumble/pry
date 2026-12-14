package crawler

import (
	"context"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// HeadlessBrowserConfig configures a real headless Chromium SPA crawl routed
// through an optional proxy (such as Pry's local MITM proxy).
type HeadlessBrowserConfig struct {
	HeadlessCrawlConfig
	// ChromePath overrides Chromium auto-detection when non-empty.
	ChromePath string
	// ProxyURL routes all Chromium page and XHR/fetch traffic through the proxy
	// (e.g. "http://127.0.0.1:8080").
	ProxyURL string
	// WaitAfterLoad waits for SPA hydration / async XHR calls after load.
	// Defaults to 1s.
	WaitAfterLoad time.Duration
}

// CrawlHeadlessBrowser launches headless Chromium via go-rod to crawl SPAs,
// capturing DOM links, forms, and XHR/fetch/GraphQL network requests. If
// Chromium is unavailable on the system, it falls back gracefully to
// CrawlHeadless (HTTP + JS endpoint extraction).
func CrawlHeadlessBrowser(ctx context.Context, cfg HeadlessBrowserConfig) (*CrawlGraph, error) {
	chromePath := strings.TrimSpace(cfg.ChromePath)
	if chromePath == "" {
		if p, ok := launcher.LookPath(); ok {
			chromePath = p
		}
	}
	if chromePath == "" {
		return CrawlHeadless(ctx, cfg.HeadlessCrawlConfig)
	}

	if cfg.BrowserTimeout <= 0 {
		cfg.BrowserTimeout = 15 * time.Second
	}
	if cfg.WaitAfterLoad <= 0 {
		cfg.WaitAfterLoad = 1 * time.Second
	}
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = 50
	}
	if cfg.MaxDepth <= 0 {
		cfg.MaxDepth = 2
	}

	l := launcher.New().Bin(chromePath).Headless(true)
	if os.Getenv("PRY_CHROMIUM_NO_SANDBOX") == "1" {
		l = l.NoSandbox(true)
	}
	if cfg.ProxyURL != "" {
		l = l.Proxy(cfg.ProxyURL).Set("ignore-certificate-errors")
	}
	controlURL, err := l.Launch()
	if err != nil {
		return CrawlHeadless(ctx, cfg.HeadlessCrawlConfig)
	}
	defer l.Cleanup()

	browser := rod.New().ControlURL(controlURL)
	if err := browser.Connect(); err != nil {
		return CrawlHeadless(ctx, cfg.HeadlessCrawlConfig)
	}
	defer browser.Close()

	baseCrawler := New(cfg.CrawlConfig)
	graph := &CrawlGraph{
		Nodes: make(map[string]*CrawlResult),
		Edges: make(map[string][]string),
	}

	type item struct {
		url   string
		depth int
	}
	visited := make(map[string]bool)
	queue := make([]item, 0, len(cfg.Seeds))
	seedHosts := make(map[string]bool)
	for _, seed := range cfg.Seeds {
		u, uerr := url.Parse(strings.TrimSpace(seed))
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		queue = append(queue, item{url: u.String(), depth: 0})
		visited[u.String()] = true
		seedHosts[strings.ToLower(u.Host)] = true
	}
	// Like the static crawler, follow only the seeds' hosts, and within
	// them only what the scope and exclude patterns allow.
	allowed := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && seedHosts[strings.ToLower(u.Host)] && baseCrawler.inScope(raw)
	}

	for len(queue) > 0 && len(graph.Nodes) < cfg.MaxPages {
		select {
		case <-ctx.Done():
			return graph, ctx.Err()
		default:
		}

		cur := queue[0]
		queue = queue[1:]

		pageCtx, cancel := context.WithTimeout(ctx, cfg.BrowserTimeout)
		res, discovered := crawlSinglePageRod(pageCtx, browser, cur.url, cur.depth, cfg.WaitAfterLoad, allowed)
		cancel()

		graph.Nodes[cur.url] = res
		for _, nextURL := range discovered {
			graph.Edges[cur.url] = append(graph.Edges[cur.url], nextURL)
			if cur.depth+1 <= cfg.MaxDepth && !visited[nextURL] && len(graph.Nodes)+len(queue) < cfg.MaxPages {
				visited[nextURL] = true
				queue = append(queue, item{url: nextURL, depth: cur.depth + 1})
			}
		}
	}

	return graph, nil
}

func crawlSinglePageRod(
	ctx context.Context,
	browser *rod.Browser,
	targetURL string,
	depth int,
	waitAfterLoad time.Duration,
	inScope func(string) bool,
) (*CrawlResult, []string) {
	res := &CrawlResult{
		URL:   targetURL,
		Depth: depth,
	}

	page, err := browser.Page(proto.TargetCreateTarget{})
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	defer page.Close()
	page = page.Context(ctx)

	var netMu sync.Mutex
	seenDiscovered := make(map[string]bool)
	var discovered []string
	addURL := func(raw string) {
		u, uerr := url.Parse(strings.TrimSpace(raw))
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		norm := u.String()
		if inScope != nil && !inScope(norm) {
			return
		}
		netMu.Lock()
		if !seenDiscovered[norm] && norm != targetURL {
			seenDiscovered[norm] = true
			discovered = append(discovered, norm)
		}
		netMu.Unlock()
	}

	// Capture XHR / Fetch / GraphQL / document requests issued by SPA JS,
	// and the status of the page's own document response.
	status := 0
	go page.EachEvent(func(e *proto.NetworkRequestWillBeSent) {
		if e.Request != nil && e.Request.URL != "" {
			addURL(e.Request.URL)
		}
	}, func(e *proto.NetworkResponseReceived) {
		if e.Type == proto.NetworkResourceTypeDocument && e.Response != nil {
			netMu.Lock()
			if status == 0 {
				status = e.Response.Status
			}
			netMu.Unlock()
		}
	})()
	_ = proto.NetworkEnable{}.Call(page)

	if err := page.Navigate(targetURL); err != nil {
		res.Error = err.Error()
		return res, nil
	}
	_ = page.WaitLoad()

	select {
	case <-time.After(waitAfterLoad):
	case <-ctx.Done():
	}

	netMu.Lock()
	res.StatusCode = status
	netMu.Unlock()
	if titleVal, terr := page.Eval(`() => document.title || ""`); terr == nil {
		res.Title = titleVal.Value.Str()
	}

	// Extract rendered anchor links and form actions after JS execution.
	if linksVal, lerr := page.Eval(`() => Array.from(document.querySelectorAll('a[href], form[action]')).map(el => el.href || el.action).filter(Boolean)`); lerr == nil {
		for _, v := range linksVal.Value.Arr() {
			addURL(v.Str())
		}
	}

	// Forms as rendered, after scripts have run.
	if formsVal, ferr := page.Eval(`() => Array.from(document.forms).map(f => ({
		action: f.action, method: (f.getAttribute('method') || 'GET').toUpperCase(),
		fields: Array.from(f.elements).filter(e => e.name).map(e => ({name: e.name, type: e.type || '', value: e.value || ''}))
	}))`); ferr == nil {
		_ = formsVal.Value.Unmarshal(&res.Forms)
	}

	netMu.Lock()
	res.Links = append([]string(nil), discovered...)
	netMu.Unlock()
	return res, res.Links
}
