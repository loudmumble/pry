package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The DOM Editor renders a fetched page in a sandboxed frame with an opaque
// origin. Everything that page loads — the document, its stylesheets, scripts,
// images, fonts, frames, and the fetch/XHR calls its scripts make — is
// requested through Pry's proxy, so it is captured in history, subject to
// intercept and match/replace, and visible to the scanner like any other
// proxied traffic.
//
// The editor rewrites the page's URLs to the asset route below, which the
// application serves from its own asset server (not a network listener), and
// the frame's Content-Security-Policy only allows loads from that route, so a
// URL the rewrite missed is blocked rather than fetched around the proxy.

// DomPage is a page fetched for the DOM Editor.
type DomPage struct {
	HTML        string `json:"html"`
	URL         string `json:"url"` // after redirects
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	// AssetBase is the path prefix (on the application's own origin) that
	// the page's subresources are loaded through, e.g. "/__pry/dom/<token>/".
	AssetBase string `json:"asset_base"`
	// Modifications is how many DOM rule changes were applied (ApplyRules).
	Modifications int `json:"modifications"`
}

// DomFetchRequest is what the DOM Editor asks for: a page load, a link the
// user followed inside the editor, or a form the page submitted.
type DomFetchRequest struct {
	URL         string `json:"url"`
	Method      string `json:"method"`                  // default GET
	Body        string `json:"body"`                    // form submissions
	ContentType string `json:"content_type"`            // of Body
	ApplyRules  bool   `json:"apply_rules"`             // run the DOM rules over the HTML
	FromPageURL string `json:"from_page_url,omitempty"` // non-empty when triggered by an untrusted page
}

const (
	domFetchLimit  = 8 << 20
	domAssetLimit  = 32 << 20
	domBodyLimit   = 10 << 20
	domAssetPrefix = "/__pry/dom/"
	domMaxSessions = 16
)

// errNeedProxy is returned when the proxy is not running: the editor never
// falls back to fetching directly, so nothing it loads escapes history.
var errNeedProxy = fmt.Errorf("start the proxy first: the DOM Editor loads pages and their assets through it")

// domHTTPClient returns a client that sends everything through the running
// proxy, or errNeedProxy. When originPage is non-nil, every redirect target is
// validated with domTargetAllowed so an external page cannot bounce into
// localhost or private network addresses.
func (a *App) domHTTPClient(timeout time.Duration, originPage *url.URL) (*http.Client, error) {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil || !p.Running() {
		return nil, errNeedProxy
	}
	proxyURL := &url.URL{Scheme: "http", Host: proxyDialAddr(p.Addr(), p.Port())}
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		// The proxy re-signs TLS with Pry's own CA; the proxy itself
		// handles upstream verification according to its settings.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local MITM proxy
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to unsupported scheme %q", req.URL.Scheme)
			}
			if originPage != nil && !domTargetAllowed(originPage, req.URL, resolveHostIPs) {
				return fmt.Errorf("redirect to %s blocked (local or private address)", req.URL.Host)
			}
			return nil
		},
	}, nil
}

// DomFetchPage fetches a page for the DOM Editor through the proxy, applies
// the DOM rules when asked, and opens an asset session for its subresources.
func (a *App) DomFetchPage(r DomFetchRequest) (DomPage, error) {
	u, err := parseHTTPURL(r.URL)
	if err != nil {
		return DomPage{}, err
	}
	originPage := u
	if strings.TrimSpace(r.FromPageURL) != "" {
		fromURL, ferr := parseHTTPURL(r.FromPageURL)
		if ferr != nil {
			return DomPage{}, fmt.Errorf("invalid origin page URL: %w", ferr)
		}
		if !domTargetAllowed(fromURL, u, resolveHostIPs) {
			return DomPage{}, fmt.Errorf("navigation to %s blocked (local or private address)", u.Host)
		}
		originPage = fromURL
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodPost {
		return DomPage{}, fmt.Errorf("unsupported method %q", r.Method)
	}
	client, err := a.domHTTPClient(30*time.Second, originPage)
	if err != nil {
		return DomPage{}, err
	}
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		return DomPage{}, err
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	req.Header.Set("User-Agent", domUserAgent)
	if method == http.MethodPost {
		ct := r.ContentType
		if ct == "" {
			ct = "application/x-www-form-urlencoded"
		}
		req.Header.Set("Content-Type", ct)
	}
	resp, err := client.Do(req)
	if err != nil {
		return DomPage{}, fmt.Errorf("fetch %s: %w", u, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, domFetchLimit))
	if err != nil {
		return DomPage{}, fmt.Errorf("read %s: %w", u, err)
	}
	final := resp.Request.URL
	page := DomPage{
		HTML:        string(raw),
		URL:         final.String(),
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
	}
	if r.ApplyRules {
		res := a.DomApplyRules(page.HTML, page.URL)
		page.HTML = res.HTML
		page.Modifications = len(res.Modifications)
	}
	page.AssetBase = domAssetPrefix + domSessions.open(final) + "/"
	return page, nil
}

const domUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

func parseHTTPURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("enter an http:// or https:// URL")
	}
	return u, nil
}

// ── Asset sessions ───────────────────────────────────────────────────────────

// domSessionStore maps an unguessable token to the page it was issued for.
// Only the most recent few pages keep working, which is all the editor needs.
type domSessionStore struct {
	mu    sync.Mutex
	pages map[string]*url.URL
	order []string
}

var domSessions = &domSessionStore{pages: map[string]*url.URL{}}

func (s *domSessionStore) open(page *url.URL) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pages[tok] = page
	s.order = append(s.order, tok)
	for len(s.order) > domMaxSessions {
		delete(s.pages, s.order[0])
		s.order = s.order[1:]
	}
	return tok
}

func (s *domSessionStore) page(tok string) (*url.URL, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pages[tok]
	return p, ok
}

// ── Asset route ──────────────────────────────────────────────────────────────

// domAssetHandler serves /__pry/dom/<token>/fetch?u=<absolute URL> on the
// application's asset server by requesting the URL through the proxy. It is
// reachable only from inside the application's web view.
func (a *App) domAssetHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := domAssetToken(r.URL.Path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		// The frame has an opaque origin ("null"), so its fetch/XHR calls
		// are cross-origin to this route.
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Expose-Headers", "*")
		if r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
			if req := r.Header.Get("Access-Control-Request-Headers"); req != "" {
				h.Set("Access-Control-Allow-Headers", req)
			}
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		page, ok := domSessions.page(tok)
		if !ok {
			http.Error(w, "DOM Editor session expired; reload the page", http.StatusGone)
			return
		}
		target, err := parseHTTPURL(r.URL.Query().Get("u"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !domTargetAllowed(page, target, resolveHostIPs) {
			http.Error(w, "the page may not reach "+target.Host+" (local or private address)", http.StatusForbidden)
			return
		}
		client, err := a.domHTTPClient(60*time.Second, page)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		var body io.Reader
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			data, err := io.ReadAll(io.LimitReader(r.Body, domBodyLimit))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			body = bytes.NewReader(data)
		}
		out, err := http.NewRequest(r.Method, target.String(), body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		copyDomRequestHeaders(out.Header, r.Header)
		out.Header.Set("User-Agent", domUserAgent)
		out.Header.Set("Referer", page.String())
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			out.Header.Set("Origin", page.Scheme+"://"+page.Host)
		}
		resp, err := client.Do(out)
		if err != nil {
			http.Error(w, "fetch through proxy: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, domAssetLimit))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		ct := resp.Header.Get("Content-Type")
		if strings.Contains(strings.ToLower(ct), "text/css") {
			data = []byte(rewriteCSSURLs(string(data), resp.Request.URL, domAssetPrefix+tok+"/fetch?u="))
		}
		copyDomResponseHeaders(h, resp.Header)
		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = w.Write(data)
		}
	})
}

func domAssetToken(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, domAssetPrefix)
	if !ok {
		return "", false
	}
	tok, tail, ok := strings.Cut(rest, "/")
	if !ok || tail != "fetch" || len(tok) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(tok); err != nil {
		return "", false
	}
	return tok, true
}

// Headers the page's own requests may carry. Cookies are deliberately not
// forwarded (the frame has none); hop-by-hop and encoding headers are left to
// the HTTP client so compressed responses are decoded before CSS rewriting.
var domForwardRequestHeaders = map[string]bool{
	"Accept": true, "Accept-Language": true, "Content-Type": true,
	"Authorization": true, "Cache-Control": true, "Pragma": true,
	"If-None-Match": true, "If-Modified-Since": true, "Range": true,
}

var domDenyXHeaders = map[string]bool{
	"X-Forwarded-For":   true,
	"X-Forwarded-Host":  true,
	"X-Forwarded-Proto": true,
	"X-Real-Ip":         true,
	"X-Original-Url":    true,
	"X-Rewrite-Url":     true,
}

func copyDomRequestHeaders(dst, src http.Header) {
	for k, vs := range src {
		ck := http.CanonicalHeaderKey(k)
		if domForwardRequestHeaders[ck] || (strings.HasPrefix(ck, "X-") && !domDenyXHeaders[ck]) {
			for _, v := range vs {
				dst.Add(ck, v)
			}
		}
	}
}

// Response headers that would break the editor (framing and CSP — the
// frame's own CSP is what keeps loads on the proxy), leak into the app
// (cookies), or no longer match the body we send.
var domDropResponseHeaders = map[string]bool{
	"Set-Cookie": true, "Content-Security-Policy": true, "Content-Security-Policy-Report-Only": true,
	"X-Frame-Options": true, "Content-Length": true, "Content-Encoding": true,
	"Transfer-Encoding": true, "Connection": true, "Strict-Transport-Security": true,
	"Access-Control-Allow-Origin": true, "Access-Control-Allow-Credentials": true,
	"Access-Control-Expose-Headers": true, "Cross-Origin-Resource-Policy": true,
	"Cross-Origin-Embedder-Policy": true, "Cross-Origin-Opener-Policy": true,
}

func copyDomResponseHeaders(dst, src http.Header) {
	for k, vs := range src {
		if domDropResponseHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

var (
	_, cgnatNet, _ = net.ParseCIDR("100.64.0.0/10")
	_, nat64Net, _ = net.ParseCIDR("64:ff9b::/96")
)

func isInternalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if cgnatNet != nil && cgnatNet.Contains(ip) {
		return true
	}
	if nat64Net != nil && nat64Net.Contains(ip) {
		return true
	}
	return false
}

// domTargetAllowed stops a page from using the editor to read services on
// this machine or the local network, which its browser origin would not let
// it read. A page that is itself on such an address may reach them.
// Target hosts that fail to resolve are denied (fail-closed).
func domTargetAllowed(page, target *url.URL, resolve func(string) []net.IP) bool {
	if isInternalHost(page.Hostname(), resolve, false) {
		return true
	}
	return !isInternalHost(target.Hostname(), resolve, true)
}

func isInternalHost(host string, resolve func(string) []net.IP, failClosed bool) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	trimmed := strings.Trim(h, "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return isInternalIP(ip)
	}
	ips := resolve(h)
	if len(ips) == 0 {
		return failClosed
	}
	for _, ip := range ips {
		if isInternalIP(ip) {
			return true
		}
	}
	return false
}

func resolveHostIPs(host string) []net.IP {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	return ips
}

// ── CSS rewriting ────────────────────────────────────────────────────────────

var (
	cssURLRe    = regexp.MustCompile(`(?i)url\(\s*(?:"([^"]*)"|'([^']*)'|([^'")\s]*))\s*\)`)
	cssImportRe = regexp.MustCompile(`(?i)@import\s+(?:"([^"]*)"|'([^']*)')`)
)

// rewriteCSSURLs points url(...) and @import references in a stylesheet at
// the asset route, resolved against the stylesheet's own URL.
func rewriteCSSURLs(css string, base *url.URL, prefix string) string {
	conv := func(ref string) (string, bool) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.HasPrefix(ref, "#") || hasScheme(ref, "data:", "blob:") {
			return "", false
		}
		u, err := base.Parse(ref)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return "", false
		}
		return prefix + url.QueryEscape(u.String()), true
	}
	css = cssURLRe.ReplaceAllStringFunc(css, func(m string) string {
		g := cssURLRe.FindStringSubmatch(m)
		if v, ok := conv(g[1] + g[2] + g[3]); ok {
			return `url("` + v + `")`
		}
		return m
	})
	return cssImportRe.ReplaceAllStringFunc(css, func(m string) string {
		g := cssImportRe.FindStringSubmatch(m)
		if v, ok := conv(g[1] + g[2]); ok {
			return `@import "` + v + `"`
		}
		return m
	})
}

func hasScheme(ref string, schemes ...string) bool {
	l := strings.ToLower(ref)
	for _, s := range schemes {
		if strings.HasPrefix(l, s) {
			return true
		}
	}
	return false
}
