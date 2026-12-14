// Package proxy implements an HTTP/HTTPS intercepting proxy.
package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/loudmumble/pry/internal/config"
	"github.com/loudmumble/pry/internal/scanner"
	"golang.org/x/net/http2"
	"golang.org/x/net/proxy"
)

// requestPath returns the full request path including query string.
// net/url.URL.Path omits query parameters, but the HTTP request line
// must include them (e.g. "GET /login?user=admin HTTP/1.1").
func requestPath(u *url.URL) string {
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

// Pre-compiled regexes for response modifications (avoid hot-path compilation).
var (
	reMaxLength    = regexp.MustCompile(`(?i)\s*maxlength=["']?\d+["']?`)
	reOnSubmit     = regexp.MustCompile(`(?i)\s*onsubmit=["'][^"']*["']`)
	reScriptTag    = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	reObjectTag    = regexp.MustCompile(`(?is)<(object|embed|applet)[^>]*>.*?</(object|embed|applet)>`)
	reHiddenType   = regexp.MustCompile(`(?i)(\s)type\s*=\s*(?:"hidden"|'hidden'|hidden\b)`)
	reSecureAttr   = regexp.MustCompile(`(?i);\s*secure\s*(;|$)`)
	reDisabledAttr = regexp.MustCompile(`(?i)\s+disabled(?:="[^"]*")?`)
)

// RequestEntry stores a captured HTTP request/response pair.
type RequestEntry struct {
	ID              string              `json:"id"`
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	Host            string              `json:"host"`
	Path            string              `json:"path"`
	Protocol        string              `json:"protocol"`
	RequestHeaders  map[string][]string `json:"request_headers"`
	RequestBody     []byte              `json:"request_body"`
	ResponseStatus  int                 `json:"response_status"`
	ResponseHeaders map[string][]string `json:"response_headers"`
	ResponseBody    []byte              `json:"response_body"`
	DurationMs      int64               `json:"duration_ms"`
	Timestamp       time.Time           `json:"timestamp"`
	IsIntercepted   bool                `json:"is_intercepted"`
	WasModified     bool                `json:"was_modified"`
	Highlight       string              `json:"highlight,omitempty"`
	Comment         string              `json:"comment,omitempty"`
}

// InterceptAction represents what to do with an intercepted request or response.
type InterceptAction int

const (
	ActionForward InterceptAction = iota
	ActionDrop
)

// InterceptDecision is sent by the intercept handler to decide on a request.
type InterceptDecision struct {
	Action       InterceptAction
	ModifiedReq  *http.Request
	ModifiedBody []byte
}

// ResponseInterceptDecision is sent by the response intercept handler.
type ResponseInterceptDecision struct {
	Action          InterceptAction
	ModifiedStatus  int
	ModifiedHeaders map[string][]string
	ModifiedBody    []byte
}

// InterceptHandler is called when a request is intercepted.
type InterceptHandler func(entry *RequestEntry) InterceptDecision

// ResponseInterceptHandler is called when a response is intercepted before delivery to client.
type ResponseInterceptHandler func(entry *RequestEntry) ResponseInterceptDecision
type HistoryHandler func(entry *RequestEntry)
type FindingsHandler func(findings []scanner.Finding, source string)
type DomRulesHandler func(url string, body []byte) []byte

// RequestModHandler is called before a request is forwarded to the target
// server.  It receives the RequestEntry and may mutate it in place (e.g.
// headers, body).  Return true if any modification was made.
type RequestModHandler func(entry *RequestEntry) bool

// ResponseModHandler is called after a response is received from the target
// server but before it is forwarded to the client.  It may mutate the entry's
// response headers and body in place.  Return true if any modification was made.
type ResponseModHandler func(entry *RequestEntry) bool

// Proxy is an HTTP/HTTPS intercepting proxy server.
type Proxy struct {
	mu                   sync.RWMutex
	addr                 string
	port                 int
	listener             net.Listener
	running              bool
	stopping             bool // true while Stop() is draining connections — blocks concurrent Start()
	interceptEnabled     bool
	interceptReqFilters  []InterceptFilter         // when non-empty, only matching requests are intercepted
	interceptRespFilters []ResponseInterceptFilter // when non-empty, only matching responses are intercepted
	scopeEnforced        bool
	history              []*RequestEntry
	historyMu            sync.RWMutex
	requestCount         int64
	interceptHandler     InterceptHandler
	historyHandler       HistoryHandler
	findingsHandler      FindingsHandler
	upstreamProxy        string
	upstreamProxyType    string // "http", "socks4", "socks5" — default "http"
	tlsConfig            *tls.Config
	logger               *log.Logger
	ca                   *CA
	scope                *Scope
	interceptor          *Interceptor
	historyDB            *HistoryDB
	matchReplace         *MatchReplaceEngine
	passiveScan          bool
	autoFuzz             bool
	upstreamCAs          *x509.CertPool
	http2Enabled         bool

	// TLS pass-through: hosts matching these patterns skip MITM (blind tunnel instead).
	tlsPassthrough []*regexp.Regexp

	// Configurable timeouts and connection pool settings.
	dialTimeout         time.Duration
	maxIdleConns        int
	maxIdleConnsPerHost int
	idleConnTimeout     time.Duration
	dnsServer           string         // custom DNS resolver (host[:port]); empty = system resolver
	cookieJar           http.CookieJar // optional shared cookie jar (Burp-style)
	cookieJarEnabled    bool
	sessionHook         SessionHook // optional session-handling wrapper around upstream round trips

	// Header stripping: remove specified headers from proxied requests/responses.
	stripRequestHeaders  []string
	stripResponseHeaders []string

	// Client certificate for mTLS to upstream targets.
	clientCert          *tls.Certificate
	hostClientCerts     map[string]tls.Certificate
	hostClientCertRules map[string]ClientCertRule

	// Network fidelity: invisible proxy mode and in-app hostname overrides.
	invisibleMode bool
	hostOverrides map[string]string

	// Response modifications applied automatically to HTML responses.
	responseMods ResponseModifications

	domRulesHandler    DomRulesHandler
	requestModHandler  RequestModHandler  // extension request modifiers (see api.go RequestModifierFunc)
	responseModHandler ResponseModHandler // extension response modifiers

	responseInterceptEnabled bool
	responseInterceptHandler ResponseInterceptHandler

	wsInterceptEnabled bool
	wsInterceptHandler WSInterceptHandler
	wsFrames           []*WSFrame
	wsFramesMu         sync.RWMutex

	upstreamTLSVerify bool // when true, verify upstream server TLS certs (default: skip verification)

	cachedTransport *http.Transport
	transportMu     sync.RWMutex

	passiveScanner     *scanner.Scanner
	passiveScannerOnce sync.Once

	autoFuzzSem    chan struct{}
	autoFuzzCtx    context.Context
	autoFuzzCancel context.CancelFunc

	// connWg tracks active connections for graceful shutdown.
	connWg sync.WaitGroup
}

// ResponseModifications controls automatic HTML response transformations.
type ResponseModifications struct {
	UnhideHiddenFields bool `json:"unhide_hidden_fields"`
	// HighlightUnhiddenFields outlines fields revealed by UnhideHiddenFields so
	// they stand out on the page. It has no effect on its own.
	HighlightUnhiddenFields bool `json:"highlight_unhidden_fields"`
	EnableDisabledFields    bool `json:"enable_disabled_fields"`
	RemoveMaxLength         bool `json:"remove_maxlength"`
	RemoveFormValidation    bool `json:"remove_form_validation"`
	RemoveAllJavascript     bool `json:"remove_all_javascript"`
	RemoveObjectTags        bool `json:"remove_object_tags"`
	ConvertHTTPSToHTTP      bool `json:"convert_https_to_http"`
	RemoveSecureCookie      bool `json:"remove_secure_cookie_flag"`
}

// New creates a new proxy instance.
func New(opts ...Option) *Proxy {
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{
		addr:           config.DefaultProxyAddr,
		port:           config.DefaultProxyPort,
		logger:         log.Default(),
		http2Enabled:   true,
		autoFuzzSem:    make(chan struct{}, config.MaxAutoFuzzConcurrency),
		autoFuzzCtx:    ctx,
		autoFuzzCancel: cancel,
	}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Option configures the proxy.
type Option func(*Proxy)

// WithAddr sets the listen address.
func WithAddr(addr string) Option {
	return func(p *Proxy) { p.addr = addr }
}

// WithPort sets the listen port.
func WithPort(port int) Option {
	return func(p *Proxy) { p.port = port }
}

// WithLogger sets a custom logger.
func WithLogger(l *log.Logger) Option {
	return func(p *Proxy) { p.logger = l }
}

// WithUpstreamProxy sets an upstream proxy URL.
func WithUpstreamProxy(proxyURL string) Option {
	return func(p *Proxy) { p.upstreamProxy = proxyURL }
}

// WithCA sets a CA for TLS MITM interception.
func WithCA(ca *CA) Option {
	return func(p *Proxy) { p.ca = ca }
}

// WithScope sets a scope filter for URL matching.
func WithScope(scope *Scope) Option {
	return func(p *Proxy) { p.scope = scope }
}

// WithInterceptor sets an interactive interceptor.
func WithInterceptor(i *Interceptor) Option {
	return func(p *Proxy) { p.interceptor = i }
}

// WithHistoryDB sets a persistent SQLite history store.
func WithHistoryDB(db *HistoryDB) Option {
	return func(p *Proxy) { p.historyDB = db }
}

// WithMatchReplace sets a match/replace engine.
func WithMatchReplace(mr *MatchReplaceEngine) Option {
	return func(p *Proxy) { p.matchReplace = mr }
}

// WithPassiveScan enables automatic passive scanning of proxied responses.
func WithPassiveScan(enabled bool) Option {
	return func(p *Proxy) { p.passiveScan = enabled }
}

// WithAutoFuzz enables automatic fuzzing of POST/PUT/PATCH requests.
func WithAutoFuzz(enabled bool) Option {
	return func(p *Proxy) { p.autoFuzz = enabled }
}

// WithUpstreamCAs sets additional trusted CA certificates for upstream connections.
func WithUpstreamCAs(pool *x509.CertPool) Option {
	return func(p *Proxy) { p.upstreamCAs = pool }
}

// WithDomRules sets a DOM rules handler for modifying HTML responses.
func WithDomRules(h DomRulesHandler) Option {
	return func(p *Proxy) { p.domRulesHandler = h }
}

// WithHTTP2 enables or disables HTTP/2 ALPN negotiation in MITM mode.
func WithHTTP2(enabled bool) Option {
	return func(p *Proxy) { p.http2Enabled = enabled }
}

// SetHTTP2 turns HTTP/2 ALPN negotiation on or off at runtime. Connections
// that are already open keep the protocol they negotiated.
func (p *Proxy) SetHTTP2(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.http2Enabled = enabled
}

func (p *Proxy) http2On() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.http2Enabled
}

// WithUpstreamProxyType sets the upstream proxy type: "http" (default), "socks4", or "socks5".
func WithUpstreamProxyType(proxyType string) Option {
	return func(p *Proxy) { p.upstreamProxyType = strings.ToLower(proxyType) }
}

// WithTLSPassthrough adds host patterns that bypass MITM interception (blind tunnel).
// Patterns are compiled as regular expressions. Non-compiling patterns are skipped.
func WithTLSPassthrough(patterns []string) Option {
	return func(p *Proxy) {
		for _, pat := range patterns {
			re, err := regexp.Compile(pat)
			if err == nil {
				p.tlsPassthrough = append(p.tlsPassthrough, re)
			}
		}
	}
}

// WithDialTimeout sets the timeout for dialing upstream connections (default: 10s).
func WithDialTimeout(d time.Duration) Option {
	return func(p *Proxy) { p.dialTimeout = d }
}

// WithMaxIdleConns sets the maximum idle connections for the transport pool.
func WithMaxIdleConns(n int) Option {
	return func(p *Proxy) { p.maxIdleConns = n }
}

// WithMaxIdleConnsPerHost sets the per-host idle connection limit.
func WithMaxIdleConnsPerHost(n int) Option {
	return func(p *Proxy) { p.maxIdleConnsPerHost = n }
}

// WithDNSServer routes upstream name resolution through the given DNS server
// (host or host:port). Empty uses the system resolver.
func WithDNSServer(server string) Option {
	return func(p *Proxy) { p.dnsServer = normalizeDNSServer(server) }
}

// SessionHook wraps an upstream round trip to apply session-handling rules
// (refresh authentication via a macro, retry on session failure). doRequest
// performs the actual round trip and may be called more than once.
type SessionHook func(req *http.Request, doRequest func(*http.Request) (*http.Response, error)) (*http.Response, error)

// SetSessionHook installs (or clears, with nil) the session-handling hook.
func (p *Proxy) SetSessionHook(h SessionHook) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sessionHook = h
}

// roundTripWithSession performs an upstream round trip, routing it through the
// session-handling hook when one is installed. With no hook it is a plain
// RoundTrip, so default behavior is unchanged.
func (p *Proxy) roundTripWithSession(rt http.RoundTripper, req *http.Request) (*http.Response, error) {
	p.mu.RLock()
	hook := p.sessionHook
	p.mu.RUnlock()
	if hook == nil {
		return rt.RoundTrip(req)
	}
	return hook(req, rt.RoundTrip)
}

// SetCookieJarEnabled toggles the proxy's shared cookie jar. When enabled, the
// proxy harvests Set-Cookie headers from responses and injects stored cookies
// into outgoing requests that do not already carry a Cookie header (so browser
// traffic, which manages its own cookies, is left untouched). Default: disabled.
func (p *Proxy) SetCookieJarEnabled(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cookieJarEnabled = enabled
	if enabled && p.cookieJar == nil {
		// cookiejar.New never returns an error with a nil options arg.
		p.cookieJar, _ = cookiejar.New(nil)
	}
}

// applyJarToRequest adds stored cookies to a request that lacks a Cookie header.
// It is a no-op unless the cookie jar is enabled.
func (p *Proxy) applyJarToRequest(req *http.Request) {
	p.mu.RLock()
	enabled := p.cookieJarEnabled
	jar := p.cookieJar
	p.mu.RUnlock()
	if !enabled || jar == nil || req == nil || req.URL == nil {
		return
	}
	if req.Header.Get("Cookie") != "" {
		return // never override cookies the client already supplied
	}
	cookies := jar.Cookies(req.URL)
	if len(cookies) == 0 {
		return
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	req.Header.Set("Cookie", strings.Join(parts, "; "))
}

// harvestCookies stores a response's Set-Cookie values in the jar. No-op unless
// the cookie jar is enabled.
func (p *Proxy) harvestCookies(u *url.URL, resp *http.Response) {
	p.mu.RLock()
	enabled := p.cookieJarEnabled
	jar := p.cookieJar
	p.mu.RUnlock()
	if !enabled || jar == nil || resp == nil || u == nil {
		return
	}
	if cs := resp.Cookies(); len(cs) > 0 {
		jar.SetCookies(u, cs)
	}
}

// SetDNSServer updates the custom DNS resolver at runtime and resets the
// transport so subsequent connections use it. Empty restores the system resolver.
func (p *Proxy) SetDNSServer(server string) {
	p.mu.Lock()
	p.dnsServer = normalizeDNSServer(server)
	p.mu.Unlock()
	p.resetTransport()
}

// normalizeDNSServer appends the default DNS port (53) when none is given.
func normalizeDNSServer(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, "53")
	}
	return server
}

// dialerWithResolver returns a net.Dialer that resolves names via the configured
// custom DNS server, falling back to a plain dialer when none is set.
func (p *Proxy) dialerWithResolver() *net.Dialer {
	d := &net.Dialer{Timeout: p.getDialTimeout()}
	p.mu.RLock()
	dnsServer := p.dnsServer
	p.mu.RUnlock()
	if dnsServer == "" {
		return d
	}
	d.Resolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			rd := net.Dialer{Timeout: 5 * time.Second}
			// DNS over UDP; net falls back to TCP automatically for truncated replies.
			return rd.DialContext(ctx, "udp", dnsServer)
		},
	}
	return d
}

// WithIdleConnTimeout sets how long idle connections stay in the pool.
func WithIdleConnTimeout(d time.Duration) Option {
	return func(p *Proxy) { p.idleConnTimeout = d }
}

// WithStripRequestHeaders sets headers to remove from outgoing requests.
func WithStripRequestHeaders(headers []string) Option {
	return func(p *Proxy) { p.stripRequestHeaders = headers }
}

// WithStripResponseHeaders sets headers to remove from incoming responses.
func WithStripResponseHeaders(headers []string) Option {
	return func(p *Proxy) { p.stripResponseHeaders = headers }
}

// WithClientCert sets a client certificate for mTLS connections to upstream targets.
func WithClientCert(cert *tls.Certificate) Option {
	return func(p *Proxy) { p.clientCert = cert }
}

// WithResponseModifications sets automatic HTML response transformations.
func WithResponseModifications(mods ResponseModifications) Option {
	return func(p *Proxy) { p.responseMods = mods }
}

// WithUpstreamTLSVerify controls whether the proxy verifies TLS certificates
// when connecting to upstream (target) servers. Defaults to false (skip verify),
// matching standard MITM proxy behaviour. Set true to enforce strict verification.
func WithUpstreamTLSVerify(verify bool) Option {
	return func(p *Proxy) { p.upstreamTLSVerify = verify }
}

// Start begins listening for proxy connections.
func (p *Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("proxy already running")
	}
	if p.stopping {
		return fmt.Errorf("proxy is stopping, try again shortly")
	}

	listenAddr := fmt.Sprintf("%s:%d", p.addr, p.port)
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}

	p.listener = ln
	p.running = true
	p.autoFuzzCtx, p.autoFuzzCancel = context.WithCancel(context.Background())

	go p.serve()
	return nil
}

// Stop halts the proxy.
func (p *Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return fmt.Errorf("proxy not running")
	}

	p.running = false
	p.stopping = true
	if p.autoFuzzCancel != nil {
		p.autoFuzzCancel()
	}

	var listenerErr error
	if p.listener != nil {
		listenerErr = p.listener.Close()
	}

	// Release the lock while waiting for active connections to drain,
	// otherwise handlers that acquire p.mu will deadlock.
	// p.stopping == true during this window so Start() will reject concurrent calls.
	p.mu.Unlock()
	done := make(chan struct{})
	go func() {
		p.connWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		// All connections drained.
	case <-time.After(30 * time.Second):
		// Timeout — some connections did not finish in time.
	}
	p.mu.Lock() // Re-acquire so the deferred Unlock is balanced.
	p.stopping = false

	return listenerErr
}

// Running returns whether the proxy is active.
func (p *Proxy) Running() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.running
}

// Port returns the configured port.
func (p *Proxy) Port() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.port
}

// Addr returns the configured address.
func (p *Proxy) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.addr
}

// ListenAddr returns the full listen address.
func (p *Proxy) ListenAddr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.listener != nil {
		return p.listener.Addr().String()
	}
	return fmt.Sprintf("%s:%d", p.addr, p.port)
}

// SetIntercept enables or disables request interception.
func (p *Proxy) SetIntercept(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.interceptEnabled = enabled
}

// InterceptEnabled returns the intercept state.
func (p *Proxy) InterceptEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.interceptEnabled
}

// InterceptFilter narrows which requests are held for interception. Empty fields
// act as wildcards; a request matches a filter when all of its non-empty fields
// match. When no filters are set, every in-scope request is intercepted.
type InterceptFilter struct {
	Method      string // exact, case-insensitive (e.g. "POST")
	Host        string // substring match against the request host (regex when Regex is set)
	Path        string // substring match against the request path (regex when Regex is set)
	ContentType string // substring match against the request Content-Type header
	// Regex makes Host and Path case-insensitive regular expressions.
	Regex bool
	// Extensions is a comma-separated list of file extensions ("js,css,png");
	// when set, the path must end in one of them.
	Extensions string
	// Skip turns the rule into an exclusion: a request it matches is never
	// held, whatever the other rules say.
	Skip bool

	hostRe, pathRe *regexp.Regexp
	invalid        bool
	extensions     map[string]bool
}

// compile prepares the rule's regular expressions and extension set once, so
// matching a request does no parsing. A rule whose pattern does not compile
// matches nothing.
func (f *InterceptFilter) compile() {
	f.hostRe, f.pathRe, f.invalid, f.extensions = nil, nil, false, nil
	if f.Regex {
		var err error
		if f.Host != "" {
			if f.hostRe, err = regexp.Compile("(?i)" + f.Host); err != nil {
				f.invalid = true
			}
		}
		if f.Path != "" {
			if f.pathRe, err = regexp.Compile("(?i)" + f.Path); err != nil {
				f.invalid = true
			}
		}
	}
	for _, ext := range strings.Split(f.Extensions, ",") {
		ext = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
		if ext == "" {
			continue
		}
		if f.extensions == nil {
			f.extensions = make(map[string]bool)
		}
		f.extensions[ext] = true
	}
}

// ResponseInterceptFilter narrows which responses are held for interception.
// A status range of 0..0 matches any status.
type ResponseInterceptFilter struct {
	StatusFrom  int
	StatusTo    int
	ContentType string // substring match against the response Content-Type header
}

func (f InterceptFilter) matches(req *http.Request, targetURL string) bool {
	if f.invalid {
		return false
	}
	if f.Method != "" && req != nil && !strings.EqualFold(f.Method, req.Method) {
		return false
	}
	if f.Host != "" {
		host := ""
		if req != nil {
			host = req.Host
		}
		if host == "" {
			host = targetURL
		}
		if f.hostRe != nil {
			if !f.hostRe.MatchString(host) {
				return false
			}
		} else if !strings.Contains(strings.ToLower(host), strings.ToLower(f.Host)) {
			return false
		}
	}
	if f.Path != "" {
		path := targetURL
		if req != nil && req.URL != nil {
			path = req.URL.Path
		}
		if f.pathRe != nil {
			if !f.pathRe.MatchString(path) {
				return false
			}
		} else if !strings.Contains(strings.ToLower(path), strings.ToLower(f.Path)) {
			return false
		}
	}
	if f.extensions != nil {
		path := targetURL
		if req != nil && req.URL != nil {
			path = req.URL.Path
		} else if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		dot := strings.LastIndex(path, ".")
		if dot < 0 || dot < strings.LastIndex(path, "/") || !f.extensions[strings.ToLower(path[dot+1:])] {
			return false
		}
	}
	if f.ContentType != "" {
		ct := ""
		if req != nil {
			ct = req.Header.Get("Content-Type")
		}
		if !strings.Contains(strings.ToLower(ct), strings.ToLower(f.ContentType)) {
			return false
		}
	}
	return true
}

// SetInterceptFilters sets the request-interception filters. Pass an empty slice
// to intercept all in-scope requests.
func (p *Proxy) SetInterceptFilters(filters []InterceptFilter) {
	compiled := make([]InterceptFilter, len(filters))
	copy(compiled, filters)
	for i := range compiled {
		compiled[i].compile()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.interceptReqFilters = compiled
}

// SetResponseInterceptFilters sets the response-interception filters. Pass an
// empty slice to intercept all eligible responses.
func (p *Proxy) SetResponseInterceptFilters(filters []ResponseInterceptFilter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.interceptRespFilters = filters
}

func (p *Proxy) matchesResponseFilters(entry *RequestEntry) bool {
	p.mu.RLock()
	filters := p.interceptRespFilters
	p.mu.RUnlock()
	if len(filters) == 0 {
		return true
	}
	ct := http.Header(entry.ResponseHeaders).Get("Content-Type")
	for _, f := range filters {
		if f.StatusFrom > 0 && entry.ResponseStatus < f.StatusFrom {
			continue
		}
		if f.StatusTo > 0 && entry.ResponseStatus > f.StatusTo {
			continue
		}
		if f.ContentType != "" && !strings.Contains(strings.ToLower(ct), strings.ToLower(f.ContentType)) {
			continue
		}
		return true
	}
	return false
}

// SetInterceptHandler sets the handler for intercepted requests.
// SetHistoryHandler sets the handler called when a request is saved to history.
func (p *Proxy) SetHistoryHandler(h HistoryHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.historyHandler = h
}

func (p *Proxy) SetInterceptHandler(h InterceptHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.interceptHandler = h
}

func (p *Proxy) SetResponseIntercept(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.responseInterceptEnabled = enabled
}

func (p *Proxy) ResponseInterceptEnabled() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.responseInterceptEnabled
}

func (p *Proxy) SetResponseInterceptHandler(h ResponseInterceptHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.responseInterceptHandler = h
}

func (p *Proxy) shouldInterceptResponse() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.responseInterceptEnabled && p.responseInterceptHandler != nil
}

func (p *Proxy) applyResponseIntercept(entry *RequestEntry) bool {
	if !p.shouldInterceptResponse() {
		return false
	}
	if !p.matchesResponseFilters(entry) {
		return false
	}
	p.mu.RLock()
	handler := p.responseInterceptHandler
	p.mu.RUnlock()
	if handler == nil {
		return false
	}

	decision := handler(entry)
	if decision.Action == ActionDrop {
		entry.ResponseStatus = http.StatusForbidden
		entry.ResponseHeaders = http.Header{"Content-Type": {"text/plain"}}
		entry.ResponseBody = []byte("Response dropped by pry proxy")
		entry.WasModified = true
		return true
	}
	modified := false
	if decision.ModifiedStatus > 0 {
		entry.ResponseStatus = decision.ModifiedStatus
		modified = true
	}
	if decision.ModifiedHeaders != nil {
		entry.ResponseHeaders = decision.ModifiedHeaders
		modified = true
	}
	if decision.ModifiedBody != nil {
		entry.ResponseBody = decision.ModifiedBody
		modified = true
	}
	if modified {
		entry.WasModified = true
	}
	return modified
}

func (p *Proxy) SetDomRulesHandler(h DomRulesHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.domRulesHandler = h
}

// SetRequestModHandler sets a callback invoked before every request is
// forwarded to the target server.  The handler may mutate the entry in place.
// This completes the wiring described in extensions/api.go (RequestModifierFunc).
func (p *Proxy) SetRequestModHandler(h RequestModHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requestModHandler = h
}

// SetResponseModHandler sets a callback invoked after every response is
// received from the target but before it is forwarded to the client.
// The handler may mutate ResponseBody and ResponseHeaders in place.
func (p *Proxy) SetResponseModHandler(h ResponseModHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.responseModHandler = h
}

// applyExtResponseMods calls the extension response modifier handler if set.
func (p *Proxy) applyExtResponseMods(entry *RequestEntry) {
	p.mu.RLock()
	handler := p.responseModHandler
	p.mu.RUnlock()
	if handler == nil {
		return
	}
	if handler(entry) {
		entry.WasModified = true
	}
}

func (p *Proxy) applyDomRules(entry *RequestEntry) {
	p.mu.RLock()
	handler := p.domRulesHandler
	p.mu.RUnlock()
	if handler == nil {
		return
	}
	ct := ""
	for k, vals := range entry.ResponseHeaders {
		if strings.EqualFold(k, "Content-Type") && len(vals) > 0 {
			ct = vals[0]
			break
		}
	}
	if !strings.Contains(strings.ToLower(ct), "text/html") {
		return
	}
	modified := handler(entry.URL, entry.ResponseBody)
	if modified != nil && string(modified) != string(entry.ResponseBody) {
		entry.ResponseBody = modified
		entry.WasModified = true
	}
}

// stripHeaders removes configured headers from request or response entries.
func (p *Proxy) stripHeaders(entry *RequestEntry) {
	// Copy slices under lock to avoid data race with Set* methods.
	p.mu.RLock()
	reqHeaders := p.stripRequestHeaders
	respHeaders := p.stripResponseHeaders
	p.mu.RUnlock()

	for _, h := range reqHeaders {
		for k := range entry.RequestHeaders {
			if strings.EqualFold(k, h) {
				delete(entry.RequestHeaders, k)
			}
		}
	}
	for _, h := range respHeaders {
		for k := range entry.ResponseHeaders {
			if strings.EqualFold(k, h) {
				delete(entry.ResponseHeaders, k)
			}
		}
	}
}

// applyResponseMods applies automatic HTML response transformations (Burp-style response modifications).
func (p *Proxy) applyResponseMods(entry *RequestEntry) {
	// Copy config under lock to avoid data race with SetResponseModifications.
	p.mu.RLock()
	mods := p.responseMods
	p.mu.RUnlock()

	if !mods.UnhideHiddenFields && !mods.EnableDisabledFields && !mods.RemoveMaxLength &&
		!mods.RemoveFormValidation && !mods.RemoveAllJavascript && !mods.RemoveObjectTags &&
		!mods.ConvertHTTPSToHTTP && !mods.RemoveSecureCookie {
		return
	}

	// Response modifications on Set-Cookie headers (no Content-Type check needed).
	if mods.RemoveSecureCookie {
		for k, vals := range entry.ResponseHeaders {
			if !strings.EqualFold(k, "Set-Cookie") {
				continue
			}
			for i, v := range vals {
				// Attribute names are case-insensitive ("; secure" is common).
				if stripped := reSecureAttr.ReplaceAllString(v, "$1"); stripped != v {
					vals[i] = stripped
					entry.WasModified = true
				}
			}
			entry.ResponseHeaders[k] = vals
		}
	}

	// HTML-only transformations.
	ct := ""
	for k, vals := range entry.ResponseHeaders {
		if strings.EqualFold(k, "Content-Type") && len(vals) > 0 {
			ct = vals[0]
			break
		}
	}
	if !strings.Contains(strings.ToLower(ct), "text/html") {
		return
	}

	body := string(entry.ResponseBody)
	changed := false

	if mods.UnhideHiddenFields {
		// Matches type=hidden with double, single or no quotes, in any case.
		replacement := `${1}type="text"`
		if mods.HighlightUnhiddenFields {
			replacement += ` style="outline:2px solid #e8612c;background:#fff3cd;color:#000" title="hidden field revealed by the proxy"`
		}
		newBody := reHiddenType.ReplaceAllString(body, replacement)
		if newBody != body {
			body = newBody
			changed = true
		}
	}
	if mods.EnableDisabledFields {
		newBody := reDisabledAttr.ReplaceAllString(body, "")
		if newBody != body {
			body = newBody
			changed = true
		}
	}
	if mods.RemoveMaxLength {
		newBody := reMaxLength.ReplaceAllString(body, "")
		if newBody != body {
			body = newBody
			changed = true
		}
	}
	if mods.RemoveFormValidation {
		newBody := reOnSubmit.ReplaceAllString(body, "")
		if newBody != body {
			body = newBody
			changed = true
		}
	}
	if mods.RemoveAllJavascript {
		newBody := reScriptTag.ReplaceAllString(body, "")
		if newBody != body {
			body = newBody
			changed = true
		}
	}
	if mods.RemoveObjectTags {
		newBody := reObjectTag.ReplaceAllString(body, "")
		if newBody != body {
			body = newBody
			changed = true
		}
	}
	if mods.ConvertHTTPSToHTTP {
		newBody := strings.ReplaceAll(body, "https://", "http://")
		if newBody != body {
			body = newBody
			changed = true
		}
	}

	if changed {
		entry.ResponseBody = []byte(body)
		entry.WasModified = true
	}
}

// SetTLSPassthrough sets or replaces TLS pass-through host patterns.
func (p *Proxy) SetTLSPassthrough(patterns []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tlsPassthrough = nil
	for _, pat := range patterns {
		re, err := regexp.Compile(pat)
		if err == nil {
			p.tlsPassthrough = append(p.tlsPassthrough, re)
		}
	}
}

// SetResponseModifications updates response modification settings at runtime.
func (p *Proxy) SetResponseModifications(mods ResponseModifications) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.responseMods = mods
}

// SetStripRequestHeaders updates request header stripping at runtime.
func (p *Proxy) SetStripRequestHeaders(headers []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stripRequestHeaders = headers
}

// SetStripResponseHeaders updates response header stripping at runtime.
func (p *Proxy) SetStripResponseHeaders(headers []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stripResponseHeaders = headers
}

// SetFindingsHandler sets the handler called when passive scan produces findings.
func (p *Proxy) SetFindingsHandler(h FindingsHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.findingsHandler = h
}

// SetScope sets the scope filter.
func (p *Proxy) SetScope(scope *Scope) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scope = scope
}

// SetScopeEnforced enables or disables scope enforcement.
func (p *Proxy) SetScopeEnforced(enforced bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scopeEnforced = enforced
}

// ScopeEnforced returns whether scope enforcement is enabled.
func (p *Proxy) ScopeEnforced() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.scopeEnforced
}

// SetPassiveScan enables or disables passive scanning at runtime.
func (p *Proxy) SetPassiveScan(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.passiveScan = enabled
}

// SetAutoFuzz enables or disables automatic fuzzing at runtime.
func (p *Proxy) SetAutoFuzz(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.autoFuzz = enabled
}

// SetUpstreamProxy sets the upstream proxy URL at runtime and resets the transport.
func (p *Proxy) SetUpstreamProxy(proxyURL string) {
	p.mu.Lock()
	p.upstreamProxy = proxyURL
	p.mu.Unlock()
	p.resetTransport()
}

// SetUpstreamProxyType sets the upstream proxy type at runtime.
func (p *Proxy) SetUpstreamProxyType(proxyType string) {
	p.mu.Lock()
	p.upstreamProxyType = strings.ToLower(proxyType)
	p.mu.Unlock()
	p.resetTransport()
}

// SetClientCert sets a client certificate for mTLS and resets the transport.
func (p *Proxy) SetClientCert(cert *tls.Certificate) {
	p.mu.Lock()
	p.clientCert = cert
	p.mu.Unlock()
	p.resetTransport()
}

// SetUpstreamCAs sets additional trusted CA certificates and resets the transport.
func (p *Proxy) SetUpstreamCAs(pool *x509.CertPool) {
	p.mu.Lock()
	p.upstreamCAs = pool
	p.mu.Unlock()
	p.resetTransport()
}

// SetDialTimeout sets the dial timeout and resets the transport.
func (p *Proxy) SetDialTimeout(d time.Duration) {
	p.mu.Lock()
	p.dialTimeout = d
	p.mu.Unlock()
	p.resetTransport()
}

// SetMaxIdleConns sets the maximum idle connections and resets the transport.
func (p *Proxy) SetMaxIdleConns(n int) {
	p.mu.Lock()
	p.maxIdleConns = n
	p.mu.Unlock()
	p.resetTransport()
}

// SetMaxIdleConnsPerHost sets the per-host idle connection limit and resets the transport.
func (p *Proxy) SetMaxIdleConnsPerHost(n int) {
	p.mu.Lock()
	p.maxIdleConnsPerHost = n
	p.mu.Unlock()
	p.resetTransport()
}

// SetIdleConnTimeout sets the idle connection timeout and resets the transport.
func (p *Proxy) SetIdleConnTimeout(d time.Duration) {
	p.mu.Lock()
	p.idleConnTimeout = d
	p.mu.Unlock()
	p.resetTransport()
}

// ScopePatterns returns current scope patterns as strings.
// Exclude patterns are prefixed with "!".
func (p *Proxy) ScopePatterns() []string {
	p.mu.RLock()
	scope := p.scope
	p.mu.RUnlock()
	if scope == nil {
		return nil
	}
	return scope.Patterns()
}

// Scope returns the proxy's live Scope filter, initializing one if unset.
func (p *Proxy) Scope() *Scope {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.scope == nil {
		p.scope = NewScope()
	}
	return p.scope
}

// MatchReplace returns the proxy's live MatchReplaceEngine, initializing one if unset.
func (p *Proxy) MatchReplace() *MatchReplaceEngine {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.matchReplace == nil {
		p.matchReplace = NewMatchReplaceEngine()
	}
	return p.matchReplace
}

// History returns captured request history.
func (p *Proxy) History(limit, offset int) []*RequestEntry {
	p.historyMu.RLock()
	defer p.historyMu.RUnlock()

	total := len(p.history)
	if offset >= total {
		return nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	// Return in reverse chronological order
	result := make([]*RequestEntry, 0, end-offset)
	for i := total - 1 - offset; i >= total-end; i-- {
		if i >= 0 {
			result = append(result, p.history[i])
		}
	}
	return result
}

// HistoryByID returns a single request entry by ID.
func (p *Proxy) HistoryByID(id string) *RequestEntry {
	p.historyMu.RLock()
	defer p.historyMu.RUnlock()

	for _, e := range p.history {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// ClearHistory removes all history entries.
func (p *Proxy) ClearHistory() {
	p.historyMu.Lock()
	p.history = nil
	p.historyMu.Unlock()

	p.mu.Lock()
	p.requestCount = 0
	p.mu.Unlock()
}

// DeleteEntries removes history entries by ID from memory and, when history
// is persisted, from the database.
func (p *Proxy) DeleteEntries(ids []string) error {
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		drop[id] = true
	}
	p.historyMu.Lock()
	kept := p.history[:0]
	for _, e := range p.history {
		if !drop[e.ID] {
			kept = append(kept, e)
		}
	}
	for i := len(kept); i < len(p.history); i++ {
		p.history[i] = nil
	}
	p.history = kept
	db := p.historyDB
	p.historyMu.Unlock()
	if db != nil {
		return db.DeleteEntries(ids)
	}
	return nil
}

// HistoryCount returns total captured requests.
func (p *Proxy) HistoryCount() int {
	p.historyMu.RLock()
	defer p.historyMu.RUnlock()
	return len(p.history)
}

// SetEntryHighlight sets a color highlight on a history entry by ID.
// Valid colors: "red", "orange", "yellow", "green", "blue", "purple", or "" to clear.
// Updates both the in-memory entry and the SQLite database.
func (p *Proxy) SetEntryHighlight(id, color string) error {
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	for _, e := range p.history {
		if e.ID == id {
			e.Highlight = color
			if p.historyDB != nil {
				return p.historyDB.SetHighlight(id, color)
			}
			return nil
		}
	}
	return fmt.Errorf("entry not found: %s", id)
}

// SetEntryComment sets a comment on a history entry by ID.
// Updates both the in-memory entry and the SQLite database.
func (p *Proxy) SetEntryComment(id, comment string) error {
	p.historyMu.Lock()
	defer p.historyMu.Unlock()
	for _, e := range p.history {
		if e.ID == id {
			e.Comment = comment
			if p.historyDB != nil {
				return p.historyDB.SetComment(id, comment)
			}
			return nil
		}
	}
	return fmt.Errorf("entry not found: %s", id)
}

// RequestCount returns total requests seen.
func (p *Proxy) RequestCount() int64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.requestCount
}

// Status returns the current proxy status.
func (p *Proxy) Status() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]interface{}{
		"running":          p.running,
		"port":             p.port,
		"addr":             p.addr,
		"interceptEnabled": p.interceptEnabled,
		"requestCount":     p.requestCount,
		"scopeEnforced":    p.scopeEnforced,
	}
}

// headersWithHost returns the headers recorded in history: the ones that go
// upstream (hop-by-hop headers such as Proxy-Connection are dropped, so Send
// to Repeater does not carry them) plus Host. Go's http.ReadRequest moves Host
// from the header map to req.Host, but consumers (e.g. the frontend raw
// request display / intruder template) need it in the map.
func headersWithHost(h http.Header, host string) map[string][]string {
	out := upstreamHeaders(h)
	if host != "" && len(out["Host"]) == 0 {
		out.Set("Host", host)
	}
	return out
}

func (p *Proxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			p.mu.RLock()
			running := p.running
			p.mu.RUnlock()
			if !running {
				return
			}
			p.logger.Printf("accept error: %v", err)
			continue
		}
		// Track active connections so Stop() can wait for them to drain.
		p.connWg.Add(1)
		go func() {
			defer p.connWg.Done()
			p.handleConnection(conn)
		}()
	}
}

func (p *Proxy) handleConnection(conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	if p.IsInvisibleMode() {
		if first, err := br.Peek(1); err == nil && len(first) == 1 && first[0] == 0x16 {
			p.handleInvisibleTLS(conn, br)
			return
		}
	}

	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if p.IsInvisibleMode() && req.Method != http.MethodConnect && req.URL.Host == "" && req.Host != "" {
		req.URL.Scheme = "http"
		req.URL.Host = req.Host
	}

	if req.Method == http.MethodConnect {
		p.handleConnect(conn, req)
	} else if isWebSocketUpgrade(req) {
		targetHost := req.Host
		if !strings.Contains(targetHost, ":") {
			targetHost += ":80"
		}
		relay := NewWebSocketRelay(p.logger)
		relay.HistoryDB = p.historyDB
		relay.RequestURL = "ws://" + targetHost + req.URL.String()
		relay.UpstreamProxy = p.upstreamProxy
		relay.UpstreamProxyType = p.upstreamProxyType
		p.mu.RLock()
		relay.InterceptEnabled = true
		relay.InterceptHandler = p.wsIntercept
		p.mu.RUnlock()
		relay.FrameRecorder = p.addWSFrame
		if err := relay.Relay(conn, req, targetHost); err != nil {
			p.logger.Printf("WebSocket relay error: %v", err)
		}
	} else {
		p.handleHTTP(conn, req)
	}
}

func (p *Proxy) handleConnect(clientConn net.Conn, req *http.Request) {
	// Send 200 Connection Established
	_, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if err != nil {
		return
	}

	targetHost := req.Host
	if !strings.Contains(targetHost, ":") {
		targetHost += ":443"
	}

	// Check TLS pass-through: if the host matches any pass-through pattern, bypass MITM.
	if p.shouldPassthrough(targetHost) {
		p.blindTunnel(clientConn, targetHost)
		return
	}

	// If CA is configured, perform MITM TLS interception
	if p.ca != nil {
		p.handleMITM(clientConn, targetHost)
		return
	}

	// No CA — blind tunnel
	var targetConn net.Conn
	if p.upstreamProxy != "" {
		targetConn, err = p.dialViaUpstream(targetHost)
	} else {
		targetConn, err = net.DialTimeout("tcp", targetHost, p.getDialTimeout())
	}
	if err != nil {
		p.logger.Printf("connect dial error to %s: %v", targetHost, err)
		return
	}
	defer targetConn.Close()

	// Bidirectional copy
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(targetConn, clientConn)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(clientConn, targetConn)
		done <- struct{}{}
	}()
	<-done
}

// dialUpstreamTLS opens the TLS connection to a CONNECT target, through the
// upstream proxy when one is set, offering h2 when HTTP/2 is enabled.
func (p *Proxy) dialUpstreamTLS(targetHost, serverName string) (*tls.Conn, error) {
	var raw net.Conn
	var err error
	if p.upstreamProxy != "" {
		raw, err = p.dialViaUpstream(targetHost)
	} else {
		raw, err = net.DialTimeout("tcp", targetHost, p.getDialTimeout())
	}
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		ServerName:         serverName,
		RootCAs:            p.upstreamCAs,
		InsecureSkipVerify: !p.upstreamTLSVerify,
		NextProtos:         []string{"http/1.1"},
	}
	if p.clientCert != nil {
		cfg.Certificates = []tls.Certificate{*p.clientCert}
	}
	if p.http2On() {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// shouldPassthrough returns true if the host matches any TLS pass-through pattern.
func (p *Proxy) shouldPassthrough(targetHost string) bool {
	p.mu.RLock()
	patterns := p.tlsPassthrough
	p.mu.RUnlock()

	if len(patterns) == 0 {
		return false
	}
	hostOnly := targetHost
	if h, _, err := net.SplitHostPort(targetHost); err == nil {
		hostOnly = h
	}
	for _, re := range patterns {
		if re.MatchString(hostOnly) || re.MatchString(targetHost) {
			return true
		}
	}
	return false
}

// getDialTimeout returns the configured dial timeout or the default (10s).
func (p *Proxy) getDialTimeout() time.Duration {
	if p.dialTimeout > 0 {
		return p.dialTimeout
	}
	return 10 * time.Second
}

// handleMITM performs TLS MITM interception on a CONNECT tunnel.
// It terminates TLS with the client using a per-host leaf certificate,
// opens a TLS connection to the real server, then proxies HTTP over
// the decrypted connections while capturing requests to history.
func decompressBody(body []byte, encoding string) []byte {
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	switch encoding {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		defer r.Close()
		decompressed, err := io.ReadAll(io.LimitReader(r, config.MaxBodyCaptureSize))
		if err != nil {
			return body
		}
		return decompressed
	case "deflate":
		r := flate.NewReader(bytes.NewReader(body))
		defer r.Close()
		decompressed, err := io.ReadAll(io.LimitReader(r, config.MaxBodyCaptureSize))
		if err != nil {
			return body
		}
		return decompressed
	case "br":
		// Brotli decompression — many modern servers (Cloudflare, CDNs)
		// send br-encoded responses. Without this, the proxy captures opaque compressed
		// bytes, breaking body inspection, passive scanning, and response modification.
		r := brotli.NewReader(bytes.NewReader(body))
		decompressed, err := io.ReadAll(io.LimitReader(r, config.MaxBodyCaptureSize))
		if err != nil {
			return body
		}
		return decompressed
	case "zstd":
		// Zstandard decompression — newer HTTP servers (e.g. Facebook,
		// nginx with zstd module) use this encoding. Same rationale as brotli above.
		decoder, err := zstd.NewReader(bytes.NewReader(body))
		if err != nil {
			return body
		}
		defer decoder.Close()
		decompressed, err := io.ReadAll(io.LimitReader(decoder, config.MaxBodyCaptureSize))
		if err != nil {
			return body
		}
		return decompressed
	default:
		return body
	}
}

func (p *Proxy) handleMITM(clientConn net.Conn, targetHost string) {
	hostOnly := targetHost
	if h, _, err := net.SplitHostPort(targetHost); err == nil {
		hostOnly = h
	}
	// authority keeps a non-default port, so URLs, Host headers and history
	// all point at the port the client asked for.
	authority := httpsAuthority(targetHost)

	// Check scope — if enforced and not in scope, fall back to blind tunnel
	if p.scope != nil && !p.scope.InScope("https://"+authority+"/") {
		p.blindTunnel(clientConn, targetHost)
		return
	}

	// Generate leaf cert for this host
	leafCert, err := p.ca.GenerateCert(hostOnly)
	if err != nil {
		p.logger.Printf("MITM cert generation failed for %s: %v", hostOnly, err)
		p.blindTunnel(clientConn, targetHost)
		return
	}

	// Connect upstream first: the client is only offered HTTP/2 when the
	// server agreed to it, because pry relays h2 frame-for-frame.
	tlsTargetConn, upstreamErr := p.dialUpstreamTLS(targetHost, hostOnly)
	if tlsTargetConn != nil {
		defer tlsTargetConn.Close()
	}

	clientTLSCfg := &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	}
	if upstreamErr == nil && tlsTargetConn.ConnectionState().NegotiatedProtocol == "h2" {
		clientTLSCfg.NextProtos = []string{"h2", "http/1.1"}
	}

	tlsClientConn := tls.Server(clientConn, clientTLSCfg)
	if err := tlsClientConn.Handshake(); err != nil {
		p.logger.Printf("MITM client handshake failed for %s: %v", hostOnly, err)
		return
	}
	defer tlsClientConn.Close()

	if upstreamErr != nil {
		p.logger.Printf("MITM upstream connection to %s failed: %v", targetHost, upstreamErr)
		if req, err := http.ReadRequest(bufio.NewReader(tlsClientConn)); err == nil {
			target := "https://" + authority + req.URL.String()
			p.mu.Lock()
			p.requestCount++
			reqID := fmt.Sprintf("req-%d-%d", time.Now().UnixNano(), p.requestCount)
			p.mu.Unlock()
			p.recordUpstreamError(&RequestEntry{
				ID:             reqID,
				Method:         req.Method,
				URL:            target,
				Host:           authority,
				Path:           requestPath(req.URL),
				Protocol:       "https",
				RequestHeaders: headersWithHost(req.Header, authority),
				Timestamp:      time.Now(),
			}, upstreamErr)
			writeBadGateway(tlsClientConn, target, upstreamErr)
		}
		return
	}

	if tlsClientConn.ConnectionState().NegotiatedProtocol == "h2" {
		p.h2Proxy(tlsClientConn, tlsTargetConn, authority)
		return
	}

	clientBuf := bufio.NewReader(tlsClientConn)
	for {
		req, err := http.ReadRequest(clientBuf)
		if err != nil {
			return // client closed or bad request — done
		}

		if isWebSocketUpgrade(req) {
			relay := NewWebSocketRelay(p.logger)
			relay.HistoryDB = p.historyDB
			relay.RequestURL = "wss://" + authority + req.URL.String()
			relay.UpstreamProxy = p.upstreamProxy
			relay.UpstreamProxyType = p.upstreamProxyType
			p.mu.RLock()
			relay.InterceptEnabled = true
			relay.InterceptHandler = p.wsIntercept
			p.mu.RUnlock()
			relay.FrameRecorder = p.addWSFrame
			if err := relay.RelayTLS(tlsClientConn, tlsTargetConn, req); err != nil {
				p.logger.Printf("WebSocket relay error for %s: %v", hostOnly, err)
			}
			return
		}

		start := time.Now()

		// Read request body
		var reqBody []byte
		if req.Body != nil {
			var readErr error
			reqBody, readErr = io.ReadAll(io.LimitReader(req.Body, config.MaxBodyCaptureSize))
			if readErr != nil {
				p.logger.Printf("error reading request body: %v", readErr)
			}
			req.Body.Close()
		}

		targetURL := "https://" + authority + req.URL.String()

		// Generate request ID
		p.mu.Lock()
		p.requestCount++
		reqID := fmt.Sprintf("req-%d-%d", time.Now().UnixNano(), p.requestCount)
		p.mu.Unlock()

		entry := &RequestEntry{
			ID:             reqID,
			Method:         req.Method,
			URL:            targetURL,
			Host:           authority,
			Path:           requestPath(req.URL),
			Protocol:       "https",
			RequestHeaders: headersWithHost(req.Header, authority),
			RequestBody:    reqBody,
			Timestamp:      time.Now(),
		}

		// Check intercept
		if p.shouldIntercept(req, targetURL) {
			entry.IsIntercepted = true
			p.mu.RLock()
			handler := p.interceptHandler
			p.mu.RUnlock()

			if handler != nil {
				decision := handler(entry)
				if decision.Action == ActionDrop {
					resp := &http.Response{
						StatusCode: http.StatusForbidden,
						Status:     "403 Forbidden",
						Proto:      "HTTP/1.1",
						ProtoMajor: 1,
						ProtoMinor: 1,
						Header:     http.Header{"Content-Type": {"text/plain"}},
						Body:       io.NopCloser(strings.NewReader("Request dropped by pry proxy")),
					}
					resp.Write(tlsClientConn)
					p.addHistory(entry)
					continue
				}
				if decision.ModifiedReq != nil {
					if decision.ModifiedReq.Method != "" {
						entry.Method = decision.ModifiedReq.Method
					}
					if decision.ModifiedReq.URL != nil && decision.ModifiedReq.URL.String() != "" {
						entry.URL = decision.ModifiedReq.URL.String()
					}
					if decision.ModifiedReq.Header != nil {
						entry.RequestHeaders = decision.ModifiedReq.Header.Clone()
					}
					entry.WasModified = true
				}
				if decision.ModifiedBody != nil {
					reqBody = decision.ModifiedBody
					entry.WasModified = true
				}
			}
		}

		// Sync body after potential intercept modification
		entry.RequestBody = reqBody

		// Apply match/replace request rules
		if p.matchReplace != nil {
			if p.matchReplace.ApplyRequestRules(entry) {
				entry.WasModified = true
			}
		}

		// Strip configured request headers before sending upstream
		p.stripHeaders(entry)

		// Apply extension request modifiers (wires api.go RequestModifierFunc)
		p.mu.RLock()
		reqModH := p.requestModHandler
		p.mu.RUnlock()
		if reqModH != nil {
			if reqModH(entry) {
				entry.WasModified = true
			}
		}

		// Forward request to real server
		proxyReq, err := http.NewRequest(entry.Method, entry.URL, strings.NewReader(string(entry.RequestBody)))
		if err != nil {
			p.addHistory(entry)
			continue
		}
		proxyReq.Header = upstreamHeaders(entry.RequestHeaders)

		transport := p.getTransport()
		p.applyJarToRequest(proxyReq)
		resp, err := p.roundTripWithSession(transport, proxyReq)
		if err != nil {
			p.logger.Printf("MITM forward error for %s: %v", entry.URL, err)
			p.recordUpstreamError(entry, err)
			writeBadGateway(tlsClientConn, entry.URL, err)
			continue
		}
		p.harvestCookies(proxyReq.URL, resp)

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
		if readErr != nil {
			p.logger.Printf("error reading response body: %v", readErr)
		}

		// Probe for remaining data beyond MaxBodyCaptureSize.
		probe := make([]byte, 1)
		probeN, _ := resp.Body.Read(probe)
		oversized := probeN > 0

		if oversized {
			// Response exceeds capture limit — skip all processing
			// (decompression, match/replace, DOM rules, intercept) and
			// stream the original response straight through to the client.
			// Only metadata is saved to history (no body).
			entry.ResponseStatus = resp.StatusCode
			entry.ResponseHeaders = resp.Header.Clone()
			entry.ResponseBody = nil
			entry.DurationMs = time.Since(start).Milliseconds()
			p.addHistory(entry)

			// Reassemble body: captured portion + probe byte + remainder
			resp.Body = io.NopCloser(io.MultiReader(
				bytes.NewReader(respBody),
				bytes.NewReader(probe[:probeN]),
				resp.Body,
			))
			resp.Write(tlsClientConn)
		} else {
			resp.Body.Close()

			if ce := resp.Header.Get("Content-Encoding"); ce != "" {
				respBody = decompressBody(respBody, ce)
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Content-Length")
			}

			entry.ResponseStatus = resp.StatusCode
			entry.ResponseHeaders = resp.Header
			entry.ResponseBody = respBody
			entry.DurationMs = time.Since(start).Milliseconds()

			if p.matchReplace != nil {
				if p.matchReplace.ApplyResponseRules(entry) {
					entry.WasModified = true
				}
			}

			p.stripHeaders(entry)
			p.applyResponseMods(entry)
			p.applyExtResponseMods(entry)
			p.applyDomRules(entry)
			p.applyResponseIntercept(entry)
			annotateSSEEntry(entry)
			annotateGRPCEntry(entry)

			p.addHistory(entry)

			// Write response back to client over TLS
			if entry.ResponseStatus > 0 && entry.ResponseStatus != resp.StatusCode {
				resp.StatusCode = entry.ResponseStatus
				resp.Status = fmt.Sprintf("%d %s", entry.ResponseStatus, http.StatusText(entry.ResponseStatus))
			}
			resp.Body = io.NopCloser(strings.NewReader(string(entry.ResponseBody)))
			resp.ContentLength = int64(len(entry.ResponseBody))
			resp.Header = http.Header(entry.ResponseHeaders)
			resp.Write(tlsClientConn)
		}
	}
}

// blindTunnel performs a simple bidirectional byte copy (no inspection).
func (p *Proxy) blindTunnel(clientConn net.Conn, targetHost string) {
	var err error
	var targetConn net.Conn
	if p.upstreamProxy != "" {
		targetConn, err = p.dialViaUpstream(targetHost)
	} else {
		targetConn, err = net.DialTimeout("tcp", targetHost, p.getDialTimeout())
	}
	if err != nil {
		p.logger.Printf("blind tunnel dial error to %s: %v", targetHost, err)
		return
	}
	defer targetConn.Close()

	// Wait for BOTH directions to finish to avoid goroutine leak
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(targetConn, clientConn)
	}()
	go func() {
		defer wg.Done()
		io.Copy(clientConn, targetConn)
	}()
	wg.Wait()
}

func (p *Proxy) handleHTTP(clientConn net.Conn, req *http.Request) {
	start := time.Now()

	// Read request body (bounded to config.MaxBodyCaptureSize)
	var reqBody []byte
	if req.Body != nil {
		var readErr error
		reqBody, readErr = io.ReadAll(io.LimitReader(req.Body, config.MaxBodyCaptureSize))
		if readErr != nil {
			p.logger.Printf("error reading request body: %v", readErr)
		}
		req.Body.Close()
	}

	targetURL := req.URL.String()
	if !req.URL.IsAbs() {
		targetURL = "http://" + req.Host + req.URL.String()
	}

	// Scope check: out-of-scope HTTP requests are forwarded transparently
	// (so the browser works) but NOT logged, analyzed, or auto-fuzzed.
	if p.scopeEnforced && p.scope != nil && !p.scope.InScope(targetURL) {
		transport := p.getTransport()
		proxyReq, err := http.NewRequest(req.Method, targetURL, strings.NewReader(string(reqBody)))
		if err != nil {
			p.logger.Printf("out-of-scope proxy request creation error: %v", err)
			return
		}
		proxyReq.Header = upstreamHeaders(req.Header)
		p.applyJarToRequest(proxyReq)
		resp, err := p.roundTripWithSession(transport, proxyReq)
		if err != nil {
			p.logger.Printf("out-of-scope proxy request error: %v", err)
			writeBadGateway(clientConn, targetURL, err)
			return
		}
		p.harvestCookies(proxyReq.URL, resp)
		defer resp.Body.Close()
		resp.Write(clientConn)
		return
	}

	// Generate request ID
	p.mu.Lock()
	p.requestCount++
	reqID := fmt.Sprintf("req-%d-%d", time.Now().UnixNano(), p.requestCount)
	p.mu.Unlock()

	entry := &RequestEntry{
		ID:             reqID,
		Method:         req.Method,
		URL:            targetURL,
		Host:           req.Host,
		Path:           requestPath(req.URL),
		Protocol:       "http",
		RequestHeaders: headersWithHost(req.Header, req.Host),
		RequestBody:    reqBody,
		Timestamp:      time.Now(),
	}

	// Check scope and intercept
	if p.shouldIntercept(req, targetURL) {
		entry.IsIntercepted = true
		p.mu.RLock()
		handler := p.interceptHandler
		p.mu.RUnlock()

		if handler != nil {
			decision := handler(entry)
			if decision.Action == ActionDrop {
				resp := &http.Response{
					StatusCode: http.StatusForbidden,
					Status:     "403 Forbidden",
					Proto:      "HTTP/1.1",
					ProtoMajor: 1,
					ProtoMinor: 1,
					Header:     http.Header{"Content-Type": {"text/plain"}},
					Body:       io.NopCloser(strings.NewReader("Request dropped by pry proxy")),
				}
				resp.Write(clientConn)
				p.addHistory(entry)
				return
			}
			if decision.ModifiedReq != nil {
				if decision.ModifiedReq.Method != "" {
					entry.Method = decision.ModifiedReq.Method
				}
				if decision.ModifiedReq.URL != nil && decision.ModifiedReq.URL.String() != "" {
					entry.URL = decision.ModifiedReq.URL.String()
				}
				if decision.ModifiedReq.Header != nil {
					entry.RequestHeaders = decision.ModifiedReq.Header.Clone()
				}
				entry.WasModified = true
			}
			if decision.ModifiedBody != nil {
				reqBody = decision.ModifiedBody
				entry.WasModified = true
			}
		}
	}

	// Sync body after potential intercept modification
	entry.RequestBody = reqBody

	// Apply match/replace request rules
	if p.matchReplace != nil {
		if p.matchReplace.ApplyRequestRules(entry) {
			entry.WasModified = true
		}
	}

	// Strip configured request headers before sending upstream
	p.stripHeaders(entry)

	// Apply extension request modifiers (wires api.go RequestModifierFunc)
	p.mu.RLock()
	reqModH := p.requestModHandler
	p.mu.RUnlock()
	if reqModH != nil {
		if reqModH(entry) {
			entry.WasModified = true
		}
	}

	// Forward the request
	transport := p.getTransport()
	proxyReq, err := http.NewRequest(entry.Method, entry.URL, strings.NewReader(string(entry.RequestBody)))
	if err != nil {
		p.logger.Printf("failed to create proxy request: %v", err)
		return
	}
	proxyReq.Header = upstreamHeaders(entry.RequestHeaders)

	p.applyJarToRequest(proxyReq)
	resp, err := p.roundTripWithSession(transport, proxyReq)
	if err != nil {
		p.logger.Printf("proxy request error: %v", err)
		p.recordUpstreamError(entry, err)
		writeBadGateway(clientConn, entry.URL, err)
		return
	}
	p.harvestCookies(proxyReq.URL, resp)
	defer resp.Body.Close()

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
	if readErr != nil {
		p.logger.Printf("error reading response body: %v", readErr)
	}

	// Probe for remaining data beyond MaxBodyCaptureSize.
	probe := make([]byte, 1)
	probeN, _ := resp.Body.Read(probe)
	oversized := probeN > 0

	if oversized {
		// Response exceeds capture limit — skip all processing
		// (decompression, match/replace, DOM rules, intercept) and
		// stream the original response straight through to the client.
		// Only metadata is saved to history (no body).
		entry.ResponseStatus = resp.StatusCode
		entry.ResponseHeaders = resp.Header.Clone()
		entry.ResponseBody = nil
		entry.DurationMs = time.Since(start).Milliseconds()
		p.addHistory(entry)

		// Reassemble body: captured portion + probe byte + remainder
		resp.Body = io.NopCloser(io.MultiReader(
			bytes.NewReader(respBody),
			bytes.NewReader(probe[:probeN]),
			resp.Body,
		))
		resp.Write(clientConn)
	} else {
		if ce := resp.Header.Get("Content-Encoding"); ce != "" {
			respBody = decompressBody(respBody, ce)
			resp.Header.Del("Content-Encoding")
			resp.Header.Del("Content-Length")
		}

		entry.ResponseStatus = resp.StatusCode
		entry.ResponseHeaders = resp.Header
		entry.ResponseBody = respBody
		entry.DurationMs = time.Since(start).Milliseconds()

		// Apply match/replace response rules
		if p.matchReplace != nil {
			if p.matchReplace.ApplyResponseRules(entry) {
				entry.WasModified = true
			}
		}

		p.stripHeaders(entry)
		p.applyResponseMods(entry)
		p.applyExtResponseMods(entry)
		p.applyDomRules(entry)
		p.applyResponseIntercept(entry)

		// Annotate SSE (text/event-stream) and gRPC (application/grpc) responses
		// so the history DB and UI can display parsed event/field metadata.
		annotateSSEEntry(entry)
		annotateGRPCEntry(entry)

		p.addHistory(entry)

		// Write response back to client
		if entry.ResponseStatus > 0 && entry.ResponseStatus != resp.StatusCode {
			resp.StatusCode = entry.ResponseStatus
			resp.Status = fmt.Sprintf("%d %s", entry.ResponseStatus, http.StatusText(entry.ResponseStatus))
		}
		resp.Body = io.NopCloser(strings.NewReader(string(entry.ResponseBody)))
		resp.ContentLength = int64(len(entry.ResponseBody))
		resp.Header = http.Header(entry.ResponseHeaders)
		resp.Write(clientConn)
	}
}

func (p *Proxy) shouldIntercept(req *http.Request, targetURL string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if !p.interceptEnabled {
		return false
	}
	if !p.matchesScope(targetURL) {
		return false
	}
	return interceptDecision(p.interceptReqFilters, req, targetURL)
}

// interceptDecision applies the filter rules: a request matched by any Skip
// rule is never held; otherwise it is held when there are no hold rules or at
// least one of them matches.
func interceptDecision(filters []InterceptFilter, req *http.Request, targetURL string) bool {
	holdRules, held := 0, false
	for _, f := range filters {
		if f.Skip {
			if f.matches(req, targetURL) {
				return false
			}
			continue
		}
		holdRules++
		if !held && f.matches(req, targetURL) {
			held = true
		}
	}
	return holdRules == 0 || held
}

func (p *Proxy) matchesScope(targetURL string) bool {
	if !p.scopeEnforced {
		return true
	}
	if p.scope == nil {
		return true
	}
	return p.scope.InScope(targetURL)
}

// MatchesScope exports scope matching for testing.
func (p *Proxy) MatchesScope(targetURL string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.matchesScope(targetURL)
}

func (p *Proxy) addHistory(entry *RequestEntry) {
	p.historyMu.Lock()
	p.history = append(p.history, entry)
	if len(p.history) > 10000 {
		p.history = p.history[len(p.history)-10000:]
	}
	p.historyMu.Unlock()

	// Notify frontend if a handler is attached (independent of DB availability)
	p.mu.RLock()
	historyHandler := p.historyHandler
	p.mu.RUnlock()
	if historyHandler != nil {
		go historyHandler(entry)
	}

	// Persist to SQLite if available
	var entryID string
	if p.historyDB != nil {
		if err := p.historyDB.SaveEntry(entry); err != nil {
			p.logger.Printf("history save error: %v", err)
		}
		entryID = entry.ID
	}

	// Passive scan in background if enabled
	p.mu.RLock()
	doPassiveScan := p.passiveScan
	p.mu.RUnlock()
	if doPassiveScan && entry.ResponseStatus > 0 {
		p.passiveScannerOnce.Do(func() {
			p.passiveScanner = scanner.New(4, 10*time.Second)
		})
		go func(id, targetURL string) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			sc := p.passiveScanner
			done := make(chan []scanner.Finding, 1)
			go func() {
				findings, _ := sc.ScanWithProfile(targetURL, "passive")
				done <- findings
			}()
			select {
			case findings := <-done:
				if len(findings) > 0 {
					if p.historyDB != nil && id != "" {
						if err := p.historyDB.AnnotateFindings(id, findings); err != nil {
							p.logger.Printf("annotate findings error: %v", err)
						}
						for _, f := range findings {
							fJSON, _ := json.Marshal(f)
							if err := p.historyDB.SaveFindingFull(f.CheckName, string(f.Severity), f.URL, f.Parameter, f.Payload, f.Evidence, f.Description, "passive", string(fJSON)); err != nil {
								p.logger.Printf("save passive finding: %v", err)
							}
						}
					}
					p.mu.RLock()
					fh := p.findingsHandler
					p.mu.RUnlock()
					if fh != nil {
						fh(findings, "passive")
					}
					p.logger.Printf("passive scan found %d findings for %s", len(findings), targetURL)
				}
			case <-ctx.Done():
				p.logger.Printf("passive scan timeout for %s", targetURL)
			}
		}(entryID, entry.URL)
	}

	// Auto-fuzz in background if enabled and method is POST/PUT/PATCH
	p.mu.RLock()
	doAutoFuzz := p.autoFuzz
	fuzzCtx := p.autoFuzzCtx
	p.mu.RUnlock()
	if doAutoFuzz && fuzzCtx != nil && (entry.Method == "POST" || entry.Method == "PUT" || entry.Method == "PATCH") && len(entry.RequestBody) > 0 {
		select {
		case p.autoFuzzSem <- struct{}{}:
			go func(ctx context.Context) {
				defer func() { <-p.autoFuzzSem }()
				p.runAutoFuzz(ctx, entry)
			}(fuzzCtx)
		default:
			// Auto-fuzz at capacity, skip this request
		}
	}
}

func (p *Proxy) h2Proxy(clientConn *tls.Conn, serverConn *tls.Conn, host string) {
	h2Transport := &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: !p.upstreamTLSVerify},
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return serverConn, nil
		},
		AllowHTTP: true,
	}

	h2Server := &http2.Server{}
	h2Server.ServeConn(clientConn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			start := time.Now()

			var reqBody []byte
			if req.Body != nil {
				var readErr error
				reqBody, readErr = io.ReadAll(io.LimitReader(req.Body, config.MaxBodyCaptureSize))
				if readErr != nil {
					p.logger.Printf("error reading request body: %v", readErr)
				}
				req.Body.Close()
			}

			targetURL := "https://" + host + req.URL.String()

			p.mu.Lock()
			p.requestCount++
			reqID := fmt.Sprintf("req-%d-%d", time.Now().UnixNano(), p.requestCount)
			p.mu.Unlock()

			entry := &RequestEntry{
				ID:             reqID,
				Method:         req.Method,
				URL:            targetURL,
				Host:           host,
				Path:           requestPath(req.URL),
				Protocol:       "h2",
				RequestHeaders: headersWithHost(req.Header, host),
				RequestBody:    reqBody,
				Timestamp:      time.Now(),
			}

			if p.shouldIntercept(req, targetURL) {
				entry.IsIntercepted = true
				p.mu.RLock()
				handler := p.interceptHandler
				p.mu.RUnlock()

				if handler != nil {
					decision := handler(entry)
					if decision.Action == ActionDrop {
						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte("Request dropped by pry proxy"))
						p.addHistory(entry)
						return
					}
					if decision.ModifiedBody != nil {
						reqBody = decision.ModifiedBody
						entry.WasModified = true
					}
				}
			}

			entry.RequestBody = reqBody

			if p.matchReplace != nil {
				if p.matchReplace.ApplyRequestRules(entry) {
					entry.WasModified = true
				}
			}

			// Apply extension request modifiers (wires api.go RequestModifierFunc)
			p.mu.RLock()
			reqModH := p.requestModHandler
			p.mu.RUnlock()
			if reqModH != nil {
				if reqModH(entry) {
					entry.WasModified = true
				}
			}

			outReq, err := http.NewRequestWithContext(req.Context(), entry.Method, entry.URL, strings.NewReader(string(entry.RequestBody)))
			if err != nil {
				p.addHistory(entry)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			outReq.Header = upstreamHeaders(entry.RequestHeaders)

			p.applyJarToRequest(outReq)
			resp, err := p.roundTripWithSession(h2Transport, outReq)
			if err != nil {
				p.logger.Printf("h2 forward error for %s: %v", targetURL, err)
				p.recordUpstreamError(entry, err)
				http.Error(w, fmt.Sprintf("pry: upstream request to %s failed: %v", targetURL, err), http.StatusBadGateway)
				return
			}
			p.harvestCookies(outReq.URL, resp)

			respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
			if readErr != nil {
				p.logger.Printf("error reading response body: %v", readErr)
			}

			// Probe for remaining data beyond MaxBodyCaptureSize.
			probe := make([]byte, 1)
			probeN, _ := resp.Body.Read(probe)
			oversized := probeN > 0

			if oversized {
				// Response exceeds capture limit — skip all processing
				// and stream the original response straight through.
				// Only metadata is saved to history (no body).
				entry.ResponseStatus = resp.StatusCode
				entry.ResponseHeaders = resp.Header.Clone()
				entry.ResponseBody = nil
				entry.DurationMs = time.Since(start).Milliseconds()
				p.addHistory(entry)

				for k, vs := range resp.Header {
					for _, v := range vs {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(resp.StatusCode)
				w.Write(respBody)
				w.Write(probe[:probeN])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				io.Copy(w, resp.Body)
				resp.Body.Close()
			} else {
				resp.Body.Close()

				if ce := resp.Header.Get("Content-Encoding"); ce != "" {
					respBody = decompressBody(respBody, ce)
					resp.Header.Del("Content-Encoding")
					resp.Header.Del("Content-Length")
				}

				entry.ResponseStatus = resp.StatusCode
				entry.ResponseHeaders = resp.Header
				entry.ResponseBody = respBody
				entry.DurationMs = time.Since(start).Milliseconds()

				if p.matchReplace != nil {
					if p.matchReplace.ApplyResponseRules(entry) {
						entry.WasModified = true
					}
				}

				p.stripHeaders(entry)
				p.applyResponseMods(entry)
				p.applyExtResponseMods(entry)
				p.applyDomRules(entry)
				p.applyResponseIntercept(entry)

				p.addHistory(entry)

				for k, vs := range entry.ResponseHeaders {
					for _, v := range vs {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(entry.ResponseStatus)
				w.Write(entry.ResponseBody)
			}
		}),
	})
}

func (p *Proxy) SetWSInterceptEnabled(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wsInterceptEnabled = enabled
}

func (p *Proxy) SetWSInterceptHandler(h WSInterceptHandler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wsInterceptHandler = h
}

// wsIntercept is the handler every relay uses. It looks the setting up for
// each frame, so turning interception on or off applies to connections that
// are already open. Control frames (close, ping, pong) are never held: a
// delayed pong gets the connection dropped.
func (p *Proxy) wsIntercept(frame *WSFrame) WSInterceptDecision {
	p.mu.RLock()
	enabled, handler := p.wsInterceptEnabled, p.wsInterceptHandler
	p.mu.RUnlock()
	if !enabled || handler == nil || frame == nil || frame.Opcode >= 0x8 {
		return WSInterceptDecision{Action: WSForward}
	}
	return handler(frame)
}

func (p *Proxy) GetWSFrames(limit, offset int) []*WSFrame {
	p.wsFramesMu.RLock()
	defer p.wsFramesMu.RUnlock()

	total := len(p.wsFrames)
	if offset >= total {
		return nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	result := make([]*WSFrame, end-offset)
	copy(result, p.wsFrames[offset:end])
	return result
}

func (p *Proxy) ClearWSFrames() {
	p.wsFramesMu.Lock()
	defer p.wsFramesMu.Unlock()
	p.wsFrames = nil
}

func (p *Proxy) addWSFrame(frame *WSFrame) {
	p.wsFramesMu.Lock()
	defer p.wsFramesMu.Unlock()
	p.wsFrames = append(p.wsFrames, frame)
	if len(p.wsFrames) > 1000 {
		p.wsFrames = p.wsFrames[len(p.wsFrames)-1000:]
	}
}

func (p *Proxy) getTransport() *http.Transport {
	p.transportMu.RLock()
	if t := p.cachedTransport; t != nil {
		p.transportMu.RUnlock()
		return t
	}
	p.transportMu.RUnlock()

	p.transportMu.Lock()
	defer p.transportMu.Unlock()
	// Double-check after acquiring write lock.
	if p.cachedTransport != nil {
		return p.cachedTransport
	}

	tlsCfg := &tls.Config{InsecureSkipVerify: !p.upstreamTLSVerify}
	if p.upstreamCAs != nil {
		tlsCfg = &tls.Config{RootCAs: p.upstreamCAs, InsecureSkipVerify: !p.upstreamTLSVerify}
	}
	// mTLS: present client certificate to upstream targets.
	if p.clientCert != nil {
		tlsCfg.Certificates = []tls.Certificate{*p.clientCert}
	}

	maxIdle := 100
	if p.maxIdleConns > 0 {
		maxIdle = p.maxIdleConns
	}
	maxIdlePerHost := 10
	if p.maxIdleConnsPerHost > 0 {
		maxIdlePerHost = p.maxIdleConnsPerHost
	}
	idleTimeout := 90 * time.Second
	if p.idleConnTimeout > 0 {
		idleTimeout = p.idleConnTimeout
	}

	t := &http.Transport{
		TLSClientConfig:     tlsCfg,
		MaxIdleConns:        maxIdle,
		MaxIdleConnsPerHost: maxIdlePerHost,
		IdleConnTimeout:     idleTimeout,
	}
	// Route name resolution through custom DNS or HostOverrides when configured.
	p.mu.RLock()
	customDNS := p.dnsServer
	hasOverrides := len(p.hostOverrides) > 0
	hasHostCerts := len(p.hostClientCerts) > 0
	p.mu.RUnlock()
	if customDNS != "" || hasOverrides {
		t.DialContext = p.dialContextWithOverrides
	}
	if hasHostCerts {
		var parsedUpstream *url.URL
		if p.upstreamProxy != "" {
			if pu, perr := url.Parse(p.upstreamProxy); perr == nil {
				parsedUpstream = pu
			}
		}
		t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var rawConn net.Conn
			var err error
			if parsedUpstream != nil {
				rawConn, err = p.dialViaUpstreamProxy(ctx, parsedUpstream, addr)
			} else {
				rawConn, err = p.dialContextWithOverrides(ctx, network, addr)
			}
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(addr)
			cfg := tlsCfg.Clone()
			if cfg.ServerName == "" {
				cfg.ServerName = host
			}
			if cert, ok := p.matchClientCert(addr); ok {
				cfg.Certificates = []tls.Certificate{cert}
			}
			tlsConn := tls.Client(rawConn, cfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		}
	}
	if p.upstreamProxy != "" {
		proxyURL, err := url.Parse(p.upstreamProxy)
		if err == nil {
			t.Proxy = http.ProxyURL(proxyURL)
		}
	}
	// Enable HTTP/2 for upstream connections
	if err := http2.ConfigureTransport(t); err != nil {
		p.logger.Printf("HTTP/2 configuration warning: %v", err)
	}
	p.cachedTransport = t
	return p.cachedTransport
}

// resetTransport closes idle connections on the current transport and clears
// the cache so the next getTransport call creates a fresh one.
func (p *Proxy) resetTransport() {
	p.transportMu.Lock()
	defer p.transportMu.Unlock()
	if p.cachedTransport != nil {
		p.cachedTransport.CloseIdleConnections()
		p.cachedTransport = nil
	}
}

func (p *Proxy) dialViaUpstream(target string) (net.Conn, error) {
	proxyURL, err := url.Parse(p.upstreamProxy)
	if err != nil {
		return nil, err
	}

	// SOCKS4/SOCKS5 upstream proxy support.
	proxyType := p.upstreamProxyType
	if proxyType == "" {
		// Auto-detect from URL scheme.
		switch proxyURL.Scheme {
		case "socks5", "socks5h":
			proxyType = "socks5"
		case "socks4", "socks4a":
			proxyType = "socks4" // will be rejected below with clear error
		default:
			proxyType = "http"
		}
	}

	if proxyType == "socks4" || proxyType == "socks4a" {
		return nil, fmt.Errorf("SOCKS4 is not supported; use SOCKS5 (socks5://) instead")
	}
	if proxyType == "socks5" {
		var auth *proxy.Auth
		if proxyURL.User != nil {
			pw, _ := proxyURL.User.Password()
			auth = &proxy.Auth{
				User:     proxyURL.User.Username(),
				Password: pw,
			}
		}
		proxyAddr := proxyURL.Host
		if !strings.Contains(proxyAddr, ":") {
			proxyAddr += ":1080"
		}
		dialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, &net.Dialer{
			Timeout: p.getDialTimeout(),
		})
		if err != nil {
			return nil, fmt.Errorf("socks5 proxy setup: %w", err)
		}
		return dialer.Dial("tcp", target)
	}

	// HTTP CONNECT proxy (default).
	proxyAddr := proxyURL.Host
	if !strings.Contains(proxyAddr, ":") {
		proxyAddr += ":8080"
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, p.getDialTimeout())
	if err != nil {
		return nil, err
	}

	// Include Proxy-Authorization if credentials are in the URL.
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if proxyURL.User != nil {
		pw, _ := proxyURL.User.Password()
		creds := proxyURL.User.Username() + ":" + pw
		encoded := base64Encode(creds)
		connectReq += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", encoded)
	}
	connectReq += "\r\n"

	_, err = conn.Write([]byte(connectReq))
	if err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT returned %d", resp.StatusCode)
	}
	return conn, nil
}

// base64Encode is a minimal base64 encoder for proxy auth.
func base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}
