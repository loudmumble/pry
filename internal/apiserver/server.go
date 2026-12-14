// Package apiserver provides a REST API server for programmatic access to pry's
// core capabilities: proxy control, repeater, scanner, crawler, tracker,
// encoder/decoder, and report generation.
package apiserver

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/loudmumble/pry/internal/report"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/tracker"
)

// Server is the REST API server wrapping pry's internal packages.
type Server struct {
	proxy     *proxy.Proxy
	historyDB *proxy.HistoryDB
	tracker   *tracker.Tracker
	mux       *http.ServeMux
	server    *http.Server
	port      int
	addr      string
	mu        sync.Mutex

	lastScanFindings []scanner.Finding
	lastScanMu       sync.Mutex

	// token must accompany every request as "Authorization: Bearer <token>".
	// Without it any web page open in the user's browser could drive the API
	// on localhost: start the proxy, scan arbitrary hosts, read history.
	token string
	// allowedOrigins are the browser origins allowed to call the API (CORS).
	// Empty means no cross-origin browser access.
	allowedOrigins map[string]bool
}

// New creates a new API server on the given address and port.
func New(port int, addr string) *Server {
	s := &Server{
		port:           port,
		addr:           addr,
		mux:            http.NewServeMux(),
		token:          randomToken(),
		allowedOrigins: map[string]bool{},
	}
	s.registerRoutes()
	return s
}

func randomToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic("apiserver: no randomness for the API token: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// Token is the bearer token clients must send.
func (s *Server) Token() string { return s.token }

// SetToken replaces the generated token (e.g. from PRY_API_TOKEN). An empty
// token is ignored: the API is never left open.
func (s *Server) SetToken(token string) {
	if token = strings.TrimSpace(token); token != "" {
		s.token = token
	}
}

// SetAllowedOrigins lists browser origins (scheme://host[:port]) allowed to
// call the API from a web page.
func (s *Server) SetAllowedOrigins(origins []string) {
	s.allowedOrigins = map[string]bool{}
	for _, o := range origins {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			s.allowedOrigins[o] = true
		}
	}
}

// Handler is the full request pipeline: CORS, then host and token checks.
func (s *Server) Handler() http.Handler {
	return s.corsMiddleware(s.authMiddleware(s.mux))
}

// authMiddleware rejects requests without the bearer token, and — when the
// server listens on loopback — requests whose Host is not a loopback name,
// which is how DNS-rebinding pages reach localhost services.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isLoopback(s.addr) && !isLoopbackHost(r.Host) {
			jsonError(w, "host not allowed", http.StatusForbidden)
			return
		}
		authHeader := r.Header.Get("Authorization")
		got, hasBearer := strings.CutPrefix(authHeader, "Bearer ")
		got = strings.TrimSpace(got)
		if !hasBearer || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="pry"`)
			jsonError(w, "missing or wrong API token (Authorization: Bearer <token>)", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isLoopback reports whether the listen address only accepts local
// connections. An empty address listens on every interface.
func isLoopback(addr string) bool {
	if strings.EqualFold(addr, "localhost") {
		return true
	}
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Start begins listening for HTTP requests. It blocks until the server is
// stopped or encounters a fatal error.
func (s *Server) Start() error {
	listenAddr := fmt.Sprintf("%s:%d", s.addr, s.port)
	s.server = &http.Server{
		Addr:              listenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s.server.ListenAndServe()
}

// Stop gracefully shuts down the API server.
func (s *Server) Stop() error {
	// Stop the proxy if it was started via the API.
	s.mu.Lock()
	if s.proxy != nil {
		_ = s.proxy.Stop()
		s.proxy = nil
	}
	if s.historyDB != nil {
		_ = s.historyDB.Close()
		s.historyDB = nil
	}
	if s.tracker != nil {
		s.tracker.Close()
		s.tracker = nil
	}
	s.mu.Unlock()

	if s.server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.server.Shutdown(ctx)
}

// corsMiddleware answers browsers for the configured origins only. A
// wildcard would let any page the user visits read the API's responses.
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && s.allowedOrigins[origin]
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions && origin != "" {
			if allowed {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/proxy/start", s.handleProxyStart)
	s.mux.HandleFunc("/api/proxy/stop", s.handleProxyStop)
	s.mux.HandleFunc("/api/repeat", s.handleRepeat)
	s.mux.HandleFunc("/api/scan", s.handleScan)
	s.mux.HandleFunc("/api/scan/findings", s.handleScanFindings)
	s.mux.HandleFunc("/api/crawl", s.handleCrawl)
	s.mux.HandleFunc("/api/history", s.handleHistory)
	s.mux.HandleFunc("/api/tracker/issues", s.handleTrackerIssues)
	s.mux.HandleFunc("/api/encode", s.handleEncode)
	s.mux.HandleFunc("/api/decode", s.handleDecode)
	s.mux.HandleFunc("/api/report", s.handleReport)
}

// --- JSON helpers ---

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func jsonOK(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// --- Handlers ---

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	status := map[string]interface{}{
		"server":        "running",
		"proxy_running": false,
		"request_count": 0,
	}
	if s.proxy != nil {
		ps := s.proxy.Status()
		status["proxy_running"] = ps["running"]
		status["request_count"] = ps["requestCount"]
	}
	jsonOK(w, status)
}

// proxyStartRequestBody is the optional JSON body for POST /api/proxy/start.
type proxyStartRequestBody struct {
	Port     int      `json:"port"`     // default 8888
	Addr     string   `json:"addr"`     // default 127.0.0.1
	Upstream string   `json:"upstream"` // upstream proxy URL (http:// or socks5://)
	Scope    []string `json:"scope"`    // include regexes; other hosts pass through unrecorded
}

func (s *Server) handleProxyStart(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.proxy != nil {
		ps := s.proxy.Status()
		if running, ok := ps["running"].(bool); ok && running {
			jsonError(w, "proxy already running", http.StatusConflict)
			return
		}
	}

	// The body is optional: without one the proxy listens on 127.0.0.1:8888.
	var body proxyStartRequestBody
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err != io.EOF {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.Port < 0 || body.Port > 65535 {
		jsonError(w, "port must be between 1 and 65535", http.StatusBadRequest)
		return
	}
	if body.Upstream != "" {
		if u, err := url.Parse(body.Upstream); err != nil || u.Scheme == "" || u.Host == "" {
			jsonError(w, "upstream must be a proxy URL such as http://host:port or socks5://host:port", http.StatusBadRequest)
			return
		}
	}
	scope := proxy.NewScope()
	for _, pattern := range body.Scope {
		if err := scope.AddInclude(pattern); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	homeDir, _ := os.UserHomeDir()
	caDir := filepath.Join(homeDir, ".pry")
	ca, err := proxy.LoadOrCreateCA(caDir)
	if err != nil {
		jsonError(w, fmt.Sprintf("failed to initialize CA: %v", err), http.StatusInternalServerError)
		return
	}

	opts := []proxy.Option{proxy.WithCA(ca)}
	if body.Port != 0 {
		opts = append(opts, proxy.WithPort(body.Port))
	}
	if body.Addr != "" {
		opts = append(opts, proxy.WithAddr(body.Addr))
	}
	if body.Upstream != "" {
		opts = append(opts, proxy.WithUpstreamProxy(body.Upstream))
	}
	if len(body.Scope) > 0 {
		opts = append(opts, proxy.WithScope(scope))
	}
	if db, dbErr := proxy.OpenHistoryDB(); dbErr == nil {
		s.historyDB = db
		opts = append(opts, proxy.WithHistoryDB(db))
	}

	p := proxy.New(opts...)
	if len(body.Scope) > 0 {
		p.SetScopeEnforced(true)
	}
	if err := p.Start(); err != nil {
		if s.historyDB != nil {
			_ = s.historyDB.Close()
			s.historyDB = nil
		}
		jsonError(w, fmt.Sprintf("failed to start proxy: %v", err), http.StatusInternalServerError)
		return
	}

	s.proxy = p
	jsonOK(w, map[string]interface{}{
		"status":  "started",
		"address": p.ListenAddr(),
	})
}

func (s *Server) handleProxyStop(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.proxy == nil {
		jsonError(w, "proxy not running", http.StatusConflict)
		return
	}
	if err := s.proxy.Stop(); err != nil {
		jsonError(w, fmt.Sprintf("failed to stop proxy: %v", err), http.StatusInternalServerError)
		return
	}
	s.proxy = nil
	jsonOK(w, map[string]string{"status": "stopped"})
}

// repeatRequestBody is the JSON body for POST /api/repeat.
type repeatRequestBody struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Timeout int               `json:"timeout"`
}

func (s *Server) handleRepeat(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var body repeatRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.URL == "" {
		jsonError(w, "url is required", http.StatusBadRequest)
		return
	}
	if body.Timeout > 60 {
		body.Timeout = 60
	}

	rr := proxy.RepeatRequest{
		Method:  body.Method,
		URL:     body.URL,
		Headers: body.Headers,
		Body:    body.Body,
		Timeout: body.Timeout,
	}
	resp, err := proxy.Repeat(rr)
	if err != nil {
		jsonError(w, fmt.Sprintf("request failed: %v", err), http.StatusBadGateway)
		return
	}
	jsonOK(w, resp)
}

// scanRequestBody is the JSON body for POST /api/scan.
type scanRequestBody struct {
	URL        string `json:"url"`
	Profile    string `json:"profile"`
	AuthHeader string `json:"auth_header"`
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body scanRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.URL == "" {
		jsonError(w, "url is required", http.StatusBadRequest)
		return
	}

	if !strings.HasPrefix(body.URL, "http://") && !strings.HasPrefix(body.URL, "https://") {
		body.URL = "http://" + body.URL
	}

	sc := scanner.New(10, 10*time.Second)

	if body.AuthHeader != "" {
		sc.SetAuth(&scanner.AuthConfig{
			Headers: map[string]string{"Authorization": body.AuthHeader},
		})
	}

	var findings []scanner.Finding
	if body.Profile != "" {
		var err error
		findings, err = sc.ScanWithProfile(body.URL, body.Profile)
		if err != nil {
			jsonError(w, fmt.Sprintf("scan failed: %v", err), http.StatusBadRequest)
			return
		}
	} else {
		findings = sc.Scan(body.URL)
	}

	s.lastScanMu.Lock()
	s.lastScanFindings = findings
	s.lastScanMu.Unlock()

	jsonOK(w, map[string]interface{}{
		"status":   "complete",
		"findings": len(findings),
		"results":  findings,
	})
}

func (s *Server) handleScanFindings(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	s.lastScanMu.Lock()
	findings := s.lastScanFindings
	s.lastScanMu.Unlock()

	if findings == nil {
		findings = []scanner.Finding{}
	}
	jsonOK(w, findings)
}

// crawlRequestBody is the JSON body for POST /api/crawl.
type crawlRequestBody struct {
	URL      string `json:"url"`
	Depth    int    `json:"depth"`
	MaxPages int    `json:"max_pages"`
}

func (s *Server) handleCrawl(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body crawlRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.URL == "" {
		jsonError(w, "url is required", http.StatusBadRequest)
		return
	}

	depth := body.Depth
	if depth <= 0 {
		depth = 3
	} else if depth > 10 {
		depth = 10
	}
	maxPages := body.MaxPages
	if maxPages <= 0 {
		maxPages = 100
	} else if maxPages > 1000 {
		maxPages = 1000
	}

	cfg := crawler.CrawlConfig{
		Seeds:       []string{body.URL},
		MaxDepth:    depth,
		MaxPages:    maxPages,
		Concurrency: 5,
		Timeout:     10 * time.Second,
	}
	c := crawler.New(cfg)

	var results []crawler.CrawlResult
	graph, err := c.StartWithCallback(r.Context(), func(cr crawler.CrawlResult) {
		results = append(results, cr)
	})
	if err != nil {
		jsonError(w, fmt.Sprintf("crawl failed: %v", err), http.StatusInternalServerError)
		return
	}

	nodeCount := 0
	if graph != nil {
		nodeCount = len(graph.Nodes)
	}
	jsonOK(w, map[string]interface{}{
		"status":  "complete",
		"pages":   nodeCount,
		"results": results,
	})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	limit := 50
	offset := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
			if limit > 500 {
				limit = 500
			}
		}
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}

	s.mu.Lock()
	p := s.proxy
	s.mu.Unlock()

	if p != nil {
		entries := p.History(limit, offset)
		if entries == nil {
			entries = []*proxy.RequestEntry{}
		}
		jsonOK(w, entries)
		return
	}

	// Fall back to persisted ~/.pry/history.db so CLI/GUI proxy history is visible.
	if db, err := proxy.OpenHistoryDB(); err == nil {
		defer db.Close()
		if entries, err := db.GetEntries(limit, offset); err == nil {
			if entries == nil {
				entries = []*proxy.RequestEntry{}
			}
			jsonOK(w, entries)
			return
		}
	}
	jsonOK(w, []interface{}{})
}

// openTracker opens ~/.pry/tracker.db once and keeps it for later requests.
func (s *Server) openTracker() (*tracker.Tracker, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tracker == nil {
		homeDir, _ := os.UserHomeDir()
		t, err := tracker.OpenTracker(filepath.Join(homeDir, ".pry", "tracker.db"))
		if err != nil {
			return nil, err
		}
		s.tracker = t
	}
	return s.tracker, nil
}

func (s *Server) handleTrackerIssues(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	t, err := s.openTracker()
	if err != nil {
		jsonError(w, fmt.Sprintf("failed to open tracker: %v", err), http.StatusInternalServerError)
		return
	}

	issues, err := t.ListIssues(tracker.IssueFilter{}, 100, 0)
	if err != nil {
		jsonError(w, fmt.Sprintf("failed to list issues: %v", err), http.StatusInternalServerError)
		return
	}
	jsonOK(w, issues)
}

// encodeRequestBody is the JSON body for POST /api/encode and /api/decode.
type encodeRequestBody struct {
	Input    string `json:"input"`
	Encoding string `json:"encoding"`
}

func (s *Server) handleEncode(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var body encodeRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.Input == "" {
		jsonError(w, "input is required", http.StatusBadRequest)
		return
	}
	encoding := body.Encoding
	if encoding == "" {
		encoding = "base64"
	}

	result, err := proxy.Encode(body.Input, encoding)
	if err != nil {
		jsonError(w, fmt.Sprintf("encode failed: %v", err), http.StatusBadRequest)
		return
	}
	jsonOK(w, map[string]string{"result": result})
}

func (s *Server) handleDecode(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var body encodeRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.Input == "" {
		jsonError(w, "input is required", http.StatusBadRequest)
		return
	}
	encoding := body.Encoding
	if encoding == "" {
		encoding = "base64"
	}

	result, err := proxy.Decode(body.Input, encoding)
	if err != nil {
		jsonError(w, fmt.Sprintf("decode failed: %v", err), http.StatusBadRequest)
		return
	}
	jsonOK(w, map[string]string{"result": result})
}

// reportRequestBody is the JSON body for POST /api/report.
type reportRequestBody struct {
	Format string          `json:"format"` // html, json, csv
	Issues []tracker.Issue `json:"issues"` // default: tracked issues, false positives left out
	Title  string          `json:"title"`
	Target string          `json:"target"`
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var body reportRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	format := strings.ToLower(body.Format)
	switch format {
	case "":
		format = "json"
	case "json", "html", "csv":
	default:
		jsonError(w, "format must be json, html or csv", http.StatusBadRequest)
		return
	}

	issues := body.Issues
	if issues == nil {
		t, err := s.openTracker()
		if err != nil {
			jsonError(w, fmt.Sprintf("failed to open tracker: %v", err), http.StatusInternalServerError)
			return
		}
		if issues, err = t.ListIssues(tracker.IssueFilter{}, 10000, 0); err != nil {
			jsonError(w, fmt.Sprintf("failed to list issues: %v", err), http.StatusInternalServerError)
			return
		}
		issues = tracker.WithoutFalsePositives(issues)
	}
	if issues == nil {
		issues = []tracker.Issue{}
	}

	data := report.ReportData{
		Config: report.ReportConfig{
			Title:           body.Title,
			Target:          body.Target,
			IncludeEvidence: true,
		},
		Issues:     issues,
		ScanDate:   time.Now(),
		Statistics: report.ComputeStats(issues),
	}

	switch format {
	case "html":
		out, err := report.GenerateHTML(data)
		if err != nil {
			jsonError(w, fmt.Sprintf("report generation failed: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write(out)

	case "csv":
		out, err := report.GenerateCSV(issues)
		if err != nil {
			jsonError(w, fmt.Sprintf("report generation failed: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/csv")
		w.Write(out)

	default:
		out, err := report.GenerateJSON(data)
		if err != nil {
			jsonError(w, fmt.Sprintf("report generation failed: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}
}
