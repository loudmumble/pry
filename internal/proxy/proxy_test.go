package proxy

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNewProxy(t *testing.T) {
	p := New()
	if p == nil {
		t.Fatal("New() returned nil")
	}
	if p.Port() != 8888 {
		t.Errorf("expected default port 8888, got %d", p.Port())
	}
	if p.Running() {
		t.Error("expected proxy to not be running initially")
	}
}

func TestNewProxyWithOptions(t *testing.T) {
	p := New(WithAddr("0.0.0.0"), WithPort(9999))
	if p.Port() != 9999 {
		t.Errorf("expected port 9999, got %d", p.Port())
	}
	if p.Addr() != "0.0.0.0" {
		t.Errorf("expected addr 0.0.0.0, got %s", p.Addr())
	}
}

func TestProxyStartStop(t *testing.T) {
	p := New(WithAddr("127.0.0.1"), WithPort(0))
	err := p.Start()
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if !p.Running() {
		t.Error("expected proxy to be running")
	}

	// Starting again should error
	err = p.Start()
	if err == nil {
		t.Error("expected error on double start")
	}

	err = p.Stop()
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if p.Running() {
		t.Error("expected proxy to not be running after stop")
	}

	// Stopping again should error
	err = p.Stop()
	if err == nil {
		t.Error("expected error on double stop")
	}
}

func TestProxyStartWithPort0(t *testing.T) {
	p := New(WithPort(0))
	err := p.Start()
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer p.Stop()

	addr := p.ListenAddr()
	if addr == "" {
		t.Error("expected non-empty listen address")
	}
}

func TestProxyIntercept(t *testing.T) {
	p := New()
	if p.InterceptEnabled() {
		t.Error("expected intercept off by default")
	}
	p.SetIntercept(true)
	if !p.InterceptEnabled() {
		t.Error("expected intercept on after setting")
	}
	p.SetIntercept(false)
	if p.InterceptEnabled() {
		t.Error("expected intercept off after unsetting")
	}
}

func TestProxyScope(t *testing.T) {
	p := New()
	scope := NewScope()
	scope.AddInclude("example\\.com")
	scope.AddInclude(".*\\.test\\.com")
	p.SetScope(scope)
	got := p.ScopePatterns()
	if got != nil {
		t.Errorf("expected nil from deprecated ScopePatterns, got %v", got)
	}
}

func TestProxyScopeEnforced(t *testing.T) {
	p := New()
	p.SetScopeEnforced(true)
	scope := NewScope()
	scope.AddInclude("example\\.com")
	p.SetScope(scope)

	if !p.MatchesScope("https://example.com/path") {
		t.Error("expected in-scope URL to match")
	}
	if p.MatchesScope("https://other.com/path") {
		t.Error("expected out-of-scope URL to not match")
	}
}

func TestProxyScopeNotEnforced(t *testing.T) {
	p := New()
	p.SetScopeEnforced(false)
	scope := NewScope()
	scope.AddInclude("example\\.com")
	p.SetScope(scope)
	if !p.MatchesScope("https://other.com") {
		t.Error("expected all URLs to match when scope not enforced")
	}
}

func TestProxyScopeEmptyPatterns(t *testing.T) {
	p := New()
	p.SetScopeEnforced(true)
	p.SetScope(NewScope())
	if !p.MatchesScope("https://any.com") {
		t.Error("expected match with empty scope even when enforced")
	}
}

func TestProxyHistory(t *testing.T) {
	p := New()
	p.addHistory(&RequestEntry{ID: "1", Method: "GET", URL: "http://a.com"})
	p.addHistory(&RequestEntry{ID: "2", Method: "POST", URL: "http://b.com"})
	p.addHistory(&RequestEntry{ID: "3", Method: "PUT", URL: "http://c.com"})

	if p.HistoryCount() != 3 {
		t.Errorf("expected 3, got %d", p.HistoryCount())
	}

	h := p.History(2, 0)
	if len(h) != 2 {
		t.Errorf("expected 2 results, got %d", len(h))
	}
	// Most recent first
	if h[0].ID != "3" {
		t.Errorf("expected id 3, got %s", h[0].ID)
	}
}

func TestProxyHistoryByID(t *testing.T) {
	p := New()
	p.addHistory(&RequestEntry{ID: "test-1", Method: "GET", URL: "http://test.com"})

	entry := p.HistoryByID("test-1")
	if entry == nil {
		t.Fatal("expected to find entry")
	}
	if entry.URL != "http://test.com" {
		t.Errorf("expected http://test.com, got %s", entry.URL)
	}

	entry = p.HistoryByID("nonexistent")
	if entry != nil {
		t.Error("expected nil for nonexistent ID")
	}
}

func TestProxyClearHistory(t *testing.T) {
	p := New()
	p.addHistory(&RequestEntry{ID: "1"})
	p.addHistory(&RequestEntry{ID: "2"})
	p.ClearHistory()
	if p.HistoryCount() != 0 {
		t.Errorf("expected 0 after clear, got %d", p.HistoryCount())
	}
}

func TestProxyStatus(t *testing.T) {
	p := New(WithPort(8899))
	status := p.Status()
	if status["running"].(bool) {
		t.Error("expected running=false")
	}
	if status["port"].(int) != 8899 {
		t.Errorf("expected port 8899, got %v", status["port"])
	}
}

func TestProxyHTTPForwarding(t *testing.T) {
	// Create a test backend server
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "passed")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "hello from backend")
	}))
	defer backend.Close()

	// Start proxy on random port
	p := New(WithAddr("127.0.0.1"), WithPort(0))
	err := p.Start()
	if err != nil {
		t.Fatalf("proxy start failed: %v", err)
	}
	defer p.Stop()

	// Make request through proxy
	proxyURL := "http://" + p.ListenAddr()
	transport := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			return url.Parse(proxyURL)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}

	resp, err := client.Get(backend.URL + "/test")
	if err != nil {
		t.Fatalf("request through proxy failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello from backend" {
		t.Errorf("expected 'hello from backend', got %q", string(body))
	}

	// Check history
	time.Sleep(50 * time.Millisecond) // Allow logging
	if p.HistoryCount() < 1 {
		t.Error("expected at least 1 history entry")
	}
}

func TestProxyWithLogger(t *testing.T) {
	var buf strings.Builder
	l := log.New(&buf, "", 0)
	p := New(WithLogger(l))
	if p.logger != l {
		t.Error("expected custom logger to be set")
	}
}

func TestProxyWithUpstreamProxy(t *testing.T) {
	p := New(WithUpstreamProxy("http://proxy.internal:8080"))
	if p.upstreamProxy != "http://proxy.internal:8080" {
		t.Error("expected upstream proxy to be set")
	}
}

func TestProxyHistoryPagination(t *testing.T) {
	p := New()
	for i := 0; i < 10; i++ {
		p.addHistory(&RequestEntry{ID: fmt.Sprintf("req-%d", i)})
	}

	// Page 1: offset 0, limit 3
	page1 := p.History(3, 0)
	if len(page1) != 3 {
		t.Errorf("expected 3, got %d", len(page1))
	}

	// Page 2: offset 3, limit 3
	page2 := p.History(3, 3)
	if len(page2) != 3 {
		t.Errorf("expected 3, got %d", len(page2))
	}

	// Beyond end
	beyond := p.History(3, 20)
	if len(beyond) != 0 {
		t.Errorf("expected 0, got %d", len(beyond))
	}
}

func TestProxyRequestCount(t *testing.T) {
	p := New()
	if p.RequestCount() != 0 {
		t.Errorf("expected 0, got %d", p.RequestCount())
	}
}

func TestProxyListenAddr(t *testing.T) {
	p := New(WithAddr("127.0.0.1"), WithPort(0))
	// Before starting
	addr := p.ListenAddr()
	if addr != "127.0.0.1:0" {
		t.Errorf("expected 127.0.0.1:0, got %s", addr)
	}

	p.Start()
	defer p.Stop()
	addr = p.ListenAddr()
	_, port, _ := net.SplitHostPort(addr)
	if port == "0" {
		t.Error("expected assigned port, got 0")
	}
}
