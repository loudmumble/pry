package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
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
	if len(got) != 2 {
		t.Fatalf("expected 2 patterns, got %d", len(got))
	}
	if got[0] != "example\\.com" {
		t.Errorf("expected first pattern example\\.com, got %s", got[0])
	}
	if got[1] != ".*\\.test\\.com" {
		t.Errorf("expected second pattern .*\\.test\\.com, got %s", got[1])
	}
}

func TestProxyScopeNilScope(t *testing.T) {
	p := New()
	got := p.ScopePatterns()
	if got != nil {
		t.Errorf("expected nil when no scope set, got %v", got)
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

func TestWithHTTP2Option(t *testing.T) {
	p := New()
	if !p.http2Enabled {
		t.Error("expected http2Enabled true by default")
	}

	p2 := New(WithHTTP2(false))
	if p2.http2Enabled {
		t.Error("expected http2Enabled false when set")
	}
}

func TestHTTP2ALPNNegotiation(t *testing.T) {
	ca, err := generateCA()
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Proto", r.Proto)
		fmt.Fprint(w, "h2-backend-ok")
	}))
	backend.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	backend.StartTLS()
	defer backend.Close()

	backendURL, _ := url.Parse(backend.URL)
	backendHost := backendURL.Host

	p := New(WithAddr("127.0.0.1"), WithPort(0), WithCA(ca), WithHTTP2(true))
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	proxyAddr := p.ListenAddr()

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backendHost, backendHost)
	conn.Write([]byte(connectReq))

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT returned %d", resp.StatusCode)
	}

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer tlsConn.Close()

	negotiated := tlsConn.ConnectionState().NegotiatedProtocol
	if negotiated != "h2" {
		t.Errorf("expected h2 negotiated, got %q", negotiated)
	}
}

func TestHTTP2ALPNDisabled(t *testing.T) {
	ca, err := generateCA()
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	backend.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	backend.StartTLS()
	defer backend.Close()

	backendURL, _ := url.Parse(backend.URL)
	backendHost := backendURL.Host

	p := New(WithAddr("127.0.0.1"), WithPort(0), WithCA(ca), WithHTTP2(false))
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backendHost, backendHost)
	conn.Write([]byte(connectReq))

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	resp.Body.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer tlsConn.Close()

	negotiated := tlsConn.ConnectionState().NegotiatedProtocol
	if negotiated == "h2" {
		t.Error("expected h2 NOT negotiated when HTTP/2 disabled")
	}
}

func TestHTTP2MITMForwarding(t *testing.T) {
	ca, err := generateCA()
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "reached")
		fmt.Fprint(w, "h2-response-body")
	}))
	backend.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	backend.StartTLS()
	defer backend.Close()

	backendURL, _ := url.Parse(backend.URL)
	backendHost := backendURL.Host

	p := New(WithAddr("127.0.0.1"), WithPort(0), WithCA(ca), WithHTTP2(true))
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backendHost, backendHost)
	conn.Write([]byte(connectReq))

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("CONNECT response: %v", err)
	}
	resp.Body.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer tlsConn.Close()

	h2Transport := &http2.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return tlsConn, nil
		},
	}

	h2Client := &http.Client{Transport: h2Transport, Timeout: 5 * time.Second}
	h2Resp, err := h2Client.Get("https://" + backendHost + "/test-path")
	if err != nil {
		t.Fatalf("h2 request: %v", err)
	}
	defer h2Resp.Body.Close()

	body, _ := io.ReadAll(h2Resp.Body)
	if string(body) != "h2-response-body" {
		t.Errorf("expected 'h2-response-body', got %q", string(body))
	}

	time.Sleep(50 * time.Millisecond)
	if p.HistoryCount() < 1 {
		t.Error("expected h2 request captured in history")
	}

	entries := p.History(10, 0)
	found := false
	for _, e := range entries {
		if e.Protocol == "h2" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected entry with protocol 'h2' in history")
	}
}

func TestWSFrameInterception(t *testing.T) {
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isWebSocketUpgrade(r) {
			http.Error(w, "not ws", 400)
			return
		}

		key := r.Header.Get("Sec-WebSocket-Key")
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Sec-WebSocket-Accept", ComputeAcceptKey(key))
		w.WriteHeader(http.StatusSwitchingProtocols)

		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, bufrw, _ := hj.Hijack()
		defer conn.Close()
		bufrw.Flush()

		for {
			_, payload, _, err := readWebSocketFrame(conn)
			if err != nil {
				return
			}
			echo := buildWebSocketFrame(0x1, payload, false)
			conn.Write(echo)
		}
	}))
	defer wsServer.Close()

	p := New(WithAddr("127.0.0.1"), WithPort(0))

	var interceptedFrames []*WSFrame
	var mu sync.Mutex

	p.SetWSInterceptEnabled(true)
	p.SetWSInterceptHandler(func(frame *WSFrame) WSInterceptDecision {
		mu.Lock()
		interceptedFrames = append(interceptedFrames, frame)
		mu.Unlock()

		if string(frame.Payload) == "drop-me" {
			return WSInterceptDecision{Action: WSDrop}
		}
		if string(frame.Payload) == "modify-me" {
			return WSInterceptDecision{Action: WSForward, ModifiedPayload: []byte("modified-payload")}
		}
		return WSInterceptDecision{Action: WSForward}
	})

	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	backendURL, _ := url.Parse(wsServer.URL)
	backendHost := backendURL.Host

	proxyConn, err := net.DialTimeout("tcp", p.ListenAddr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer proxyConn.Close()

	wsReq := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", backendHost)
	proxyConn.Write([]byte(wsReq))

	reader := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read WS response: %v", err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}

	sendTextFrame := func(msg string) {
		frame := buildWebSocketFrame(0x1, []byte(msg), true)
		proxyConn.Write(frame)
	}

	readTextFrame := func() (string, error) {
		_, payload, _, err := readWebSocketFrame(reader)
		if err != nil {
			return "", err
		}
		return string(payload), nil
	}

	sendTextFrame("hello")
	got, err := readTextFrame()
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if got != "hello" {
		t.Errorf("expected 'hello' echo, got %q", got)
	}

	sendTextFrame("modify-me")
	got, err = readTextFrame()
	if err != nil {
		t.Fatalf("read modified echo: %v", err)
	}
	if got != "modified-payload" {
		t.Errorf("expected 'modified-payload' echo, got %q", got)
	}

	sendTextFrame("drop-me")
	proxyConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	_, err = readTextFrame()
	if err == nil {
		t.Error("expected timeout/error for dropped frame, but got a response")
	}
	proxyConn.SetReadDeadline(time.Time{})

	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	interceptCount := len(interceptedFrames)
	mu.Unlock()

	if interceptCount < 3 {
		t.Errorf("expected at least 3 intercepted frames (hello, modify-me, drop-me), got %d", interceptCount)
	}

	wsFrames := p.GetWSFrames(100, 0)
	if len(wsFrames) < 3 {
		t.Errorf("expected at least 3 stored WS frames, got %d", len(wsFrames))
	}

	foundDropped := false
	for _, f := range wsFrames {
		if f.Dropped {
			foundDropped = true
			break
		}
	}
	if !foundDropped {
		t.Error("expected at least one dropped frame in history")
	}
}

func TestWSFrameHistory(t *testing.T) {
	p := New()

	for i := 0; i < 5; i++ {
		p.addWSFrame(&WSFrame{
			ID:        fmt.Sprintf("wsf-%d", i),
			Direction: "client→server",
			Opcode:    0x1,
			OpcodeStr: "text",
			Payload:   []byte(fmt.Sprintf("msg-%d", i)),
			Timestamp: time.Now(),
			URL:       "ws://test.com/ws",
		})
	}

	frames := p.GetWSFrames(3, 0)
	if len(frames) != 3 {
		t.Errorf("expected 3 frames, got %d", len(frames))
	}
	if frames[0].ID != "wsf-0" {
		t.Errorf("expected wsf-0, got %s", frames[0].ID)
	}

	frames = p.GetWSFrames(10, 3)
	if len(frames) != 2 {
		t.Errorf("expected 2 frames from offset 3, got %d", len(frames))
	}

	frames = p.GetWSFrames(10, 100)
	if len(frames) != 0 {
		t.Errorf("expected 0 frames from offset 100, got %d", len(frames))
	}

	p.ClearWSFrames()
	frames = p.GetWSFrames(10, 0)
	if len(frames) != 0 {
		t.Errorf("expected 0 after clear, got %d", len(frames))
	}
}

func TestWSFrameHistoryRingBuffer(t *testing.T) {
	p := New()
	for i := 0; i < 1050; i++ {
		p.addWSFrame(&WSFrame{
			ID:        fmt.Sprintf("wsf-%d", i),
			Direction: "client→server",
			Opcode:    0x1,
			OpcodeStr: "text",
			Payload:   []byte("x"),
			Timestamp: time.Now(),
			URL:       "ws://test.com/ws",
		})
	}

	frames := p.GetWSFrames(2000, 0)
	if len(frames) != 1000 {
		t.Errorf("expected ring buffer capped at 1000, got %d", len(frames))
	}

	if frames[0].ID != "wsf-50" {
		t.Errorf("expected oldest frame wsf-50 (first 50 evicted), got %s", frames[0].ID)
	}
}

func TestBuildWebSocketFrame(t *testing.T) {
	payload := []byte("hello world")
	frame := buildWebSocketFrame(0x1, payload, false)

	opcode, decoded, _, err := readWebSocketFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("read back frame: %v", err)
	}
	if opcode != 0x1 {
		t.Errorf("expected opcode 1, got %d", opcode)
	}
	if string(decoded) != "hello world" {
		t.Errorf("expected 'hello world', got %q", string(decoded))
	}

	maskedFrame := buildWebSocketFrame(0x1, payload, true)
	opcode, decoded, _, err = readWebSocketFrame(bytes.NewReader(maskedFrame))
	if err != nil {
		t.Fatalf("read masked frame: %v", err)
	}
	if opcode != 0x1 {
		t.Errorf("expected opcode 1, got %d", opcode)
	}
	if string(decoded) != "hello world" {
		t.Errorf("expected 'hello world' from masked frame, got %q", string(decoded))
	}

	bigPayload := make([]byte, 300)
	for i := range bigPayload {
		bigPayload[i] = 'A'
	}
	frame = buildWebSocketFrame(0x2, bigPayload, false)
	opcode, decoded, _, err = readWebSocketFrame(bytes.NewReader(frame))
	if err != nil {
		t.Fatalf("read big frame: %v", err)
	}
	if opcode != 0x2 {
		t.Errorf("expected opcode 2, got %d", opcode)
	}
	if len(decoded) != 300 {
		t.Errorf("expected 300 byte payload, got %d", len(decoded))
	}
}

func TestWSInterceptSetters(t *testing.T) {
	p := New()
	p.SetWSInterceptEnabled(true)

	p.mu.RLock()
	enabled := p.wsInterceptEnabled
	p.mu.RUnlock()
	if !enabled {
		t.Error("expected WS intercept enabled")
	}

	called := false
	p.SetWSInterceptHandler(func(frame *WSFrame) WSInterceptDecision {
		called = true
		return WSInterceptDecision{Action: WSForward}
	})

	p.mu.RLock()
	handler := p.wsInterceptHandler
	p.mu.RUnlock()
	if handler == nil {
		t.Error("expected WS intercept handler to be set")
	}

	handler(&WSFrame{})
	if !called {
		t.Error("expected handler to be called")
	}
}

func newCertPool(cert *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func TestInterceptFilterMatches(t *testing.T) {
	req, _ := http.NewRequest("POST", "http://api.example.com/login", nil)
	req.Header.Set("Content-Type", "application/json")
	const target = "http://api.example.com/login"

	cases := []struct {
		name string
		f    InterceptFilter
		want bool
	}{
		{"empty matches all", InterceptFilter{}, true},
		{"method match (case-insensitive)", InterceptFilter{Method: "post"}, true},
		{"method mismatch", InterceptFilter{Method: "GET"}, false},
		{"host substring", InterceptFilter{Host: "example.com"}, true},
		{"host mismatch", InterceptFilter{Host: "other.com"}, false},
		{"path substring", InterceptFilter{Path: "/login"}, true},
		{"path mismatch", InterceptFilter{Path: "/admin"}, false},
		{"content-type substring", InterceptFilter{ContentType: "json"}, true},
		{"content-type mismatch", InterceptFilter{ContentType: "xml"}, false},
		{"combined all match", InterceptFilter{Method: "POST", Host: "api", Path: "/login", ContentType: "json"}, true},
		{"combined one fails", InterceptFilter{Method: "POST", Path: "/admin"}, false},
	}
	for _, tc := range cases {
		if got := tc.f.matches(req, target); got != tc.want {
			t.Errorf("%s: matches=%v want %v", tc.name, got, tc.want)
		}
	}
}

func TestShouldInterceptWithFilters(t *testing.T) {
	p := New()
	p.SetIntercept(true)
	req, _ := http.NewRequest("GET", "http://x.test/page", nil)

	// No filters: any in-scope request is intercepted.
	if !p.shouldIntercept(req, "http://x.test/page") {
		t.Fatal("expected intercept with no filters")
	}

	// Filter that does not match must exclude the request.
	p.SetInterceptFilters([]InterceptFilter{{Method: "POST"}})
	if p.shouldIntercept(req, "http://x.test/page") {
		t.Error("expected non-match filter to exclude GET request")
	}

	// Matching filter intercepts.
	p.SetInterceptFilters([]InterceptFilter{{Method: "GET", Path: "/page"}})
	if !p.shouldIntercept(req, "http://x.test/page") {
		t.Error("expected matching filter to intercept")
	}
}

func TestNormalizeDNSServer(t *testing.T) {
	cases := map[string]string{
		"":             "",
		"8.8.8.8":      "8.8.8.8:53",
		"8.8.8.8:53":   "8.8.8.8:53",
		"1.1.1.1:5353": "1.1.1.1:5353",
		"  9.9.9.9  ":  "9.9.9.9:53",
	}
	for in, want := range cases {
		if got := normalizeDNSServer(in); got != want {
			t.Errorf("normalizeDNSServer(%q)=%q want %q", in, got, want)
		}
	}
}

func TestProxyCookieJar(t *testing.T) {
	p := New()

	// Disabled by default: no cookie injected.
	req, _ := http.NewRequest("GET", "http://jar.test/", nil)
	p.applyJarToRequest(req)
	if req.Header.Get("Cookie") != "" {
		t.Error("no cookie should be added when jar disabled")
	}

	p.SetCookieJarEnabled(true)

	// Harvest a Set-Cookie from a response.
	u, _ := url.Parse("http://jar.test/login")
	resp := &http.Response{Header: http.Header{"Set-Cookie": {"sid=abc123; Path=/"}}}
	p.harvestCookies(u, resp)

	// Subsequent same-host request gets the cookie injected.
	req2, _ := http.NewRequest("GET", "http://jar.test/dashboard", nil)
	p.applyJarToRequest(req2)
	if got := req2.Header.Get("Cookie"); got != "sid=abc123" {
		t.Errorf("expected injected cookie sid=abc123, got %q", got)
	}

	// A request that already carries a Cookie header is left untouched.
	req3, _ := http.NewRequest("GET", "http://jar.test/x", nil)
	req3.Header.Set("Cookie", "client=set")
	p.applyJarToRequest(req3)
	if got := req3.Header.Get("Cookie"); got != "client=set" {
		t.Errorf("client cookie must not be overridden, got %q", got)
	}
}

type sessionRoundTripper func(*http.Request) (*http.Response, error)

func (f sessionRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRoundTripWithSession(t *testing.T) {
	p := New()
	calls := 0
	rt := sessionRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}}, nil
	})
	req, _ := http.NewRequest("GET", "http://x.test/", nil)

	// No hook installed: plain round trip.
	if resp, err := p.roundTripWithSession(rt, req); err != nil || resp.StatusCode != 200 || calls != 1 {
		t.Fatalf("plain round trip: calls=%d err=%v", calls, err)
	}

	// Hook that retries once: doRequest invoked twice.
	hookCalls := 0
	p.SetSessionHook(func(r *http.Request, do func(*http.Request) (*http.Response, error)) (*http.Response, error) {
		hookCalls++
		_, _ = do(r)
		return do(r)
	})
	calls = 0
	if _, err := p.roundTripWithSession(rt, req); err != nil || hookCalls != 1 || calls != 2 {
		t.Fatalf("hooked round trip: hookCalls=%d calls=%d err=%v", hookCalls, calls, err)
	}

	// Clearing the hook restores plain behavior.
	p.SetSessionHook(nil)
	calls = 0
	if _, err := p.roundTripWithSession(rt, req); err != nil || calls != 1 {
		t.Fatalf("cleared hook: calls=%d err=%v", calls, err)
	}
}

// --- Custom DNS resolution test ---

func parseDNSQName(msg []byte, off int) (string, int) {
	var sb strings.Builder
	for off < len(msg) {
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(msg) {
			return sb.String(), off
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[off : off+l])
		off += l
	}
	return sb.String(), off
}

// startStubDNS starts a minimal UDP DNS server that answers A queries with
// 127.0.0.1 (and AAAA with no records), recording the most recent queried name.
func startStubDNS(t *testing.T) (addr string, lastName func() string) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stub DNS listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	var mu sync.Mutex
	var name string
	go func() {
		buf := make([]byte, 512)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			q := make([]byte, n)
			copy(q, buf[:n])
			qname, nameEnd := parseDNSQName(q, 12)
			if nameEnd+4 > len(q) {
				continue
			}
			qtype := int(q[nameEnd])<<8 | int(q[nameEnd+1])
			questionEnd := nameEnd + 4

			mu.Lock()
			name = qname
			mu.Unlock()

			resp := []byte{q[0], q[1], 0x81, 0x80} // ID + flags (QR, RD, RA, no error)
			if qtype == 1 {                        // A → one answer
				resp = append(resp, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			} else { // AAAA/other → zero answers
				resp = append(resp, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
			}
			resp = append(resp, q[12:questionEnd]...) // echo question
			if qtype == 1 {
				resp = append(resp,
					0xC0, 0x0C, // name pointer to question
					0x00, 0x01, // type A
					0x00, 0x01, // class IN
					0x00, 0x00, 0x00, 0x1E, // TTL 30
					0x00, 0x04, // RDLENGTH
					127, 0, 0, 1) // 127.0.0.1
			}
			pc.WriteTo(resp, raddr)
		}
	}()
	return pc.LocalAddr().String(), func() string {
		mu.Lock()
		defer mu.Unlock()
		return name
	}
}

func TestCustomDNSResolution(t *testing.T) {
	dnsAddr, lastName := startStubDNS(t)

	// A local TCP "service" the resolved IP will connect to.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("service listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	_, servicePort, _ := net.SplitHostPort(ln.Addr().String())

	// With a custom DNS server, a name only resolvable by our stub must resolve
	// and connect — proving resolution routes through the configured server.
	p := New()
	p.SetDNSServer(dnsAddr)
	dialer := p.dialerWithResolver()
	if dialer.Resolver == nil {
		t.Fatal("expected a custom resolver when DNS server is configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", "pry-dns-test.invalid:"+servicePort)
	if err != nil {
		t.Fatalf("dial through custom DNS failed: %v", err)
	}
	conn.Close()

	if got := lastName(); got != "pry-dns-test.invalid" {
		t.Errorf("custom DNS server queried %q, want %q", got, "pry-dns-test.invalid")
	}

	// With no custom DNS, the dialer must use the system resolver (nil Resolver).
	if New().dialerWithResolver().Resolver != nil {
		t.Error("expected system resolver (nil) when no custom DNS is configured")
	}
}
