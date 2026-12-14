package proxy

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// echoHandler answers with the request line and headers it received.
func echoHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"host":    r.Host,
		"path":    r.URL.RequestURI(),
		"headers": r.Header,
		"proto":   r.Proto,
	})
}

type echoed struct {
	Host    string              `json:"host"`
	Path    string              `json:"path"`
	Headers map[string][]string `json:"headers"`
	Proto   string              `json:"proto"`
}

func startMITMProxy(t *testing.T) *Proxy {
	t.Helper()
	ca, err := generateCA()
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	p := New(WithAddr("127.0.0.1"), WithPort(0), WithCA(ca), WithHTTP2(true))
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	t.Cleanup(func() { p.Stop() })
	return p
}

// connectThrough opens a CONNECT tunnel to target and completes TLS with the
// proxy's leaf certificate, offering the given ALPN protocols.
func connectThrough(t *testing.T, p *Proxy, target string, alpn ...string) *tls.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("CONNECT response: %v", err)
	}
	resp.Body.Close()
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: alpn})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	return tlsConn
}

func roundTripHTTP1(t *testing.T, conn net.Conn, rawRequest string) (*http.Response, []byte) {
	t.Helper()
	if _, err := io.WriteString(conn, rawRequest); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body
}

func TestMITMKeepsNonDefaultPort(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(echoHandler))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "https://")

	p := startMITMProxy(t)
	conn := connectThrough(t, p, target, "http/1.1")

	resp, body := roundTripHTTP1(t, conn, "GET /item?id=1 HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var got echoed
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode backend echo: %v (%s)", err, body)
	}
	if got.Host != target {
		t.Errorf("backend saw Host %q, want %q", got.Host, target)
	}

	time.Sleep(50 * time.Millisecond)
	entries := p.History(1, 0)
	if len(entries) != 1 {
		t.Fatalf("history has %d entries, want 1", len(entries))
	}
	if want := "https://" + target + "/item?id=1"; entries[0].URL != want {
		t.Errorf("history URL = %q, want %q", entries[0].URL, want)
	}
}

func TestMITMOffersHTTP2OnlyWhenUpstreamSpeaksIt(t *testing.T) {
	// httptest's TLS server speaks HTTP/1.1 only unless EnableHTTP2 is set.
	backend := httptest.NewTLSServer(http.HandlerFunc(echoHandler))
	defer backend.Close()
	target := strings.TrimPrefix(backend.URL, "https://")

	p := startMITMProxy(t)
	conn := connectThrough(t, p, target, "h2", "http/1.1")
	if proto := conn.ConnectionState().NegotiatedProtocol; proto == "h2" {
		t.Fatalf("proxy offered h2 for an HTTP/1.1-only upstream")
	}
	resp, body := roundTripHTTP1(t, conn, "GET / HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	h2Backend := httptest.NewUnstartedServer(http.HandlerFunc(echoHandler))
	h2Backend.EnableHTTP2 = true
	h2Backend.StartTLS()
	defer h2Backend.Close()
	h2Conn := connectThrough(t, p, strings.TrimPrefix(h2Backend.URL, "https://"), "h2", "http/1.1")
	if proto := h2Conn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		t.Errorf("negotiated %q with an h2 upstream, want h2", proto)
	}
}

func TestProxyForwardsClientHeadersUnchanged(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(echoHandler))
	defer backend.Close()

	p := New(WithAddr("127.0.0.1"), WithPort(0))
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	proxyURL, _ := url.Parse("http://" + p.ListenAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableCompression: true}}
	req, _ := http.NewRequest("GET", backend.URL+"/cache", nil)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("If-None-Match", `"v1"`)
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "drop me")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	defer resp.Body.Close()
	var got echoed
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	h := http.Header(got.Headers)
	if v := h.Get("Accept-Encoding"); v != "identity" {
		t.Errorf("Accept-Encoding = %q, want identity", v)
	}
	if v := h.Get("If-None-Match"); v != `"v1"` {
		t.Errorf("If-None-Match = %q, want it forwarded", v)
	}
	for _, name := range []string{"Proxy-Connection", "X-Hop"} {
		if h.Get(name) != "" {
			t.Errorf("hop-by-hop header %s was forwarded upstream", name)
		}
	}

	// History records what was sent, so Send to Repeater gets no hop-by-hop headers.
	hist := p.History(10, 0)
	if len(hist) != 1 {
		t.Fatalf("history has %d entries, want 1", len(hist))
	}
	recorded := http.Header(hist[0].RequestHeaders)
	if recorded.Get("Proxy-Connection") != "" || recorded.Get("X-Hop") != "" {
		t.Errorf("history kept hop-by-hop headers: %v", recorded)
	}
	if recorded.Get("If-None-Match") == "" || recorded.Get("Host") == "" {
		t.Errorf("history lost end-to-end headers: %v", recorded)
	}
}

func TestProxyAnswers502WhenUpstreamFails(t *testing.T) {
	// A listener that is closed straight away gives a port nothing answers on.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()

	p := New(WithAddr("127.0.0.1"), WithPort(0))
	if err := p.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer p.Stop()

	proxyURL, _ := url.Parse("http://" + p.ListenAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get("http://" + dead + "/")
	if err != nil {
		t.Fatalf("expected a 502 response, got transport error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", resp.StatusCode)
	}
}

// When the HTTPS upstream can't be reached, the client gets a 502 and the
// attempt shows up in history instead of vanishing.
func TestMITMAnswers502WhenUpstreamFails(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()

	p := startMITMProxy(t)
	conn := connectThrough(t, p, dead, "http/1.1")
	resp, _ := roundTripHTTP1(t, conn, "GET /x HTTP/1.1\r\nHost: "+dead+"\r\n\r\n")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	hist := p.History(10, 0)
	if len(hist) != 1 || hist[0].ResponseStatus != http.StatusBadGateway || hist[0].URL != "https://"+dead+"/x" {
		t.Fatalf("history = %+v, want one 502 entry for https://%s/x", hist, dead)
	}
}

func TestHTTPSAuthority(t *testing.T) {
	cases := map[string]string{
		"example.com:443":  "example.com",
		"example.com:8443": "example.com:8443",
		"[::1]:443":        "[::1]",
		"[::1]:8443":       "[::1]:8443",
		"example.com":      "example.com",
	}
	for in, want := range cases {
		if got := httpsAuthority(in); got != want {
			t.Errorf("httpsAuthority(%q) = %q, want %q", in, got, want)
		}
	}
}
