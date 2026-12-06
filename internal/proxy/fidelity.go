package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// HostOverride maps a target hostname (case-insensitive) to a specific IP or
// host:port without modifying the operating system's /etc/hosts file.
type HostOverride struct {
	Host   string `json:"host"`
	Target string `json:"target"` // IP address or host:port
}

// ClientCertRule stores a per-host mTLS client certificate (PEM cert + key)
// matched by exact hostname or wildcard prefix ("*.example.com").
type ClientCertRule struct {
	HostPattern string `json:"host_pattern"`
	CertPEM     string `json:"cert_pem"`
	KeyPEM      string `json:"key_pem"`
}

// SetInvisibleMode toggles invisible proxy mode (accepting raw TLS ClientHello
// with SNI or relative-URI HTTP requests without an HTTP CONNECT tunnel).
func (p *Proxy) SetInvisibleMode(enabled bool) {
	p.mu.Lock()
	p.invisibleMode = enabled
	p.mu.Unlock()
}

// IsInvisibleMode reports whether invisible proxy mode is enabled.
func (p *Proxy) IsInvisibleMode() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.invisibleMode
}

// SetHostOverrides replaces the in-app hostname resolution override table and
// invalidates the cached transport so new overrides take effect immediately.
func (p *Proxy) SetHostOverrides(overrides []HostOverride) {
	m := make(map[string]string, len(overrides))
	for _, o := range overrides {
		h := strings.ToLower(strings.TrimSpace(o.Host))
		t := strings.TrimSpace(o.Target)
		if h != "" && t != "" {
			m[h] = t
		}
	}
	p.mu.Lock()
	p.hostOverrides = m
	p.mu.Unlock()
	p.resetCachedTransport()
}

// GetHostOverrides returns a snapshot of the configured hostname overrides.
func (p *Proxy) GetHostOverrides() []HostOverride {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]HostOverride, 0, len(p.hostOverrides))
	for h, t := range p.hostOverrides {
		out = append(out, HostOverride{Host: h, Target: t})
	}
	return out
}

// resolveHostOverride rewrites addr ("host:port") if host has an override.
func (p *Proxy) resolveHostOverride(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	p.mu.RLock()
	target, ok := p.hostOverrides[strings.ToLower(host)]
	p.mu.RUnlock()
	if !ok || target == "" {
		return addr
	}
	if _, _, splitErr := net.SplitHostPort(target); splitErr == nil {
		return target
	}
	return net.JoinHostPort(target, port)
}

// dialContextWithOverrides dials using custom DNS (if set) and applies any
// configured HostOverride mapping before opening the TCP socket.
func (p *Proxy) dialContextWithOverrides(ctx context.Context, network, addr string) (net.Conn, error) {
	resolved := p.resolveHostOverride(addr)
	return p.dialerWithResolver().DialContext(ctx, network, resolved)
}

// dialViaUpstreamProxy opens a CONNECT tunnel to targetAddr through proxyURL
// so per-host mTLS handshakes work seamlessly behind an upstream HTTP proxy.
func (p *Proxy) dialViaUpstreamProxy(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			proxyAddr = net.JoinHostPort(proxyAddr, "443")
		} else {
			proxyAddr = net.JoinHostPort(proxyAddr, "8080")
		}
	}
	conn, err := p.dialerWithResolver().DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		p.mu.RLock()
		timeout := p.dialTimeout
		p.mu.RUnlock()
		if timeout <= 0 {
			timeout = 15 * time.Second
		}
		deadline = time.Now().Add(timeout)
	}
	_ = conn.SetDeadline(deadline)
	if strings.EqualFold(proxyURL.Scheme, "https") {
		proxyHost := proxyURL.Hostname()
		p.mu.RLock()
		verifyUpstream := p.upstreamTLSVerify
		p.mu.RUnlock()
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         proxyHost,
			InsecureSkipVerify: !verifyUpstream, //nolint:gosec
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy TLS handshake failed: %w", err)
		}
		conn = tlsConn
	}
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if proxyURL.User != nil {
		pw, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pw))
		fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	reqBuf.WriteString("\r\n")
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT %s failed: %s", targetAddr, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// AddClientCertRule validates and installs a per-host mTLS client certificate.
func (p *Proxy) AddClientCertRule(rule ClientCertRule) error {
	pattern := strings.ToLower(strings.TrimSpace(rule.HostPattern))
	if pattern == "" {
		return fmt.Errorf("host_pattern is required")
	}
	cert, err := tls.X509KeyPair([]byte(rule.CertPEM), []byte(rule.KeyPEM))
	if err != nil {
		return fmt.Errorf("invalid client certificate/key PEM: %w", err)
	}
	p.mu.Lock()
	if p.hostClientCerts == nil {
		p.hostClientCerts = make(map[string]tls.Certificate)
	}
	if p.hostClientCertRules == nil {
		p.hostClientCertRules = make(map[string]ClientCertRule)
	}
	p.hostClientCerts[pattern] = cert
	p.hostClientCertRules[pattern] = ClientCertRule{
		HostPattern: pattern,
		CertPEM:     rule.CertPEM,
		KeyPEM:      rule.KeyPEM,
	}
	p.mu.Unlock()
	p.resetCachedTransport()
	return nil
}

// RemoveClientCertRule removes a per-host mTLS client certificate by pattern.
func (p *Proxy) RemoveClientCertRule(hostPattern string) {
	pattern := strings.ToLower(strings.TrimSpace(hostPattern))
	p.mu.Lock()
	delete(p.hostClientCerts, pattern)
	delete(p.hostClientCertRules, pattern)
	p.mu.Unlock()
	p.resetCachedTransport()
}

// GetClientCertRules returns configured per-host mTLS rules (with KeyPEM redacted).
func (p *Proxy) GetClientCertRules() []ClientCertRule {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]ClientCertRule, 0, len(p.hostClientCertRules))
	for _, r := range p.hostClientCertRules {
		out = append(out, ClientCertRule{
			HostPattern: r.HostPattern,
			CertPEM:     r.CertPEM,
		})
	}
	return out
}

// matchClientCert looks up the best matching mTLS certificate for serverHost.
// Exact host matches win first; among overlapping wildcards (e.g. *.api.example.com
// vs *.example.com), the most specific (longest suffix) pattern wins deterministically.
func (p *Proxy) matchClientCert(serverHost string) (tls.Certificate, bool) {
	host := strings.ToLower(strings.TrimSpace(serverHost))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if cert, ok := p.hostClientCerts[host]; ok {
		return cert, true
	}
	var bestPattern string
	var bestCert tls.Certificate
	for pattern, cert := range p.hostClientCerts {
		if !strings.HasPrefix(pattern, "*.") {
			continue
		}
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			if len(pattern) > len(bestPattern) || (len(pattern) == len(bestPattern) && pattern < bestPattern) {
				bestPattern = pattern
				bestCert = cert
			}
		}
	}
	if bestPattern != "" {
		return bestCert, true
	}
	if p.clientCert != nil {
		return *p.clientCert, true
	}
	return tls.Certificate{}, false
}

func (p *Proxy) resetCachedTransport() {
	p.transportMu.Lock()
	if p.cachedTransport != nil {
		p.cachedTransport.CloseIdleConnections()
		p.cachedTransport = nil
	}
	p.transportMu.Unlock()
}

// bufferedConn wraps a net.Conn whose initial bytes were peeked via bufio.Reader.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// peekClientHelloSNI non-destructively extracts the TLS SNI server_name from
// a buffered ClientHello record so TLS pass-through can be honored before MITM.
func peekClientHelloSNI(br *bufio.Reader) string {
	hdr, err := br.Peek(5)
	if err != nil || len(hdr) < 5 || hdr[0] != 0x16 {
		return ""
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen <= 0 || recLen > 16384 {
		return ""
	}
	rec, err := br.Peek(5 + recLen)
	if err != nil || len(rec) < 5+42 {
		return ""
	}
	data := rec[5:]
	if data[0] != 0x01 { // ClientHello
		return ""
	}
	pos := 4 + 2 + 32 // handshake header (4) + version (2) + random (32)
	if pos >= len(data) {
		return ""
	}
	// Session ID
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > len(data) {
		return ""
	}
	// Cipher suites
	csLen := int(data[pos])<<8 | int(data[pos+1])
	pos += 2 + csLen
	if pos+1 > len(data) {
		return ""
	}
	// Compression methods
	cmLen := int(data[pos])
	pos += 1 + cmLen
	if pos+2 > len(data) {
		return ""
	}
	// Extensions
	extTotal := int(data[pos])<<8 | int(data[pos+1])
	pos += 2
	end := pos + extTotal
	if end > len(data) {
		end = len(data)
	}
	for pos+4 <= end {
		extType := int(data[pos])<<8 | int(data[pos+1])
		extLen := int(data[pos+2])<<8 | int(data[pos+3])
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			nameType := data[pos+2]
			nameLen := int(data[pos+3])<<8 | int(data[pos+4])
			if nameType == 0 && pos+5+nameLen <= pos+extLen {
				return string(data[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

// handleInvisibleTLS terminates a direct TLS ClientHello (no HTTP CONNECT)
// using SNI to mint a MITM certificate and forwards decrypted HTTP/1.x requests
// to the SNI target host. Honors TLS pass-through rules before terminating TLS.
func (p *Proxy) handleInvisibleTLS(rawConn net.Conn, br *bufio.Reader) {
	peekedSNI := peekClientHelloSNI(br)
	if peekedSNI != "" && p.shouldPassthrough(peekedSNI) {
		upstream, err := p.dialContextWithOverrides(context.Background(), "tcp", net.JoinHostPort(peekedSNI, "443"))
		if err != nil {
			return
		}
		defer upstream.Close()
		bConn := &bufferedConn{Conn: rawConn, r: br}
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(upstream, bConn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(rawConn, upstream); done <- struct{}{} }()
		<-done
		return
	}

	if p.ca == nil {
		return
	}
	var sniHost string
	tlsCfg := &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sniHost = hello.ServerName
			if sniHost == "" {
				sniHost = "localhost"
			}
			cert, err := p.ca.GenerateCert(sniHost)
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				Certificates: []tls.Certificate{*cert},
			}, nil
		},
	}

	bConn := &bufferedConn{Conn: rawConn, r: br}
	tlsConn := tls.Server(bConn, tlsCfg)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	tr := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(tr)
		if err != nil {
			return
		}
		targetHost := req.Host
		if targetHost == "" {
			targetHost = sniHost
		}
		if req.URL.Scheme == "" {
			req.URL.Scheme = "https"
		}
		if req.URL.Host == "" {
			req.URL.Host = targetHost
		}
		p.handleHTTP(tlsConn, req)
		if req.Close {
			return
		}
	}
}
