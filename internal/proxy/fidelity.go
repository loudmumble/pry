package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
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
	for pattern, cert := range p.hostClientCerts {
		if strings.HasPrefix(pattern, "*.") {
			suffix := pattern[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return cert, true
			}
		}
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

// handleInvisibleTLS terminates a direct TLS ClientHello (no HTTP CONNECT)
// using SNI to mint a MITM certificate and forwards decrypted HTTP/1.x requests
// to the SNI target host.
func (p *Proxy) handleInvisibleTLS(rawConn net.Conn, br *bufio.Reader) {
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
