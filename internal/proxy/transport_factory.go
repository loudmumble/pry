package proxy

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TransportFactoryConfig describes shared network fidelity settings
// (host overrides, custom DNS, per-host mTLS, upstream proxy, TLS verification,
// and HTTP/2 preference) that can be applied consistently across Proxy,
// Repeater, Intruder, Scanner, Crawler, AuthZ, and CLI HTTP clients.
type TransportFactoryConfig struct {
	HostOverrides     []HostOverride
	DNSServer         string
	ClientCerts       []ClientCertRule
	UpstreamProxy     string
	UpstreamTLSVerify bool
	VerifyTLS         bool
	ForceHTTP2        bool
	DialTimeout       time.Duration
	MaxIdleConns      int
}

// BuildHTTPTransport constructs a configured *http.Transport applying host
// resolution overrides, optional custom DNS, per-host mTLS client certificates,
// and optional upstream HTTP/HTTPS proxy tunneling.
func BuildHTTPTransport(cfg TransportFactoryConfig) (*http.Transport, error) {
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 100
	}

	// Build a temporary lightweight Proxy holder to reuse the battle-tested
	// host-override, custom-DNS, upstream-CONNECT, and most-specific-wildcard
	// mTLS matching logic without duplicating it.
	helper := &Proxy{
		dialTimeout:       dialTimeout,
		dnsServer:         cfg.DNSServer,
		upstreamProxy:     cfg.UpstreamProxy,
		upstreamTLSVerify: cfg.UpstreamTLSVerify,
	}
	if len(cfg.HostOverrides) > 0 {
		helper.SetHostOverrides(cfg.HostOverrides)
	}
	for _, rule := range cfg.ClientCerts {
		if err := helper.AddClientCertRule(rule); err != nil {
			return nil, err
		}
	}

	var upstreamURL *url.URL
	if strings.TrimSpace(cfg.UpstreamProxy) != "" {
		u, err := url.Parse(strings.TrimSpace(cfg.UpstreamProxy))
		if err == nil {
			upstreamURL = u
		}
	}

	tr := &http.Transport{
		DialContext:           helper.dialContextWithOverrides,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS}, //nolint:gosec
		ForceAttemptHTTP2:     cfg.ForceHTTP2,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   maxIdle/5 + 1,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if upstreamURL != nil {
		tr.Proxy = http.ProxyURL(upstreamURL)
	}

	if len(cfg.ClientCerts) > 0 {
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			var rawConn net.Conn
			var err error
			if upstreamURL != nil {
				rawConn, err = helper.dialViaUpstreamProxy(ctx, upstreamURL, addr)
			} else {
				rawConn, err = helper.dialContextWithOverrides(ctx, network, addr)
			}
			if err != nil {
				return nil, err
			}
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				host = addr
			}
			tlsCfg := &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: !cfg.VerifyTLS, //nolint:gosec
			}
			if cert, ok := helper.matchClientCert(host); ok {
				tlsCfg.Certificates = []tls.Certificate{cert}
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return tlsConn, nil
		}
	}

	return tr, nil
}

// BuildClientTransport returns an *http.Transport inheriting this proxy's
// active host overrides, custom DNS, per-host mTLS client certificates, and
// upstream proxy settings, while honoring the caller's verifyTLS and forceHTTP2
// preferences.
func (p *Proxy) BuildClientTransport(verifyTLS, forceHTTP2 bool) *http.Transport {
	p.mu.RLock()
	dnsServer := p.dnsServer
	upstream := p.upstreamProxy
	upstreamVerify := p.upstreamTLSVerify
	dialTimeout := p.dialTimeout
	overrides := make([]HostOverride, 0, len(p.hostOverrides))
	for h, t := range p.hostOverrides {
		overrides = append(overrides, HostOverride{Host: h, Target: t})
	}
	certs := make([]ClientCertRule, 0, len(p.hostClientCertRules))
	for _, r := range p.hostClientCertRules {
		certs = append(certs, r)
	}
	p.mu.RUnlock()

	tr, err := BuildHTTPTransport(TransportFactoryConfig{
		HostOverrides:     overrides,
		DNSServer:         dnsServer,
		ClientCerts:       certs,
		UpstreamProxy:     upstream,
		UpstreamTLSVerify: upstreamVerify,
		VerifyTLS:         verifyTLS,
		ForceHTTP2:        forceHTTP2,
		DialTimeout:       dialTimeout,
	})
	if err != nil {
		return &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: !verifyTLS}, //nolint:gosec
			ForceAttemptHTTP2: forceHTTP2,
		}
	}
	return tr
}
