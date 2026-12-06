package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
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

func defaultUpstreamHostPort(u *url.URL) string {
	hostPort := u.Host
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		switch strings.ToLower(u.Scheme) {
		case "https":
			hostPort = net.JoinHostPort(hostPort, "443")
		case "socks5", "socks5h":
			hostPort = net.JoinHostPort(hostPort, "1080")
		default:
			hostPort = net.JoinHostPort(hostPort, "80")
		}
	}
	return hostPort
}

type contextDialerFunc struct {
	timeout time.Duration
	fn      func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d contextDialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.fn(ctx, network, addr)
}

func (d contextDialerFunc) Dial(network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	return d.fn(ctx, network, addr)
}

// BuildHTTPTransport constructs a configured *http.Transport applying host
// resolution overrides, optional custom DNS, per-host mTLS client certificates,
// and optional upstream HTTP/HTTPS/SOCKS5 proxy tunneling.
//
// Returns an explicit error if UpstreamProxy is non-empty and cannot be parsed,
// so misconfigured proxy routing never silently falls back to direct egress.
func BuildHTTPTransport(cfg TransportFactoryConfig) (*http.Transport, error) {
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 15 * time.Second
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 100
	}

	// Build a lightweight Proxy holder first so host-override, custom-DNS,
	// upstream-CONNECT, and most-specific-wildcard mTLS logic can also be
	// used as the forwarder for SOCKS5 upstream proxies.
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
	var socksDialer xproxy.Dialer
	var upstreamHostPort string
	isSocks := false

	if raw := strings.TrimSpace(cfg.UpstreamProxy); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			if err != nil {
				return nil, fmt.Errorf("invalid upstream proxy URL %q: %w", raw, err)
			}
			return nil, fmt.Errorf("invalid upstream proxy URL %q: scheme and host are required", raw)
		}
		upstreamURL = u
		upstreamHostPort = defaultUpstreamHostPort(u)
		scheme := strings.ToLower(u.Scheme)
		if scheme == "socks5" || scheme == "socks5h" {
			isSocks = true
			forwarder := contextDialerFunc{
				timeout: dialTimeout,
				fn:      helper.dialContextWithOverrides,
			}
			d, derr := xproxy.FromURL(u, forwarder)
			if derr != nil {
				return nil, fmt.Errorf("invalid SOCKS upstream proxy %q: %w", raw, derr)
			}
			socksDialer = d
		}
	}

	alpn := []string{"http/1.1"}
	if cfg.ForceHTTP2 {
		alpn = []string{"h2", "http/1.1"}
	}

	dialSocks := func(ctx context.Context, network, addr string) (net.Conn, error) {
		sctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		if cd, ok := socksDialer.(xproxy.ContextDialer); ok {
			return cd.DialContext(sctx, network, addr)
		}
		return socksDialer.Dial(network, addr)
	}

	tr := &http.Transport{
		DialContext:           helper.dialContextWithOverrides,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !cfg.VerifyTLS, NextProtos: alpn}, //nolint:gosec
		ForceAttemptHTTP2:     cfg.ForceHTTP2,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   maxIdle/5 + 1,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	// For plain http:// requests routed through an https:// upstream proxy,
	// return a unique per-transport sentinel host from tr.Proxy so DialTLSContext
	// selects proxy-hop TLS (UpstreamTLSVerify) strictly by request scheme rather
	// than by comparing addr to upstreamHostPort (which collides when an https://
	// target shares the proxy's authority).
	var proxyHopSentinelAddr string
	var proxyHopURL *url.URL
	if upstreamURL != nil && !isSocks && strings.EqualFold(upstreamURL.Scheme, "https") {
		proxyHopSentinelAddr = fmt.Sprintf("pry-upstream-proxy-%p.invalid:443", tr)
		proxyHopURL = &url.URL{
			Scheme: "https",
			User:   upstreamURL.User,
			Host:   proxyHopSentinelAddr,
		}
	}

	if isSocks {
		tr.DialContext = dialSocks
	} else if upstreamURL != nil {
		// Use Go's standard Proxy hook for plain HTTP requests, while HTTPS
		// requests are tunneled once inside DialTLSContext below so:
		// 1. HTTPS upstream proxy TLS verification uses UpstreamTLSVerify
		//    independently of target cfg.VerifyTLS,
		// 2. an https:// upstream proxy is never tunneled through itself, and
		// 3. per-host target mTLS certs are presented ONLY to the target.
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if req != nil && req.URL != nil && strings.EqualFold(req.URL.Scheme, "https") {
				return nil, nil
			}
			if proxyHopURL != nil {
				return proxyHopURL, nil
			}
			return upstreamURL, nil
		}
	}

	if upstreamURL != nil || len(cfg.ClientCerts) > 0 {
		handshakeTimeout := tr.TLSHandshakeTimeout
		if handshakeTimeout <= 0 {
			handshakeTimeout = 10 * time.Second
		}
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Plain http:// targets routed through an https:// upstream proxy arrive
			// with proxyHopSentinelAddr. Establish proxy-hop TLS directly to
			// upstreamHostPort using UpstreamTLSVerify without CONNECT or target mTLS.
			if proxyHopSentinelAddr != "" && addr == proxyHopSentinelAddr {
				rawConn, err := helper.dialContextWithOverrides(ctx, network, upstreamHostPort)
				if err != nil {
					return nil, err
				}
				hsCtx, hsCancel := context.WithTimeout(ctx, handshakeTimeout)
				defer hsCancel()
				if deadline, ok := hsCtx.Deadline(); ok {
					_ = rawConn.SetDeadline(deadline)
				}
				tlsConn := tls.Client(rawConn, &tls.Config{
					ServerName:         upstreamURL.Hostname(),
					InsecureSkipVerify: !cfg.UpstreamTLSVerify, //nolint:gosec
				})
				if err := tlsConn.HandshakeContext(hsCtx); err != nil {
					_ = rawConn.Close()
					return nil, err
				}
				_ = rawConn.SetDeadline(time.Time{})
				return tlsConn, nil
			}

			var rawConn net.Conn
			var err error
			switch {
			case isSocks:
				rawConn, err = dialSocks(ctx, network, addr)
			case upstreamURL != nil:
				rawConn, err = helper.dialViaUpstreamProxy(ctx, upstreamURL, addr)
			default:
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
				NextProtos:         alpn,
			}
			if cert, ok := helper.matchClientCert(host); ok {
				tlsCfg.Certificates = []tls.Certificate{cert}
			}

			hsCtx, hsCancel := context.WithTimeout(ctx, handshakeTimeout)
			defer hsCancel()
			if deadline, ok := hsCtx.Deadline(); ok {
				_ = rawConn.SetDeadline(deadline)
			}
			tlsConn := tls.Client(rawConn, tlsCfg)
			if err := tlsConn.HandshakeContext(hsCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			_ = rawConn.SetDeadline(time.Time{})
			return tlsConn, nil
		}
	}

	return tr, nil
}

// BuildClientTransport returns an *http.Transport inheriting this proxy's
// active host overrides, custom DNS, per-host mTLS client certificates, and
// upstream proxy settings, while honoring the caller's verifyTLS and forceHTTP2
// preferences. Propagates configuration errors instead of falling back to direct egress.
func (p *Proxy) BuildClientTransport(verifyTLS, forceHTTP2 bool) (*http.Transport, error) {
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

	return BuildHTTPTransport(TransportFactoryConfig{
		HostOverrides:     overrides,
		DNSServer:         dnsServer,
		ClientCerts:       certs,
		UpstreamProxy:     upstream,
		UpstreamTLSVerify: upstreamVerify,
		VerifyTLS:         verifyTLS,
		ForceHTTP2:        forceHTTP2,
		DialTimeout:       dialTimeout,
	})
}
