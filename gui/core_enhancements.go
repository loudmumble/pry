package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/pry/pkg/macro"
	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/loudmumble/pry/pkg/scanner"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// proxyFidelityState caches desired network fidelity settings on App so proxy
// restarts preserve invisible mode, host overrides, and mTLS client certs.
type proxyFidelityState struct {
	invisibleMode bool
	hostOverrides []proxy.HostOverride
	clientCerts   map[string]proxy.ClientCertRule
}

// applyProxyFidelity replays persisted fidelity settings onto a newly created proxy.
func (a *App) applyProxyFidelity(p *proxy.Proxy) {
	if p == nil {
		return
	}
	a.fidelityMu.RLock()
	inv := a.fidelity.invisibleMode
	overrides := append([]proxy.HostOverride(nil), a.fidelity.hostOverrides...)
	certs := make([]proxy.ClientCertRule, 0, len(a.fidelity.clientCerts))
	for _, r := range a.fidelity.clientCerts {
		certs = append(certs, r)
	}
	a.fidelityMu.RUnlock()

	if inv {
		p.SetInvisibleMode(true)
	}
	if len(overrides) > 0 {
		p.SetHostOverrides(overrides)
	}
	for _, r := range certs {
		_ = p.AddClientCertRule(r)
	}
}

// attachSessionTransport wraps sc with the active SessionHandler RoundTripper
// when the user has configured session handling rules.
func (a *App) attachSessionTransport(sc *scanner.Scanner) {
	sh := a.MacroGetSessionHandler()
	if sh == nil {
		return
	}
	rules, _ := sh.Snapshot()
	if len(rules) == 0 {
		return
	}
	sc.SetTransportWrapper(func(base http.RoundTripper) http.RoundTripper {
		return macro.NewSessionTransport(sh, base)
	})
}

var sensitiveHTTPHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
}

// redactRawHTTPHeaders masks credential-bearing header values in raw HTTP
// request/response transcripts before handing a finding to the AI investigator.
func redactRawHTTPHeaders(raw string) string {
	if raw == "" {
		return raw
	}
	sep := "\r\n\r\n"
	idx := strings.Index(raw, sep)
	if idx < 0 {
		sep = "\n\n"
		idx = strings.Index(raw, sep)
	}
	head := raw
	body := ""
	if idx >= 0 {
		head = raw[:idx]
		body = raw[idx:]
	}
	lineSep := "\r\n"
	if !strings.Contains(head, "\r\n") {
		lineSep = "\n"
	}
	lines := strings.Split(head, lineSep)
	for i := 1; i < len(lines); i++ {
		colon := strings.IndexByte(lines[i], ':')
		if colon <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(lines[i][:colon]))
		if sensitiveHTTPHeaders[name] {
			lines[i] = lines[i][:colon+1] + " [REDACTED]"
		}
	}
	return strings.Join(lines, lineSep) + body
}

// redactFindingForAI returns a shallow copy of f with captured credentials
// redacted from RawRequest and RawResponse while keeping the original finding
// intact for local replay/verification.
func redactFindingForAI(f scanner.Finding) scanner.Finding {
	f.RawRequest = redactRawHTTPHeaders(f.RawRequest)
	f.RawResponse = redactRawHTTPHeaders(f.RawResponse)
	return f
}

// ScanRawRequest runs insertion-point-aware active scanning against a captured
// raw HTTP request (mutating query, path, form, JSON, cookie, and header inputs)
// asynchronously and emits scanner:finding / scanner:complete events.
func (a *App) ScanRawRequest(rawRequest string, scheme string) string {
	opID := fmt.Sprintf("rawscan-%d", time.Now().UnixMilli())
	go func() {
		sc := scanner.New(4, 10*time.Second)
		a.attachSessionTransport(sc)

		scanCtx, scanCancel := context.WithCancel(context.Background())
		sc.SetContext(scanCtx)

		a.scannerMu.Lock()
		a.activeScanners[opID] = sc
		a.scannerMu.Unlock()
		a.scanCancelMu.Lock()
		a.activeScanCancels[opID] = scanCancel
		a.scanCancelMu.Unlock()

		findings, err := sc.ScanRawRequest(scanCtx, rawRequest, scheme)
		ctxErr := scanCtx.Err()

		a.scannerMu.Lock()
		delete(a.activeScanners, opID)
		a.scannerMu.Unlock()
		a.scanCancelMu.Lock()
		delete(a.activeScanCancels, opID)
		a.scanCancelMu.Unlock()
		scanCancel()

		if err != nil || ctxErr != nil {
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			} else {
				errMsg = ctxErr.Error()
			}
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "scanner:error", map[string]interface{}{
					"op_id": opID, "error": errMsg,
				})
			}
			return
		}

		for _, f := range findings {
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "scanner:finding", f)
			}
			a.persistFinding(f, "active")
			a.importFindingToTracker(f)
			a.maybeAutoInvestigate(redactFindingForAI(f))
			a.maybeSidekickPush(f)
		}

		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "scanner:complete", map[string]interface{}{
				"op_id": opID, "findings": findings,
			})
		}
	}()
	return opID
}

// VerifyFinding replays a finding's stored RawRequest (or URL) to confirm
// whether the vulnerability still reproduces live.
func (a *App) VerifyFinding(finding scanner.Finding) scanner.VerifyResult {
	sc := scanner.New(1, 12*time.Second)
	a.attachSessionTransport(sc)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return sc.VerifyFinding(ctx, finding)
}

// SetInvisibleProxy enables or disables invisible proxy mode (raw TLS SNI +
// relative-URI HTTP routing without CONNECT). Persists across proxy restarts.
func (a *App) SetInvisibleProxy(enabled bool) error {
	a.fidelityMu.Lock()
	a.fidelity.invisibleMode = enabled
	a.fidelityMu.Unlock()

	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		p.SetInvisibleMode(enabled)
	}
	return nil
}

// GetInvisibleProxy reports whether invisible proxy mode is enabled.
func (a *App) GetInvisibleProxy() bool {
	a.fidelityMu.RLock()
	inv := a.fidelity.invisibleMode
	a.fidelityMu.RUnlock()
	return inv
}

// GetHostOverrides returns configured in-app hostname-to-IP resolution overrides.
func (a *App) GetHostOverrides() []proxy.HostOverride {
	a.fidelityMu.RLock()
	defer a.fidelityMu.RUnlock()
	if len(a.fidelity.hostOverrides) == 0 {
		return []proxy.HostOverride{}
	}
	out := make([]proxy.HostOverride, len(a.fidelity.hostOverrides))
	copy(out, a.fidelity.hostOverrides)
	return out
}

// SetHostOverrides replaces the in-app hostname-to-IP resolution overrides.
// Persists across proxy restarts.
func (a *App) SetHostOverrides(overrides []proxy.HostOverride) error {
	cleaned := make([]proxy.HostOverride, 0, len(overrides))
	for _, o := range overrides {
		h := strings.ToLower(strings.TrimSpace(o.Host))
		target := strings.TrimSpace(o.Target)
		if h == "" || target == "" {
			continue
		}
		cleaned = append(cleaned, proxy.HostOverride{Host: h, Target: target})
	}

	a.fidelityMu.Lock()
	a.fidelity.hostOverrides = cleaned
	a.fidelityMu.Unlock()

	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		p.SetHostOverrides(cleaned)
	}
	return nil
}

// GetClientCerts returns configured per-host mTLS client certificates (KeyPEM redacted).
func (a *App) GetClientCerts() []proxy.ClientCertRule {
	a.fidelityMu.RLock()
	defer a.fidelityMu.RUnlock()
	out := make([]proxy.ClientCertRule, 0, len(a.fidelity.clientCerts))
	for _, r := range a.fidelity.clientCerts {
		out = append(out, proxy.ClientCertRule{
			HostPattern: r.HostPattern,
			CertPEM:     r.CertPEM,
			KeyPEM:      "",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostPattern < out[j].HostPattern })
	return out
}

// AddClientCert installs a per-host mTLS client certificate rule.
// Persists across proxy restarts.
func (a *App) AddClientCert(rule proxy.ClientCertRule) error {
	pattern := strings.ToLower(strings.TrimSpace(rule.HostPattern))
	if pattern == "" {
		return fmt.Errorf("host pattern is required")
	}
	if _, err := tls.X509KeyPair([]byte(rule.CertPEM), []byte(rule.KeyPEM)); err != nil {
		return fmt.Errorf("invalid client certificate/key PEM: %w", err)
	}
	stored := proxy.ClientCertRule{
		HostPattern: pattern,
		CertPEM:     rule.CertPEM,
		KeyPEM:      rule.KeyPEM,
	}

	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		if err := p.AddClientCertRule(stored); err != nil {
			return err
		}
	}

	a.fidelityMu.Lock()
	if a.fidelity.clientCerts == nil {
		a.fidelity.clientCerts = make(map[string]proxy.ClientCertRule)
	}
	a.fidelity.clientCerts[pattern] = stored
	a.fidelityMu.Unlock()
	return nil
}

// RemoveClientCert removes a per-host mTLS client certificate rule.
func (a *App) RemoveClientCert(hostPattern string) error {
	pattern := strings.ToLower(strings.TrimSpace(hostPattern))
	a.fidelityMu.Lock()
	delete(a.fidelity.clientCerts, pattern)
	a.fidelityMu.Unlock()

	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		p.RemoveClientCertRule(pattern)
	}
	return nil
}
