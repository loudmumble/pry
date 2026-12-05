package main

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/loudmumble/pry/pkg/macro"
	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/loudmumble/pry/pkg/scanner"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// attachSessionTransport wraps sc with the active SessionHandler RoundTripper
// when the user has configured session handling rules.
func (a *App) attachSessionTransport(sc *scanner.Scanner) {
	sh := a.MacroGetSessionHandler()
	if sh == nil {
		return
	}
	if len(sh.Rules) == 0 {
		return
	}
	sc.SetTransportWrapper(func(base http.RoundTripper) http.RoundTripper {
		return macro.NewSessionTransport(sh, base)
	})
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

		a.scannerMu.Lock()
		delete(a.activeScanners, opID)
		a.scannerMu.Unlock()
		a.scanCancelMu.Lock()
		delete(a.activeScanCancels, opID)
		a.scanCancelMu.Unlock()
		scanCancel()

		if err != nil {
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "scanner:error", map[string]interface{}{
					"op_id": opID, "error": err.Error(),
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
			a.maybeAutoInvestigate(f)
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
// relative-URI HTTP routing without CONNECT).
func (a *App) SetInvisibleProxy(enabled bool) error {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return fmt.Errorf("proxy not initialized")
	}
	p.SetInvisibleMode(enabled)
	return nil
}

// GetInvisibleProxy reports whether invisible proxy mode is enabled.
func (a *App) GetInvisibleProxy() bool {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return false
	}
	return p.IsInvisibleMode()
}

// GetHostOverrides returns configured in-app hostname-to-IP resolution overrides.
func (a *App) GetHostOverrides() []proxy.HostOverride {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return []proxy.HostOverride{}
	}
	return p.GetHostOverrides()
}

// SetHostOverrides replaces the in-app hostname-to-IP resolution overrides.
func (a *App) SetHostOverrides(overrides []proxy.HostOverride) error {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return fmt.Errorf("proxy not initialized")
	}
	p.SetHostOverrides(overrides)
	return nil
}

// GetClientCerts returns configured per-host mTLS client certificates (KeyPEM redacted).
func (a *App) GetClientCerts() []proxy.ClientCertRule {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return []proxy.ClientCertRule{}
	}
	return p.GetClientCertRules()
}

// AddClientCert installs a per-host mTLS client certificate rule.
func (a *App) AddClientCert(rule proxy.ClientCertRule) error {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return fmt.Errorf("proxy not initialized")
	}
	return p.AddClientCertRule(rule)
}

// RemoveClientCert removes a per-host mTLS client certificate rule.
func (a *App) RemoveClientCert(hostPattern string) error {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p == nil {
		return fmt.Errorf("proxy not initialized")
	}
	p.RemoveClientCertRule(hostPattern)
	return nil
}
