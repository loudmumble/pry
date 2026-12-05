package macro

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

const maxSessionRetryBodyBytes = 10 << 20 // 10 MiB

// SessionTransport is an http.RoundTripper middleware that applies a
// SessionHandler (login macros, CSRF token extraction, cookie/header injection,
// and automatic 401/403 re-authentication with body replay) to every outgoing
// request. Concurrent 401/403 responses coalesce per-origin so only one refresh
// macro executes at a time and cached credentials never leak cross-origin.
type SessionTransport struct {
	Base    http.RoundTripper
	Handler *SessionHandler

	refreshMu     sync.Mutex
	refreshEpochs map[string]uint64
	refreshedHdrs map[string]map[string][]string // origin -> header -> values
}

// NewSessionTransport wraps base (or http.DefaultTransport when nil) with
// session handling rules from handler.
func NewSessionTransport(handler *SessionHandler, base http.RoundTripper) *SessionTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &SessionTransport{
		Base:          base,
		Handler:       handler,
		refreshEpochs: make(map[string]uint64),
		refreshedHdrs: make(map[string]map[string][]string),
	}
}

func requestOrigin(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	host := strings.ToLower(req.URL.Host)
	if host == "" {
		host = strings.ToLower(req.Host)
	}
	return scheme + "://" + host
}

// RoundTrip executes req through Base while transparently applying pre-request
// session rules and origin-scoped, coalesced 401/403 macro refresh + single retry.
func (t *SessionTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if t.Handler == nil {
		return base.RoundTrip(req)
	}

	// Never mutate the caller's *http.Request per http.RoundTripper contract.
	cloned := req.Clone(req.Context())
	origin := requestOrigin(cloned)

	// Buffer request body so a 401/403 retry can replay POST/PUT/PATCH payloads.
	// Detect oversized bodies explicitly instead of silently forwarding a truncated prefix.
	var savedBody []byte
	if cloned.Body != nil {
		b, err := io.ReadAll(io.LimitReader(cloned.Body, maxSessionRetryBodyBytes+1))
		_ = cloned.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(b) > maxSessionRetryBodyBytes {
			return nil, fmt.Errorf("request body exceeds %d byte session-retry buffer limit", maxSessionRetryBodyBytes)
		}
		savedBody = b
		cloned.Body = io.NopCloser(bytes.NewReader(savedBody))
		cloned.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(savedBody)), nil
		}
	}

	// Snapshot origin-scoped refresh epoch and apply only credentials cached for this exact origin.
	t.refreshMu.Lock()
	if t.refreshEpochs == nil {
		t.refreshEpochs = make(map[string]uint64)
	}
	if t.refreshedHdrs == nil {
		t.refreshedHdrs = make(map[string]map[string][]string)
	}
	epochBefore := t.refreshEpochs[origin]
	if origin != "" {
		applyHeaderSnapshot(cloned.Header, t.refreshedHdrs[origin])
	}
	t.refreshMu.Unlock()

	// Pre-request pass: apply "always" macros.
	if err := t.Handler.HandleRequest(cloned, 0); err != nil {
		return nil, err
	}

	// Capture body bytes after any "always" body_replace macro mutations.
	if cloned.Body != nil {
		if postAlways, err := io.ReadAll(io.LimitReader(cloned.Body, maxSessionRetryBodyBytes+1)); err == nil {
			_ = cloned.Body.Close()
			savedBody = postAlways
			cloned.Body = io.NopCloser(bytes.NewReader(savedBody))
			cloned.ContentLength = int64(len(savedBody))
		}
	}

	resp, err := base.RoundTrip(cloned)
	if err != nil {
		return nil, err
	}

	t.Handler.mu.Lock()
	retryEnabled := t.Handler.RetryOn401
	t.Handler.mu.Unlock()

	if !retryEnabled || (resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden) {
		return resp, nil
	}

	// Restore body on cloned BEFORE running the 401/403 refresh macro so
	// ApplyAs: "body_replace" extractions can inspect and mutate the request body.
	if savedBody != nil {
		cloned.Body = io.NopCloser(bytes.NewReader(savedBody))
		cloned.ContentLength = int64(len(savedBody))
	}

	// Coalesce concurrent refreshes per-origin.
	t.refreshMu.Lock()
	if t.refreshEpochs[origin] == epochBefore {
		beforeHdrs := cloned.Header.Clone()
		if err := t.Handler.HandleRequest(cloned, resp.StatusCode); err != nil {
			t.refreshMu.Unlock()
			return resp, nil
		}
		if origin != "" {
			t.refreshedHdrs[origin] = diffHeaders(beforeHdrs, cloned.Header)
		}
		t.refreshEpochs[origin]++
	} else if origin != "" {
		applyHeaderSnapshot(cloned.Header, t.refreshedHdrs[origin])
	}
	t.refreshMu.Unlock()

	// Drain and close the failed response before retrying.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	// Preserve any body mutations performed by HandleRequest (e.g. body_replace CSRF token).
	retryBody := savedBody
	if cloned.Body != nil {
		if updated, err := io.ReadAll(io.LimitReader(cloned.Body, maxSessionRetryBodyBytes+1)); err == nil {
			_ = cloned.Body.Close()
			retryBody = updated
		}
	}

	retryReq := cloned.Clone(req.Context())
	if retryBody != nil {
		retryReq.Body = io.NopCloser(bytes.NewReader(retryBody))
		retryReq.ContentLength = int64(len(retryBody))
	}

	retryResp, retryErr := base.RoundTrip(retryReq)
	if retryErr != nil {
		return nil, retryErr
	}
	return retryResp, nil
}

func diffHeaders(before, after http.Header) map[string][]string {
	diff := make(map[string][]string)
	for k, vals := range after {
		bvals := before[k]
		if len(vals) != len(bvals) {
			diff[k] = append([]string(nil), vals...)
			continue
		}
		for i := range vals {
			if vals[i] != bvals[i] {
				diff[k] = append([]string(nil), vals...)
				break
			}
		}
	}
	return diff
}

func applyHeaderSnapshot(dst http.Header, snap map[string][]string) {
	for k, vals := range snap {
		dst[k] = append([]string(nil), vals...)
	}
}
