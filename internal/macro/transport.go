package macro

import (
	"bytes"
	"io"
	"net/http"
	"sync"
)

// SessionTransport is an http.RoundTripper middleware that applies a
// SessionHandler (login macros, CSRF token extraction, cookie/header injection,
// and automatic 401/403 re-authentication with body replay) to every outgoing
// request. Concurrent 401/403 responses coalesce so only one refresh macro
// executes at a time and all waiting workers inherit the refreshed headers.
type SessionTransport struct {
	Base    http.RoundTripper
	Handler *SessionHandler

	refreshMu      sync.Mutex
	refreshEpoch   uint64
	refreshedHdrs  map[string][]string
}

// NewSessionTransport wraps base (or http.DefaultTransport when nil) with
// session handling rules from handler.
func NewSessionTransport(handler *SessionHandler, base http.RoundTripper) *SessionTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &SessionTransport{
		Base:    base,
		Handler: handler,
	}
}

// RoundTrip executes req through Base while transparently applying pre-request
// session rules and coalesced 401/403 macro refresh + single retry.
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

	// Buffer request body so a 401/403 retry can replay POST/PUT/PATCH payloads.
	var savedBody []byte
	if cloned.Body != nil {
		b, err := io.ReadAll(io.LimitReader(cloned.Body, 10<<20))
		_ = cloned.Body.Close()
		if err != nil {
			return nil, err
		}
		savedBody = b
		cloned.Body = io.NopCloser(bytes.NewReader(savedBody))
		cloned.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(savedBody)), nil
		}
	}

	// Snapshot refresh epoch and apply any previously refreshed credentials.
	t.refreshMu.Lock()
	epochBefore := t.refreshEpoch
	applyHeaderSnapshot(cloned.Header, t.refreshedHdrs)
	t.refreshMu.Unlock()

	// Pre-request pass: apply "always" macros.
	if err := t.Handler.HandleRequest(cloned, 0); err != nil {
		return nil, err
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

	// Coalesce concurrent refreshes: if another goroutine already bumped the
	// refresh epoch while our request was in flight, inherit its refreshed
	// headers instead of re-running the login macro.
	t.refreshMu.Lock()
	if t.refreshEpoch == epochBefore {
		beforeHdrs := cloned.Header.Clone()
		if err := t.Handler.HandleRequest(cloned, resp.StatusCode); err != nil {
			t.refreshMu.Unlock()
			return resp, nil
		}
		t.refreshedHdrs = diffHeaders(beforeHdrs, cloned.Header)
		t.refreshEpoch++
	} else {
		applyHeaderSnapshot(cloned.Header, t.refreshedHdrs)
	}
	t.refreshMu.Unlock()

	// Drain and close the failed response before retrying.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	// Build a fresh retry request with the buffered body.
	retryReq := cloned.Clone(req.Context())
	if savedBody != nil {
		retryReq.Body = io.NopCloser(bytes.NewReader(savedBody))
		retryReq.ContentLength = int64(len(savedBody))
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
