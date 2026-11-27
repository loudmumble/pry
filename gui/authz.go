package main

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// ─── Authorization tester ────────────────────────────────────────────────────
//
// Replays requests from the history three ways — as recorded, with a second
// user's session, and with no session — and compares what comes back. A
// request that the second user can make with the same result as its owner,
// while an anonymous visitor cannot, is a broken access control candidate.

// AuthzHeader is one header of the second session.
type AuthzHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AuthzRequest configures a run.
type AuthzRequest struct {
	EntryIDs []string `json:"entry_ids"`
	// AltHeaders replace the same-named headers of each request (typically
	// Cookie and/or Authorization of a lower-privileged user).
	AltHeaders []AuthzHeader `json:"alt_headers"`
	// SessionHeaders are removed for the anonymous replay. Empty means
	// Cookie and Authorization plus every header named in AltHeaders.
	SessionHeaders []string `json:"session_headers"`
	TestAnonymous  bool     `json:"test_anonymous"`
	TimeoutMs      int      `json:"timeout_ms"`
}

// AuthzRow is the outcome for one request.
type AuthzRow struct {
	EntryID    string `json:"entry_id"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	OrigStatus int    `json:"orig_status"`
	OrigLength int    `json:"orig_length"`
	AltStatus  int    `json:"alt_status"`
	AltLength  int    `json:"alt_length"`
	AnonStatus int    `json:"anon_status"`
	AnonLength int    `json:"anon_length"`
	// Verdict: bypass | enforced | public | different | baseline_failed | error
	Verdict string `json:"verdict"`
	Detail  string `json:"detail"`
}

const authzMaxEntries = 500

// authzSimilar reports whether two responses look like the same resource: the
// same status and bodies within 5% (or 32 bytes) of each other in length.
func authzSimilar(statusA, lenA, statusB, lenB int) bool {
	if statusA != statusB {
		return false
	}
	diff := lenA - lenB
	if diff < 0 {
		diff = -diff
	}
	larger := lenA
	if lenB > larger {
		larger = lenB
	}
	return diff <= 32 || diff*20 <= larger
}

func authzDenied(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden ||
		(status >= 300 && status < 400)
}

// authzVerdict classifies one row from the three replays. anonTested says
// whether the anonymous replay was made.
func authzVerdict(origStatus, origLen, altStatus, altLen, anonStatus, anonLen int, anonTested bool) (string, string) {
	if origStatus < 200 || origStatus >= 300 {
		return "baseline_failed", fmt.Sprintf("the original session now gets %d — it may have expired, so there is nothing to compare against", origStatus)
	}
	if authzDenied(altStatus) || altStatus >= 400 {
		return "enforced", fmt.Sprintf("second session is refused (%d)", altStatus)
	}
	if !authzSimilar(origStatus, origLen, altStatus, altLen) {
		return "different", "second session gets a different response — likely its own data; review if this resource is not per-user"
	}
	if anonTested && authzSimilar(origStatus, origLen, anonStatus, anonLen) {
		return "public", "served the same without any session"
	}
	if anonTested {
		return "bypass", "second session receives the same response as the owner, and an anonymous request does not"
	}
	return "bypass", "second session receives the same response as the owner (anonymous access not tested, so this may be a public resource)"
}

func (a *App) authzReplay(entry *proxy.RequestEntry, headers map[string]string, timeoutMs int, verifyTLS bool) (int, int, error) {
	target := entry.URL
	if !strings.Contains(target, "://") {
		target = "https://" + entry.Host + entry.Path
	}
	resp, err := proxy.Repeat(proxy.RepeatRequest{
		Method:    entry.Method,
		URL:       target,
		Headers:   headers,
		Body:      string(entry.RequestBody),
		Timeout:   timeoutMs,
		VerifyTLS: verifyTLS,
	})
	if err != nil {
		return 0, 0, err
	}
	return resp.Status, len(resp.Body), nil
}

// AuthzCompare runs the comparison for the given history entries. Each row is
// also emitted as an "authz:row" event as soon as it is ready.
func (a *App) AuthzCompare(req AuthzRequest) ([]AuthzRow, error) {
	if len(req.EntryIDs) == 0 {
		return nil, fmt.Errorf("no requests selected")
	}
	if len(req.AltHeaders) == 0 {
		return nil, fmt.Errorf("enter at least one header of the second session (for example its Cookie)")
	}
	if len(req.EntryIDs) > authzMaxEntries {
		req.EntryIDs = req.EntryIDs[:authzMaxEntries]
	}
	if req.TimeoutMs <= 0 {
		req.TimeoutMs = 15000
	}

	a.mu.RLock()
	verifyTLS := a.settings.SSLVerify
	a.mu.RUnlock()

	session := map[string]bool{"cookie": true, "authorization": true}
	for _, h := range req.SessionHeaders {
		if name := strings.ToLower(strings.TrimSpace(h)); name != "" {
			session[name] = true
		}
	}
	for _, h := range req.AltHeaders {
		session[strings.ToLower(strings.TrimSpace(h.Name))] = true
	}

	rows := make([]AuthzRow, 0, len(req.EntryIDs))
	for _, id := range req.EntryIDs {
		entry := a.GetEntry(id)
		if entry == nil {
			continue
		}
		row := AuthzRow{EntryID: id, Method: entry.Method, URL: entry.URL}

		orig := make(map[string]string, len(entry.RequestHeaders))
		alt := make(map[string]string, len(entry.RequestHeaders))
		anon := make(map[string]string, len(entry.RequestHeaders))
		for name, values := range entry.RequestHeaders {
			lower := strings.ToLower(name)
			// The client sets these itself; replaying stale values breaks the request.
			if lower == "content-length" || lower == "accept-encoding" || lower == "connection" {
				continue
			}
			value := strings.Join(values, ", ")
			if lower == "cookie" {
				value = strings.Join(values, "; ")
			}
			orig[name] = value
			if !session[lower] {
				alt[name] = value
				anon[name] = value
			}
		}
		for _, h := range req.AltHeaders {
			if name := strings.TrimSpace(h.Name); name != "" {
				alt[name] = h.Value
			}
		}

		var err error
		if row.OrigStatus, row.OrigLength, err = a.authzReplay(entry, orig, req.TimeoutMs, verifyTLS); err == nil {
			row.AltStatus, row.AltLength, err = a.authzReplay(entry, alt, req.TimeoutMs, verifyTLS)
		}
		if err == nil && req.TestAnonymous {
			row.AnonStatus, row.AnonLength, err = a.authzReplay(entry, anon, req.TimeoutMs, verifyTLS)
		}
		if err != nil {
			row.Verdict, row.Detail = "error", err.Error()
		} else {
			row.Verdict, row.Detail = authzVerdict(row.OrigStatus, row.OrigLength, row.AltStatus, row.AltLength,
				row.AnonStatus, row.AnonLength, req.TestAnonymous)
		}

		rows = append(rows, row)
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "authz:row", row)
		}
	}
	return rows, nil
}
