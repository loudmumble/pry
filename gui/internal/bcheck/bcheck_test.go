package bcheck

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseAndRunNativeBurpV2DSL(t *testing.T) {
	dsl := `
metadata:
    language: v2-beta
    name: "Exposed Debug Header"
    description: "Detects debug headers in responses"
    author: "pry"
    tags: "passive, debug"

given response then
    if {base.response.status_code} is "200" and {base.response.headers} contains "X-Debug-Token" then
        report issue:
            severity: medium
            confidence: certain
            detail: "Response leaked X-Debug-Token header"
    end if
`
	bc, err := Parse([]byte(dsl))
	if err != nil {
		t.Fatalf("Parse native Burp DSL: %v", err)
	}
	if bc.Metadata.Name != "Exposed Debug Header" {
		t.Fatalf("Name = %q, want Exposed Debug Header", bc.Metadata.Name)
	}
	if len(bc.Then) != 1 || bc.Then[0].If == nil {
		t.Fatalf("expected 1 if step, got %+v", bc.Then)
	}

	hdrs := http.Header{"X-Debug-Token": {"abc123"}}
	res := RunPassiveCheck(bc, "https://example.com/api", "GET", "", 200, "ok", hdrs)
	if len(res.Issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(res.Issues))
	}
	if res.Issues[0].Severity != "medium" {
		t.Fatalf("severity = %q, want medium", res.Issues[0].Severity)
	}
}

func TestParseAndRunActiveBurpV2DSL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/debug" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DEBUG_MODE=enabled"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dsl := `
metadata:
    language: v2-beta
    name: "Active Debug Endpoint"
    author: "pry"

given host then
    send request called check:
        method: "GET"
        path: "/.well-known/debug"
    if {check.response.status_code} is "200" and {check.response.body} matches "DEBUG_MODE=enabled" then
        report issue:
            severity: high
            confidence: firm
            detail: "Debug endpoint exposed"
    end if
`
	bc, err := Parse([]byte(dsl))
	if err != nil {
		t.Fatalf("Parse active DSL: %v", err)
	}

	// Passive runner must skip active checks.
	passiveRes := RunPassiveCheck(bc, srv.URL, "GET", "", 200, "DEBUG_MODE=enabled", nil)
	if len(passiveRes.Issues) != 0 {
		t.Fatalf("RunPassiveCheck must not fire active checks, got %d issues", len(passiveRes.Issues))
	}

	// Active runner executes the probe and reports the issue.
	activeRes := RunCheck(bc, srv.URL+"/", "GET", "", nil)
	if len(activeRes.Issues) != 1 {
		t.Fatalf("RunCheck expected 1 issue, got %d (err=%q)", len(activeRes.Issues), activeRes.Error)
	}
}
