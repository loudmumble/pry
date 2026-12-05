package main

import (
	"testing"

	"github.com/loudmumble/pry/pkg/proxy"
)

func TestPassiveDiscoveryStoreHarvestsJSAndJSONParams(t *testing.T) {
	store := newPassiveDiscoveryStore(500)

	// 1. JSON API response
	store.Ingest(&proxy.RequestEntry{
		Host:            "api.example.com",
		URL:             "https://api.example.com/v1/users?include_deleted=false",
		Path:            "/v1/users",
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		ResponseBody:    []byte(`{"user":{"account_id":42,"role":"admin","is_internal":true}}`),
	})

	// 2. HTML form response
	store.Ingest(&proxy.RequestEntry{
		Host:            "api.example.com",
		URL:             "https://api.example.com/settings",
		Path:            "/settings",
		ResponseHeaders: map[string][]string{"Content-Type": {"text/html"}},
		ResponseBody:    []byte(`<form><input type="hidden" name="csrf_nonce" value="abc" /><input name="debug_mode" /></form>`),
	})

	// 3. JavaScript bundle with route and query param
	store.Ingest(&proxy.RequestEntry{
		Host:            "api.example.com",
		URL:             "https://api.example.com/static/app.js",
		Path:            "/static/app.js",
		ResponseHeaders: map[string][]string{"Content-Type": {"application/javascript"}},
		ResponseBody:    []byte(`fetch("/api/v2/admin/export?format=csv&tenant_id=1")`),
	})

	snap := store.Snapshot("api.example.com")
	paramSet := make(map[string]bool)
	for _, p := range snap.Params {
		paramSet[p] = true
	}
	for _, want := range []string{"include_deleted", "account_id", "role", "is_internal", "csrf_nonce", "debug_mode", "tenant_id"} {
		if !paramSet[want] {
			t.Errorf("expected discovered param %q in %v", want, snap.Params)
		}
	}

	store.Clear("api.example.com")
	if len(store.Snapshot("api.example.com").Params) != 0 {
		t.Fatal("expected empty snapshot after Clear")
	}
}

func TestPassiveDiscoveryFormBodyAndHTMLTokenizer(t *testing.T) {
	store := newPassiveDiscoveryStore(500)

	// URL-encoded form request body
	store.Ingest(&proxy.RequestEntry{
		Host:           "form.example.com",
		URL:            "https://form.example.com/update",
		Path:           "/update",
		RequestHeaders: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}},
		RequestBody:    []byte("csrf_nonce=abc&debug_mode=1"),
	})

	// HTML response with spaces around '=', unquoted attr, and data-name (which must be ignored)
	store.Ingest(&proxy.RequestEntry{
		Host:            "form.example.com",
		URL:             "https://form.example.com/edit",
		Path:            "/edit",
		ResponseHeaders: map[string][]string{"Content-Type": {"text/html"}},
		ResponseBody:    []byte(`<form><input name = "spaced_field"><select name=unquoted_select></select><textarea data-name="ignored_attr" name="real_area"></textarea></form>`),
	})

	snap := store.Snapshot("form.example.com")
	got := make(map[string]bool)
	for _, p := range snap.Params {
		got[p] = true
	}
	for _, want := range []string{"csrf_nonce", "debug_mode", "spaced_field", "unquoted_select", "real_area"} {
		if !got[want] {
			t.Errorf("expected discovered param %q in %v", want, snap.Params)
		}
	}
	if got["ignored_attr"] {
		t.Errorf("data-name attribute should not be extracted as a form param: %v", snap.Params)
	}
}

func TestRedactRawHTTPHeaders(t *testing.T) {
	raw := "POST /api HTTP/1.1\r\nHost: target.test\r\nAuthorization: Bearer top-secret\r\nCookie: sid=xyz123\r\nX-Custom: keep-me\r\n\r\n{\"ok\":true}"
	redacted := redactRawHTTPHeaders(raw)
	if redacted == raw {
		t.Fatal("expected sensitive headers to be redacted")
	}
	if got := redacted; got != "POST /api HTTP/1.1\r\nHost: target.test\r\nAuthorization: [REDACTED]\r\nCookie: [REDACTED]\r\nX-Custom: keep-me\r\n\r\n{\"ok\":true}" {
		t.Fatalf("unexpected redacted output:\n%s", got)
	}
}
