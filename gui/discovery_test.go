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
