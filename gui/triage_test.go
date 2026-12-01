package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/loudmumble/pry/pkg/proxy"
)

func TestPassiveTriageEngineDetectionAndDedup(t *testing.T) {
	eng := newPassiveTriageEngine(50)

	entry := &proxy.RequestEntry{
		ID:             "req-1",
		Method:         "POST",
		URL:            "https://api.example.com/users/42",
		ResponseStatus: 200,
		RequestHeaders: map[string][]string{
			"Cookie": {"session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"},
		},
		RequestBody: []byte(`{"role":"admin"}`),
	}

	first := eng.Analyze(entry)
	if len(first) < 3 {
		t.Fatalf("expected at least 3 suggestions (idor, jwt, csrf), got %d: %+v", len(first), first)
	}

	// Second identical endpoint must deduplicate to 0 new suggestions.
	second := eng.Analyze(entry)
	if len(second) != 0 {
		t.Fatalf("expected deduplication to emit 0 repeat suggestions, got %d", len(second))
	}
}

func TestNormalizedAuthzSimilarityIgnoresDynamicNoise(t *testing.T) {
	a := `{"user":"alice","req_id":"550e8400-e29b-41d4-a716-446655440000","ts":"2026-11-30T10:00:00Z","csrf_token":"aaaaaaaaaaaaaaaa"}`
	b := `{"user":"alice","req_id":"11111111-2222-3333-4444-555555555555","ts":"2026-11-30T10:05:12Z","csrf_token":"bbbbbbbbbbbbbbbb"}`
	sim := normalizedSimilarity(a, b)
	if sim < 0.99 {
		t.Fatalf("normalizedSimilarity = %f, want >= 0.99 after stripping UUID/timestamp/CSRF noise", sim)
	}
}

func TestOpenAPIAndGraphQLToRepeater(t *testing.T) {
	app := NewApp()

	spec := `{
		"servers": [{"url": "https://api.example.com"}],
		"paths": {
			"/users/{id}": {
				"get": {
					"summary": "Get user",
					"parameters": [{"name": "id", "in": "path"}]
				}
			}
		}
	}`
	items, err := app.ParseOpenAPIToRepeater(spec, "", "Bearer tok123")
	if err != nil {
		t.Fatalf("ParseOpenAPIToRepeater: %v", err)
	}
	if len(items) != 1 || items[0].URL != "https://api.example.com/users/1" || items[0].Headers["Authorization"] != "Bearer tok123" {
		t.Fatalf("unexpected OpenAPI items: %+v", items)
	}

	gqlIntrospection := `{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"types": [{"name": "Query", "fields": [{"name": "me"}]}]
			}
		}
	}`
	gqlItems, err := app.ParseGraphQLSchemaToRepeater(gqlIntrospection, "https://api.example.com/graphql", "Bearer tok123")
	if err != nil {
		t.Fatalf("ParseGraphQLSchemaToRepeater: %v", err)
	}
	if len(gqlItems) != 1 || !strings.Contains(gqlItems[0].Body, "query { me }") {
		t.Fatalf("unexpected GraphQL items: %+v", gqlItems)
	}
}

func TestRunQuickRaceTestHTTP1(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("redeemed"))
	}))
	defer srv.Close()

	app := NewApp()
	raw := "POST /redeem HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\nContent-Length: 4\r\n\r\ntest"
	summary, err := app.RunQuickRaceTest(QuickRaceRequest{
		RawRequest: raw,
		TargetURL:  srv.URL + "/redeem",
		Count:      4,
		Engine:     "http1_threaded",
	})
	if err != nil {
		t.Fatalf("RunQuickRaceTest: %v", err)
	}
	if summary.TotalSent != 4 || summary.StatusCounts[200] != 4 || !summary.PossibleRace {
		t.Fatalf("unexpected race summary: %+v", summary)
	}
}
