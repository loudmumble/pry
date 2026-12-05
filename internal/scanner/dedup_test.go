package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestNormalizeRouteKey(t *testing.T) {
	k1 := NormalizeRouteKey("get", "https://api.example.com/v1/users/12345/orders/550e8400-e29b-41d4-a716-446655440000?b=2&a=1")
	k2 := NormalizeRouteKey("GET", "https://api.example.com/v1/users/99999/orders/11111111-2222-3333-4444-555555555555?a=9&b=8")
	if k1 != k2 {
		t.Fatalf("expected identical normalized keys:\n  k1=%s\n  k2=%s", k1, k2)
	}
	want := "GET https://api.example.com/v1/users/{int}/orders/{uuid}?a&b"
	if k1 != want {
		t.Fatalf("got %q, want %q", k1, want)
	}
}

func TestRouteDeduplicatorConcurrent(t *testing.T) {
	d := NewRouteDeduplicator()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			d.SeenOrAdd("GET", "https://example.com/items/"+string(rune('1'+id%5)))
		}(i)
	}
	wg.Wait()
	if d.Count() != 1 {
		t.Fatalf("expected 1 deduplicated route, got %d", d.Count())
	}
}

func TestSoft404BaselineSPACatchAll(t *testing.T) {
	spaShell := `<!doctype html><html><head><title>MyApp SPA</title></head><body><div id="root"></div><script src="/static/bundle.js"></script></body></html>`
	realSecret := `DB_PASSWORD=super_secret_prod_pass_999123\nAWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(realSecret))
			return
		}
		// SPA catch-all returns 200 OK with index.html for every unknown path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(spaShell))
	}))
	defer srv.Close()

	base := ComputeSoft404Baseline(context.Background(), srv.Client(), srv.URL)
	if !base.Valid {
		t.Fatal("expected valid HostBaseline")
	}
	if !base.IsSoft404(200, spaShell) {
		t.Fatal("expected SPA catch-all 200 OK shell to be classified as soft-404")
	}
	// Slight dynamic nonce difference should still be caught
	if !base.IsSoft404(200, strings.Replace(spaShell, "bundle.js", "bundle.js?v=99", 1)) {
		t.Fatal("expected SPA shell with minor cache-buster diff to be classified as soft-404")
	}
	if base.IsSoft404(200, realSecret) {
		t.Fatal("real /.env disclosure must NOT be classified as soft-404")
	}
}

func TestNormalizeRouteKeyEncodedBoundaries(t *testing.T) {
	kEncodedSlash := NormalizeRouteKey("GET", "https://example.com/files/a%2Fb")
	kTwoSegments := NormalizeRouteKey("GET", "https://example.com/files/a/b")
	if kEncodedSlash == kTwoSegments {
		t.Fatalf("encoded slash path collided with multi-segment path: %q", kEncodedSlash)
	}

	kAmpName := NormalizeRouteKey("GET", "https://example.com/search?a%26b=1")
	kTwoParams := NormalizeRouteKey("GET", "https://example.com/search?a=1&b=2")
	if kAmpName == kTwoParams {
		t.Fatalf("escaped query param name collided with two separate params: %q", kAmpName)
	}
}

func TestSoft404BaselineLargeSPAShell(t *testing.T) {
	// 100 KiB SPA shell exceeds the 64 KiB token sample window.
	largeShell := "<!doctype html><html><body><div id='root'></div>" + strings.Repeat("<!-- pad -->", 9000) + "</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(largeShell))
	}))
	defer srv.Close()

	base := ComputeSoft404Baseline(context.Background(), srv.Client(), srv.URL)
	if !base.Valid {
		t.Fatal("expected valid HostBaseline for large SPA shell")
	}
	if !base.IsSoft404(200, largeShell) {
		t.Fatalf("expected 100 KiB SPA shell (len=%d) to be classified as soft-404", len(largeShell))
	}
}
