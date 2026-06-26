package dominvader

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
)

func chromeOrSkip(t *testing.T) {
	t.Helper()
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("no chromium/chrome available")
	}
}

// TestScanDetectsDOMXSS proves the canary flows location.hash -> innerHTML and
// is reported as a sink hit.
func TestScanDetectsDOMXSS(t *testing.T) {
	chromeOrSkip(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!doctype html><html><body><div id="x"></div>
<script>document.getElementById('x').innerHTML = decodeURIComponent(location.hash.slice(1));</script>
</body></html>`))
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := Scan(ctx, ts.URL, "", 15*time.Second)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	found := false
	for _, h := range res.Hits {
		if h.Sink == "innerHTML" && h.Source == "location.hash" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected innerHTML<-location.hash hit, got %+v", res.Hits)
	}
}

// TestScanCleanPage reports no hits when the page never routes a source to a sink.
func TestScanCleanPage(t *testing.T) {
	chromeOrSkip(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!doctype html><html><body><h1>safe</h1></body></html>`))
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := Scan(ctx, ts.URL, "", 15*time.Second)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res.Hits) != 0 {
		t.Fatalf("expected no hits on a clean page, got %+v", res.Hits)
	}
}
