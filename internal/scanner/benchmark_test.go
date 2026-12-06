package scanner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestScannerSignalQualityCorpus runs a reproducible, offline corpus of one
// hardened target and one intentionally vulnerable target to measure
// false-positive rate (FPR) and true-positive detection across releases.
func TestScannerSignalQualityCorpus(t *testing.T) {
	// 1. Clean, hardened target: sets all standard security headers, rejects
	//    untrusted CORS origins, encodes reflected input, no sensitive files.
	hardened := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if r.URL.Path != "/" && r.URL.Path != "/page" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html><head><title>Clean</title></head><body><p>Hello world</p></body></html>"))
	}))
	defer hardened.Close()

	// 2. Intentionally vulnerable target: missing security headers, permissive
	//    CORS reflection, and exposed .env file.
	vulnerable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if orig := r.Header.Get("Origin"); orig != "" {
			w.Header().Set("Access-Control-Allow-Origin", orig)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		switch r.URL.Path {
		case "/.env":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DB_PASSWORD=supersecret\nAWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE\n"))
			return
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "<html><body><form method=\"POST\" action=\"/submit\"><input name=\"x\"></form></body></html>")
		}
	}))
	defer vulnerable.Close()

	sc := New(4, 3*time.Second)

	// Run passive, quick, normal, and api profiles against hardened target:
	// expect zero High/Critical false positives across all profiles.
	for _, profile := range []string{"passive", "quick", "normal", "api"} {
		hardenedFindings, err := sc.ScanWithProfile(hardened.URL+"/page", profile)
		if err != nil {
			t.Fatalf("ScanWithProfile(hardened, %s): %v", profile, err)
		}
		highOrCritFP := 0
		for _, f := range hardenedFindings {
			if f.Severity == SeverityHigh || f.Severity == SeverityCritical {
				highOrCritFP++
				t.Errorf("unexpected high/critical FP on hardened target (%s): %s (%s)", profile, f.CheckName, f.Evidence)
			}
		}
		t.Logf("Signal benchmark [hardened/%s]: total=%d high_or_crit_fp=%d", profile, len(hardenedFindings), highOrCritFP)
	}

	// Run quick profile against vulnerable target: expect true positives.
	vulnFindings, err := sc.ScanWithProfile(vulnerable.URL+"/", "quick")
	if err != nil {
		t.Fatalf("ScanWithProfile(vulnerable, quick): %v", err)
	}
	foundChecks := make(map[string]bool, len(vulnFindings))
	for _, f := range vulnFindings {
		foundChecks[strings.ToLower(f.CheckName)] = true
	}
	if len(vulnFindings) == 0 {
		t.Fatal("expected findings on vulnerable corpus target, got 0")
	}
	t.Logf("Signal benchmark [vulnerable/quick]: total=%d unique_checks=%d", len(vulnFindings), len(foundChecks))
}

func BenchmarkScannerQuickProfile(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>OK</body></html>"))
	}))
	defer srv.Close()

	sc := New(4, 2*time.Second)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = sc.ScanWithProfile(srv.URL, "quick")
	}
}
