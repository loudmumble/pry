package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyFindingReproducesAndDetectsPatch(t *testing.T) {
	var patched atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if patched.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"safe"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"echo":"PRY_CANARY_99123"}`))
	}))
	defer srv.Close()

	sc := New(2, 5*time.Second)
	rawReq := "POST /api/check HTTP/1.1\r\nHost: " + srv.Listener.Addr().String() + "\r\nContent-Type: application/json\r\n\r\n{\"name\":\"PRY_CANARY_99123\"}"
	finding := Finding{
		CheckName:  "reflection-check",
		Severity:   SeverityMedium,
		URL:        srv.URL + "/api/check",
		Parameter:  "name",
		Payload:    "PRY_CANARY_99123",
		Evidence:   "PRY_CANARY_99123",
		RawRequest: rawReq,
	}

	res1 := sc.VerifyFinding(context.Background(), finding)
	if !res1.Verified || !res1.EvidenceFound || res1.StatusCode != 200 {
		t.Fatalf("expected verified finding while vulnerable, got %+v", res1)
	}
	if res1.RawResponse == "" {
		t.Fatal("expected RawResponse to be populated")
	}

	// Simulate patching the endpoint — re-verification must report not reproduced.
	patched.Store(true)
	res2 := sc.VerifyFinding(context.Background(), finding)
	if res2.Verified || res2.EvidenceFound {
		t.Fatalf("expected Verified=false after patch, got %+v", res2)
	}
}
