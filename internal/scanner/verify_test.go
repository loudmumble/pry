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

func TestVerifyFindingChunkedWhitespaceAndLargeBody(t *testing.T) {
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 128)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		w.WriteHeader(http.StatusOK)
		// Place evidence after 70 KiB (beyond the 64 KiB RawResponse display limit).
		pad := make([]byte, 70000)
		for i := range pad {
			pad[i] = 'x'
		}
		_, _ = w.Write(pad)
		_, _ = w.Write([]byte("EVIDENCE_AT_OFFSET_70K"))
	}))
	defer srv.Close()

	sc := New(1, 5*time.Second)

	// 1. Chunked POST body must be decoded to "abc" before replay.
	chunkedReq := "POST /replay HTTP/1.1\r\nHost: " + srv.Listener.Addr().String() + "\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
	res := sc.VerifyFinding(context.Background(), Finding{
		URL:        srv.URL + "/replay",
		Evidence:   "EVIDENCE_AT_OFFSET_70K",
		RawRequest: chunkedReq,
	})
	if !res.Verified || !res.EvidenceFound {
		t.Fatalf("expected evidence past 64 KiB to be verified, got %+v", res)
	}
	if gotBody != "abc" {
		t.Fatalf("expected decoded chunked body 'abc', server received %q", gotBody)
	}

	// 2. Trailing whitespace in request body must be preserved on replay.
	wsReq := "POST /replay HTTP/1.1\r\nHost: " + srv.Listener.Addr().String() + "\r\nContent-Type: text/plain\r\n\r\nabc "
	resWS := sc.VerifyFinding(context.Background(), Finding{
		URL:        srv.URL + "/replay",
		Evidence:   "EVIDENCE_AT_OFFSET_70K",
		RawRequest: wsReq,
	})
	if !resWS.Verified {
		t.Fatalf("expected verified whitespace replay, got %+v", resWS)
	}
	if gotBody != "abc " {
		t.Fatalf("expected trailing space preserved ('abc '), server received %q", gotBody)
	}
}
