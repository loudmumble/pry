package interactsh

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestLocalOOBServerCorrelationAndWaitFor(t *testing.T) {
	srv, err := StartLocalOOB(LocalOOBConfig{MaxInteractions: 10})
	if err != nil {
		t.Fatalf("StartLocalOOB: %v", err)
	}
	defer srv.Close()

	tok, cbURL := srv.GeneratePayloadURL("ssrf-test")
	if tok == "" || !strings.Contains(cbURL, "/oob/"+tok+"/ssrf-test") {
		t.Fatalf("unexpected payload URL: tok=%q url=%q", tok, cbURL)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	waitDone := make(chan Interaction, 1)
	go func() {
		if ix, ok := srv.WaitFor(ctx, tok); ok {
			waitDone <- ix
		}
	}()

	// Trigger callback
	resp, err := http.Post(cbURL, "text/plain", strings.NewReader("canary=1"))
	if err != nil {
		t.Fatalf("POST callback: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	select {
	case ix := <-waitDone:
		if ix.UniqueID != tok {
			t.Fatalf("UniqueID = %q, want %q", ix.UniqueID, tok)
		}
		if !strings.Contains(ix.RawRequest, "canary=1") {
			t.Fatalf("expected body in RawRequest, got %q", ix.RawRequest)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for OOB interaction")
	}

	got := srv.InteractionsFor(tok)
	if len(got) != 1 {
		t.Fatalf("InteractionsFor(%q) = %d, want 1", tok, len(got))
	}
}

func TestLocalOOBServerRingBufferCap(t *testing.T) {
	srv, err := StartLocalOOB(LocalOOBConfig{MaxInteractions: 3})
	if err != nil {
		t.Fatalf("StartLocalOOB: %v", err)
	}
	defer srv.Close()

	for i := 0; i < 5; i++ {
		_, cbURL := srv.GeneratePayloadURL("ring")
		resp, err := http.Get(cbURL)
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		resp.Body.Close()
	}

	if got := len(srv.Interactions()); got != 3 {
		t.Fatalf("Interactions() len = %d, want 3 (ring cap)", got)
	}
}
