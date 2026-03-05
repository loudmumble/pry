package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepeatBasicGET(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "test")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "repeat test response")
	}))
	defer ts.Close()

	resp, err := Repeat(RepeatRequest{URL: ts.URL, Method: "GET"})
	if err != nil {
		t.Fatalf("Repeat failed: %v", err)
	}
	if resp.Status != 200 {
		t.Errorf("expected 200, got %d", resp.Status)
	}
	if resp.Body != "repeat test response" {
		t.Errorf("expected 'repeat test response', got %q", resp.Body)
	}
	if len(resp.Headers["X-Custom"]) == 0 || resp.Headers["X-Custom"][0] != "test" {
		t.Errorf("expected X-Custom=[test], got %v", resp.Headers["X-Custom"])
	}
	if resp.Size != len("repeat test response") {
		t.Errorf("expected size %d, got %d", len("repeat test response"), resp.Size)
	}
	if resp.DurationMs < 0 {
		t.Error("expected non-negative duration")
	}
}

func TestRepeatPOST(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, "created")
	}))
	defer ts.Close()

	resp, err := Repeat(RepeatRequest{URL: ts.URL, Method: "POST", Body: "data"})
	if err != nil {
		t.Fatalf("Repeat failed: %v", err)
	}
	if resp.Status != 201 {
		t.Errorf("expected 201, got %d", resp.Status)
	}
}

func TestRepeatWithHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer token123" {
			t.Errorf("expected auth header, got %q", auth)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	_, err := Repeat(RepeatRequest{
		URL:     ts.URL,
		Method:  "GET",
		Headers: map[string]string{"Authorization": "Bearer token123"},
	})
	if err != nil {
		t.Fatalf("Repeat failed: %v", err)
	}
}

func TestRepeatEmptyURL(t *testing.T) {
	_, err := Repeat(RepeatRequest{URL: ""})
	if err == nil {
		t.Error("expected error for empty URL")
	}
}

func TestRepeatInvalidURL(t *testing.T) {
	_, err := Repeat(RepeatRequest{URL: "not-a-url"})
	if err == nil {
		t.Error("expected error for invalid URL")
	}
}

func TestRepeatDefaultMethod(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	_, err := Repeat(RepeatRequest{URL: ts.URL})
	if err != nil {
		t.Fatalf("Repeat failed: %v", err)
	}
}

func TestRepeatFromHistoryNil(t *testing.T) {
	_, err := RepeatFromHistory(nil)
	if err == nil {
		t.Error("expected error for nil entry")
	}
}

func TestRepeatFromHistoryEntry(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "replayed")
	}))
	defer ts.Close()

	entry := &RequestEntry{
		Method:         "GET",
		URL:            ts.URL,
		RequestHeaders: http.Header{"Accept": {"application/json"}},
		RequestBody:    nil,
	}

	resp, err := RepeatFromHistory(entry)
	if err != nil {
		t.Fatalf("RepeatFromHistory failed: %v", err)
	}
	if resp.Status != 200 {
		t.Errorf("expected 200, got %d", resp.Status)
	}
	if resp.Body != "replayed" {
		t.Errorf("expected 'replayed', got %q", resp.Body)
	}
}

func TestRepeatNoRedirectFollow(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer ts.Close()

	resp, err := Repeat(RepeatRequest{URL: ts.URL, Method: "GET"})
	if err != nil {
		t.Fatalf("Repeat failed: %v", err)
	}
	// Should NOT follow redirects
	if resp.Status != 302 {
		t.Errorf("expected 302, got %d", resp.Status)
	}
}
