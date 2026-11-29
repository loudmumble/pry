package proxy

import (
	"testing"
)

func TestSendToRepeater(t *testing.T) {
	entry := &RequestEntry{
		Method: "POST",
		URL:    "https://example.com/api",
		Host:   "example.com",
		Path:   "/api",
		RequestHeaders: map[string][]string{
			"Content-Type":  {"application/json"},
			"Authorization": {"Bearer token123"},
		},
		RequestBody: []byte(`{"key":"value"}`),
	}

	rr := SendToRepeater(entry)
	if rr.Method != "POST" {
		t.Errorf("expected POST, got %s", rr.Method)
	}
	if rr.URL != "https://example.com/api" {
		t.Errorf("expected URL, got %s", rr.URL)
	}
	if rr.Body != `{"key":"value"}` {
		t.Errorf("expected body, got %s", rr.Body)
	}
	if rr.Headers["Content-Type"] != "application/json" {
		t.Errorf("expected Content-Type header")
	}
}

func TestSendToRepeaterNilHeaders(t *testing.T) {
	entry := &RequestEntry{
		Method: "GET",
		URL:    "http://example.com",
	}
	rr := SendToRepeater(entry)
	if rr.Method != "GET" {
		t.Errorf("expected GET, got %s", rr.Method)
	}
	// Should not panic with nil headers
}

func TestSendToIntruder(t *testing.T) {
	entry := &RequestEntry{
		Method:   "GET",
		URL:      "https://example.com/search?q=test",
		Host:     "example.com",
		Path:     "/search",
		Protocol: "https",
		RequestHeaders: map[string][]string{
			"Host": {"example.com"},
		},
	}

	cfg := SendToIntruder(entry)
	if cfg.AttackType != AttackSniper {
		t.Errorf("expected sniper attack type")
	}
	if cfg.TargetHost != "example.com:443" {
		t.Errorf("expected example.com:443, got %s", cfg.TargetHost)
	}
	if cfg.Scheme != "https" {
		t.Errorf("expected https scheme, got %s", cfg.Scheme)
	}
	if cfg.Template == "" {
		t.Error("expected non-empty template")
	}
}

func TestSendToIntruderEmptyPath(t *testing.T) {
	entry := &RequestEntry{
		Method: "GET",
		URL:    "http://example.com",
		Host:   "example.com",
	}
	cfg := SendToIntruder(entry)
	if cfg.Template == "" {
		t.Error("expected non-empty template")
	}
	// Path should default to "/"
	if !contains(cfg.Template, "GET / HTTP/1.1") {
		t.Error("expected 'GET / HTTP/1.1' in template")
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && findSubstring(s, substr))
}

func findSubstring(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestSendToScanURL(t *testing.T) {
	entry := &RequestEntry{URL: "http://example.com/page"}
	if SendToScanURL(entry) != "http://example.com/page" {
		t.Error("expected URL passthrough")
	}
}
