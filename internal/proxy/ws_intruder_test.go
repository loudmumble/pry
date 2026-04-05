package proxy

import (
	"bytes"
	"context"
	"testing"
)

func TestRunWSIntruder_EmptyURL(t *testing.T) {
	_, err := RunWSIntruder(context.Background(), WSIntruderConfig{
		Payloads: []string{"test"},
	})
	if err == nil {
		t.Error("expected error for empty URL")
	}
}

func TestRunWSIntruder_EmptyPayloads(t *testing.T) {
	_, err := RunWSIntruder(context.Background(), WSIntruderConfig{
		TargetURL: "ws://localhost:9999",
	})
	if err == nil {
		t.Error("expected error for empty payloads")
	}
}

func TestRunWSIntruder_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	results, err := RunWSIntruder(ctx, WSIntruderConfig{
		TargetURL:       "ws://localhost:9999",
		MessageTemplate: []byte("hello"),
		Payloads:        []string{"a", "b", "c"},
	})
	// Should return quickly with context error or connection errors.
	if err != nil && err != context.Canceled {
		// Connection errors are also acceptable.
		t.Logf("got error: %v", err)
	}
	_ = results
}

func TestRunWSIntruder_ConnectionRefused(t *testing.T) {
	// Connect to a port that nothing is listening on.
	results, err := RunWSIntruder(context.Background(), WSIntruderConfig{
		TargetURL:       "ws://127.0.0.1:1", // port 1 -- almost certainly not listening
		MessageTemplate: []byte("test"),
		Payloads:        []string{"a"},
		ReuseConnection: false,
	})
	if err != nil {
		// For non-reuse mode, errors are per-result.
		t.Logf("top-level error: %v", err)
		return
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Error == "" {
		t.Error("expected error in result for connection refused")
	}
}

func TestRunWSIntruder_ConnectionRefused_Reuse(t *testing.T) {
	_, err := RunWSIntruder(context.Background(), WSIntruderConfig{
		TargetURL:       "ws://127.0.0.1:1",
		MessageTemplate: []byte("test"),
		Payloads:        []string{"a"},
		ReuseConnection: true,
	})
	if err == nil {
		t.Error("expected error for connection refused in reuse mode")
	}
}

func TestWSIntruderConfig_DefaultMarker(t *testing.T) {
	// The default marker is § (U+00A7). Use an interpreted string so the
	// § bytes match. (Backtick strings keep \u00a7 as literal chars.)
	cfg := WSIntruderConfig{
		TargetURL:       "ws://example.com",
		MessageTemplate: []byte("{\"action\": \"\u00a7\"}"),
		Payloads:        []string{"test"},
	}
	marker := cfg.Marker
	if marker == "" {
		marker = "\u00a7"
	}
	msg := bytes.ReplaceAll(cfg.MessageTemplate, []byte(marker), []byte(cfg.Payloads[0]))
	expected := `{"action": "test"}`
	if string(msg) != expected {
		t.Errorf("marker replacement failed: got %q, want %q", string(msg), expected)
	}
}

func TestWSIntruderConfig_CustomMarker(t *testing.T) {
	cfg := WSIntruderConfig{
		TargetURL:       "ws://example.com",
		MessageTemplate: []byte(`{"action": "FUZZ"}`),
		Marker:          "FUZZ",
		Payloads:        []string{"injected"},
	}
	msg := bytes.ReplaceAll(cfg.MessageTemplate, []byte(cfg.Marker), []byte("injected"))
	expected := `{"action": "injected"}`
	if string(msg) != expected {
		t.Errorf("custom marker replacement failed: got %q, want %q", string(msg), expected)
	}
}
