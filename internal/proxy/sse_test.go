package proxy

import (
	"testing"
	"time"
)

func TestParseSSEStream_Basic(t *testing.T) {
	body := []byte("event: message\ndata: hello world\n\n")
	events := parseSSEStream(body)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Event != "message" {
		t.Errorf("expected event=message, got %q", events[0].Event)
	}
	if events[0].Data != "hello world" {
		t.Errorf("expected data='hello world', got %q", events[0].Data)
	}
}

func TestParseSSEStream_MultipleEvents(t *testing.T) {
	body := []byte("data: first\n\ndata: second\n\nevent: custom\ndata: third\n\n")
	events := parseSSEStream(body)
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
	if events[0].Data != "first" {
		t.Errorf("event[0] data=%q, want 'first'", events[0].Data)
	}
	if events[1].Data != "second" {
		t.Errorf("event[1] data=%q, want 'second'", events[1].Data)
	}
	if events[2].Event != "custom" {
		t.Errorf("event[2] event=%q, want 'custom'", events[2].Event)
	}
	if events[2].Data != "third" {
		t.Errorf("event[2] data=%q, want 'third'", events[2].Data)
	}
}

func TestParseSSEStream_MultiLineData(t *testing.T) {
	body := []byte("data: line one\ndata: line two\ndata: line three\n\n")
	events := parseSSEStream(body)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	expected := "line one\nline two\nline three"
	if events[0].Data != expected {
		t.Errorf("expected data=%q, got %q", expected, events[0].Data)
	}
}

func TestParseSSEStream_IDAndRetry(t *testing.T) {
	body := []byte("id: 42\nretry: 5000\nevent: update\ndata: payload\n\n")
	events := parseSSEStream(body)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].ID != "42" {
		t.Errorf("expected id=42, got %q", events[0].ID)
	}
	if events[0].Retry != 5000 {
		t.Errorf("expected retry=5000, got %d", events[0].Retry)
	}
}

func TestParseSSEStream_Comments(t *testing.T) {
	body := []byte(": this is a comment\ndata: actual data\n\n")
	events := parseSSEStream(body)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Data != "actual data" {
		t.Errorf("expected data='actual data', got %q", events[0].Data)
	}
}

func TestParseSSEStream_Empty(t *testing.T) {
	events := parseSSEStream(nil)
	if events != nil {
		t.Errorf("expected nil for empty input, got %v", events)
	}
	events = parseSSEStream([]byte(""))
	if events != nil {
		t.Errorf("expected nil for empty string, got %v", events)
	}
}

func TestParseSSEStream_CRLF(t *testing.T) {
	body := []byte("data: crlf test\r\n\r\n")
	events := parseSSEStream(body)
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Data != "crlf test" {
		t.Errorf("expected data='crlf test', got %q", events[0].Data)
	}
}

func TestParseSSEField(t *testing.T) {
	tests := []struct {
		line  string
		field string
		value string
	}{
		{"data: hello", "data", "hello"},
		{"data:hello", "data", "hello"},
		{"event: click", "event", "click"},
		{"id: 123", "id", "123"},
		{"retry: 3000", "retry", "3000"},
		{"fieldonly", "fieldonly", ""},
	}
	for _, tt := range tests {
		f, v := parseSSEField(tt.line)
		if f != tt.field || v != tt.value {
			t.Errorf("parseSSEField(%q) = (%q, %q), want (%q, %q)", tt.line, f, v, tt.field, tt.value)
		}
	}
}

func TestIsSSEResponse(t *testing.T) {
	if !isSSEResponse("text/event-stream") {
		t.Error("expected true for text/event-stream")
	}
	if !isSSEResponse("text/event-stream; charset=utf-8") {
		t.Error("expected true for text/event-stream with charset")
	}
	if !isSSEResponse("Text/Event-Stream") {
		t.Error("expected true for mixed case")
	}
	if isSSEResponse("text/html") {
		t.Error("expected false for text/html")
	}
	if isSSEResponse("application/json") {
		t.Error("expected false for application/json")
	}
}

func TestAnnotateSSEEntry_NoSSE(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
		ResponseBody:    []byte(`{"key":"value"}`),
	}
	annotateSSEEntry(entry)
	if entry.Comment != "" {
		t.Errorf("expected no comment for non-SSE response, got %q", entry.Comment)
	}
}

func TestAnnotateSSEEntry_SSE(t *testing.T) {
	body := []byte("event: message\ndata: hello\n\nevent: update\ndata: world\n\nevent: message\ndata: again\n\n")
	entry := &RequestEntry{
		ResponseHeaders: map[string][]string{"Content-Type": {"text/event-stream"}},
		ResponseBody:    body,
		Timestamp:       time.Now(),
	}
	annotateSSEEntry(entry)

	eventCount := entry.ResponseHeaders["X-Pry-SSE-Events"]
	if len(eventCount) == 0 || eventCount[0] != "3" {
		t.Errorf("expected X-Pry-SSE-Events=3, got %v", eventCount)
	}
	if entry.Comment == "" {
		t.Error("expected SSE comment annotation, got empty")
	}
}

func TestAnnotateSSEEntry_NilEntry(t *testing.T) {
	// Should not panic.
	annotateSSEEntry(nil)
}

func TestAnnotateSSEEntry_EmptyBody(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: map[string][]string{"Content-Type": {"text/event-stream"}},
		ResponseBody:    nil,
	}
	annotateSSEEntry(entry)
	if entry.Comment != "" {
		t.Errorf("expected no comment for empty body, got %q", entry.Comment)
	}
}
