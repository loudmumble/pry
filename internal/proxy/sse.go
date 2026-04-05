package proxy

import (
	"fmt"
	"strings"
	"time"
)

// SSEEvent represents a single Server-Sent Events event parsed from a
// text/event-stream response.
type SSEEvent struct {
	ID        string    `json:"id,omitempty"`
	Event     string    `json:"event,omitempty"`
	Data      string    `json:"data"`
	Retry     int       `json:"retry,omitempty"` // milliseconds
	Timestamp time.Time `json:"timestamp"`
}

// parseSSEStream parses a text/event-stream body into individual SSE events.
// Per the SSE spec, events are separated by blank lines (\n\n), and each
// event contains field lines (event:, data:, id:, retry:).
func parseSSEStream(body []byte) []SSEEvent {
	if len(body) == 0 {
		return nil
	}

	var events []SSEEvent
	now := time.Now()

	// Split on double newlines to separate events.
	// The spec allows \n, \r\n, or \r as line endings.
	normalized := strings.ReplaceAll(string(body), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	blocks := strings.Split(normalized, "\n\n")

	for _, block := range blocks {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}

		event := SSEEvent{Timestamp: now}
		hasData := false

		lines := strings.Split(block, "\n")
		var dataLines []string

		for _, line := range lines {
			// Lines starting with : are comments — skip them.
			if strings.HasPrefix(line, ":") {
				continue
			}

			field, value := parseSSEField(line)
			switch field {
			case "event":
				event.Event = value
			case "data":
				dataLines = append(dataLines, value)
				hasData = true
			case "id":
				event.ID = value
			case "retry":
				var retry int
				if _, err := fmt.Sscanf(value, "%d", &retry); err == nil {
					event.Retry = retry
				}
			}
		}

		if hasData || event.Event != "" || event.ID != "" {
			event.Data = strings.Join(dataLines, "\n")
			events = append(events, event)
		}
	}

	return events
}

// parseSSEField splits an SSE line into field name and value.
// Per spec: "field: value" or "field:value" or just "field" (value is empty).
func parseSSEField(line string) (string, string) {
	colonIdx := strings.IndexByte(line, ':')
	if colonIdx < 0 {
		return line, ""
	}

	field := line[:colonIdx]
	value := line[colonIdx+1:]

	// Per spec, a single leading space after the colon is stripped.
	if strings.HasPrefix(value, " ") {
		value = value[1:]
	}

	return field, value
}

// isSSEResponse checks if a response has the text/event-stream content type.
func isSSEResponse(contentType string) bool {
	ct := strings.ToLower(contentType)
	return strings.HasPrefix(ct, "text/event-stream")
}

// annotateSSEEntry enriches a RequestEntry with parsed SSE event metadata
// when the response is a text/event-stream. The SSE events are stored as
// a summary in the entry's Comment field and the response headers are
// annotated with event count information.
func annotateSSEEntry(entry *RequestEntry) {
	if entry == nil || len(entry.ResponseBody) == 0 {
		return
	}

	ct := ""
	if entry.ResponseHeaders != nil {
		vals := entry.ResponseHeaders["Content-Type"]
		if len(vals) > 0 {
			ct = vals[0]
		}
	}

	if !isSSEResponse(ct) {
		return
	}

	events := parseSSEStream(entry.ResponseBody)
	if len(events) == 0 {
		return
	}

	// Add metadata header so the UI can identify this as an SSE stream.
	if entry.ResponseHeaders == nil {
		entry.ResponseHeaders = make(map[string][]string)
	}
	entry.ResponseHeaders["X-Pry-SSE-Events"] = []string{fmt.Sprintf("%d", len(events))}

	// Build a summary of event types for the comment field.
	typeCounts := make(map[string]int)
	for _, ev := range events {
		name := ev.Event
		if name == "" {
			name = "message"
		}
		typeCounts[name]++
	}

	var sb strings.Builder
	sb.WriteString("[SSE Stream] ")
	first := true
	for name, count := range typeCounts {
		if !first {
			sb.WriteString(", ")
		}
		fmt.Fprintf(&sb, "%s:%d", name, count)
		first = false
	}

	if entry.Comment != "" {
		entry.Comment = entry.Comment + " | " + sb.String()
	} else {
		entry.Comment = sb.String()
	}
}
