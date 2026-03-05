package output

import (
	"strings"
	"testing"
	"time"
)

func TestStatusColor(t *testing.T) {
	tests := []struct {
		code int
		want string
	}{
		{200, Green},
		{204, Green},
		{301, Cyan},
		{404, Yellow},
		{500, Red},
		{0, White},
	}
	for _, tt := range tests {
		got := StatusColor(tt.code)
		if got != tt.want {
			t.Errorf("StatusColor(%d) = %q, want %q", tt.code, got, tt.want)
		}
	}
}

func TestProgressBar(t *testing.T) {
	bar := ProgressBar(5, 10, 10)
	if len([]rune(bar)) != 10 {
		t.Errorf("ProgressBar(5,10,10) rune count = %d, want 10", len([]rune(bar)))
	}

	bar = ProgressBar(10, 10, 10)
	if bar != "██████████" {
		t.Errorf("ProgressBar(10,10,10) = %q, want full bar", bar)
	}

	bar = ProgressBar(0, 10, 10)
	if bar != "░░░░░░░░░░" {
		t.Errorf("ProgressBar(0,10,10) = %q, want empty bar", bar)
	}

	// Edge cases
	bar = ProgressBar(-1, 10, 10)
	if bar != "░░░░░░░░░░" {
		t.Errorf("ProgressBar(-1,10,10) should be empty")
	}

	bar = ProgressBar(15, 10, 10)
	if bar != "██████████" {
		t.Errorf("ProgressBar(15,10,10) should be full")
	}
}

func TestRelativeTime(t *testing.T) {
	now := time.Now()

	got := RelativeTime(now.Add(-30 * time.Second))
	if !strings.HasSuffix(got, "s ago") {
		t.Errorf("RelativeTime(30s ago) = %q, want '...s ago'", got)
	}

	got = RelativeTime(now.Add(-5 * time.Minute))
	if !strings.HasSuffix(got, "m ago") {
		t.Errorf("RelativeTime(5m ago) = %q, want '...m ago'", got)
	}

	got = RelativeTime(now.Add(-3 * time.Hour))
	if !strings.HasSuffix(got, "h ago") {
		t.Errorf("RelativeTime(3h ago) = %q, want '...h ago'", got)
	}

	got = RelativeTime(now.Add(-48 * time.Hour))
	if strings.HasSuffix(got, "ago") {
		t.Errorf("RelativeTime(48h ago) = %q, should be absolute", got)
	}

	got = RelativeTime(time.Time{})
	if got != "-" {
		t.Errorf("RelativeTime(zero) = %q, want '-'", got)
	}
}

func TestFormatJSONBody(t *testing.T) {
	got := FormatJSONBody(`{"key":"value"}`)
	if !strings.Contains(got, "  ") {
		t.Errorf("FormatJSONBody should indent: %q", got)
	}

	got = FormatJSONBody("not json")
	if got != "not json" {
		t.Errorf("FormatJSONBody should return original for invalid JSON: %q", got)
	}

	got = FormatJSONBody("")
	if got != "" {
		t.Errorf("FormatJSONBody('') should return empty: %q", got)
	}
}

func TestFormatXMLBody(t *testing.T) {
	got := FormatXMLBody(`<root><child>text</child></root>`)
	if !strings.Contains(got, "\n") {
		t.Errorf("FormatXMLBody should add newlines: %q", got)
	}

	got = FormatXMLBody("not xml {{{")
	if got != "not xml {{{" {
		t.Errorf("FormatXMLBody should return original for invalid XML: %q", got)
	}
}

func TestTermWidth(t *testing.T) {
	w := TermWidth()
	if w <= 0 {
		t.Errorf("TermWidth() = %d, want > 0", w)
	}
}

func TestSeverityBadge(t *testing.T) {
	// When not a TTY, badges should be plain text
	tests := []string{"critical", "high", "medium", "low", "info"}
	for _, sev := range tests {
		badge := SeverityBadge(sev)
		upper := strings.ToUpper(sev)
		if !strings.Contains(badge, upper) {
			t.Errorf("SeverityBadge(%q) = %q, should contain %q", sev, badge, upper)
		}
	}
}
