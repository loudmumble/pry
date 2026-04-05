package pipeline

import (
	"testing"
)

func TestDeduplicateURLs(t *testing.T) {
	urls := []string{
		"https://example.com/page",
		"https://example.com/page",
		"https://example.com/other",
		"https://example.com/page#section",
	}

	result := deduplicateURLs(urls)
	// "page" and "page#section" should deduplicate (fragment stripped)
	if len(result) != 2 {
		t.Errorf("expected 2 unique URLs, got %d: %v", len(result), result)
	}
}

func TestDeduplicateURLsEmpty(t *testing.T) {
	result := deduplicateURLs(nil)
	if len(result) != 0 {
		t.Errorf("expected 0, got %d", len(result))
	}
}

func TestNormalizeURL(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"https://example.com/path#frag", "https://example.com/path"},
		{"https://example.com/path?q=1", "https://example.com/path?q=1"},
		{"not-a-url", "not-a-url"},
	}

	for _, tt := range tests {
		got := normalizeURL(tt.input)
		if got != tt.expected {
			t.Errorf("normalizeURL(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}
