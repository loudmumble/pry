package scanner

import (
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	s := New(4, 10*time.Second)
	if s == nil {
		t.Fatal("New returned nil")
	}
	if s.Concurrency != 4 {
		t.Errorf("Concurrency = %d, want 4", s.Concurrency)
	}
	if s.Timeout != 10*time.Second {
		t.Errorf("Timeout = %v, want 10s", s.Timeout)
	}
	if s.client == nil {
		t.Error("client is nil")
	}
}

func TestCheckNamesNotEmpty(t *testing.T) {
	s := New(1, 5*time.Second)
	names := s.CheckNames()
	if len(names) == 0 {
		t.Fatal("CheckNames returned empty list")
	}
}

func TestCheckNamesCount(t *testing.T) {
	s := New(1, 5*time.Second)
	names := s.CheckNames()
	// 20 built-in checks
	if len(names) != 20 {
		t.Errorf("CheckNames returned %d, want 20", len(names))
	}
}

func TestCheckNamesUnique(t *testing.T) {
	s := New(1, 5*time.Second)
	seen := make(map[string]bool)
	for _, name := range s.CheckNames() {
		if seen[name] {
			t.Errorf("duplicate check name: %s", name)
		}
		seen[name] = true
	}
}

func TestFilterChecks(t *testing.T) {
	s := New(1, 5*time.Second)
	original := len(s.Checks)
	s.FilterChecks([]string{"xss-reflected", "sqli-error"})
	if len(s.Checks) != 2 {
		t.Errorf("after filter: got %d checks, want 2 (from %d)", len(s.Checks), original)
	}
	names := s.CheckNames()
	nameSet := make(map[string]bool)
	for _, n := range names {
		nameSet[n] = true
	}
	if !nameSet["xss-reflected"] || !nameSet["sqli-error"] {
		t.Errorf("filtered checks missing expected: %v", names)
	}
}

func TestFilterChecksCaseInsensitive(t *testing.T) {
	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"XSS-REFLECTED"})
	if len(s.Checks) != 1 {
		t.Errorf("case-insensitive filter: got %d, want 1", len(s.Checks))
	}
}

func TestFilterChecksNoMatch(t *testing.T) {
	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"nonexistent-check"})
	if len(s.Checks) != 0 {
		t.Errorf("filter nonexistent: got %d, want 0", len(s.Checks))
	}
}

func TestInjectParam(t *testing.T) {
	tests := []struct {
		target string
		param  string
		value  string
		want   string
	}{
		{"https://example.com", "q", "test", "https://example.com?q=test"},
		{"https://example.com?a=1", "b", "2", "https://example.com?a=1&b=2"},
		{"https://example.com?q=old", "q", "new", "https://example.com?q=new"},
	}
	for _, tc := range tests {
		got := injectParam(tc.target, tc.param, tc.value)
		if got != tc.want {
			t.Errorf("injectParam(%q, %q, %q) = %q, want %q", tc.target, tc.param, tc.value, got, tc.want)
		}
	}
}

func TestInjectParamSpecialChars(t *testing.T) {
	got := injectParam("https://example.com", "q", "<script>alert(1)</script>")
	// URL should be properly encoded
	if got == "https://example.com?q=<script>alert(1)</script>" {
		t.Error("special chars should be URL-encoded")
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		input  string
		maxLen int
		want   string
	}{
		{"hello", 10, "hello"},
		{"hello world", 5, "hello..."},
		{"", 5, ""},
		{"ab", 2, "ab"},
		{"abc", 2, "ab..."},
	}
	for _, tc := range tests {
		got := truncate(tc.input, tc.maxLen)
		if got != tc.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", tc.input, tc.maxLen, got, tc.want)
		}
	}
}

func TestSeverityOrder(t *testing.T) {
	tests := []struct {
		sev  Severity
		want int
	}{
		{SeverityCritical, 0},
		{SeverityHigh, 1},
		{SeverityMedium, 2},
		{SeverityLow, 3},
		{SeverityInfo, 4},
		{Severity("unknown"), 5},
	}
	for _, tc := range tests {
		got := tc.sev.Order()
		if got != tc.want {
			t.Errorf("%s.Order() = %d, want %d", tc.sev, got, tc.want)
		}
	}
}

func TestSeverityOrdering(t *testing.T) {
	// Critical < High < Medium < Low < Info
	if SeverityCritical.Order() >= SeverityHigh.Order() {
		t.Error("critical should sort before high")
	}
	if SeverityHigh.Order() >= SeverityMedium.Order() {
		t.Error("high should sort before medium")
	}
	if SeverityMedium.Order() >= SeverityLow.Order() {
		t.Error("medium should sort before low")
	}
	if SeverityLow.Order() >= SeverityInfo.Order() {
		t.Error("low should sort before info")
	}
}

func TestScanEmptyChecks(t *testing.T) {
	s := New(1, 5*time.Second)
	s.Checks = nil // no checks
	findings := s.Scan("https://example.com")
	if len(findings) != 0 {
		t.Errorf("scan with no checks should return 0 findings, got %d", len(findings))
	}
}

func TestCheckCategories(t *testing.T) {
	s := New(1, 5*time.Second)
	validCategories := map[string]bool{
		"xss": true, "sqli": true, "traversal": true, "cmdi": true,
		"redirect": true, "ssti": true, "header": true, "cors": true, "info": true,
	}
	for _, c := range s.Checks {
		if !validCategories[c.Category] {
			t.Errorf("check %s has unexpected category: %q", c.Name, c.Category)
		}
	}
}
