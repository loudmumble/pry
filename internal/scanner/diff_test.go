package scanner

import (
	"testing"
)

func TestDiffFindingsAllNew(t *testing.T) {
	current := []Finding{
		{CheckName: "xss-reflected", URL: "https://example.com/search?q=test", Parameter: "q"},
		{CheckName: "sqli-error", URL: "https://example.com/login", Parameter: "user"},
	}

	added, removed := DiffFindings(current, nil)
	if len(added) != 2 {
		t.Errorf("expected 2 added, got %d", len(added))
	}
	if len(removed) != 0 {
		t.Errorf("expected 0 removed, got %d", len(removed))
	}
}

func TestDiffFindingsNoNew(t *testing.T) {
	findings := []Finding{
		{CheckName: "xss-reflected", URL: "https://example.com/search?q=test", Parameter: "q"},
	}

	added, removed := DiffFindings(findings, findings)
	if len(added) != 0 {
		t.Errorf("expected 0 added, got %d", len(added))
	}
	if len(removed) != 0 {
		t.Errorf("expected 0 removed, got %d", len(removed))
	}
}

func TestDiffFindingsPartialOverlap(t *testing.T) {
	baseline := []Finding{
		{CheckName: "xss-reflected", URL: "https://example.com/search?q=test", Parameter: "q"},
		{CheckName: "sqli-error", URL: "https://example.com/login", Parameter: "user"},
	}
	current := []Finding{
		{CheckName: "xss-reflected", URL: "https://example.com/search?q=test", Parameter: "q"},
		{CheckName: "cors-misconfiguration", URL: "https://example.com/api", Parameter: ""},
	}

	added, removed := DiffFindings(current, baseline)
	if len(added) != 1 {
		t.Errorf("expected 1 added, got %d", len(added))
	}
	if len(added) > 0 && added[0].CheckName != "cors-misconfiguration" {
		t.Errorf("expected added finding cors-misconfiguration, got %s", added[0].CheckName)
	}
	if len(removed) != 1 {
		t.Errorf("expected 1 removed, got %d", len(removed))
	}
	if len(removed) > 0 && removed[0].CheckName != "sqli-error" {
		t.Errorf("expected removed finding sqli-error, got %s", removed[0].CheckName)
	}
}

func TestDiffFindingsCaseInsensitive(t *testing.T) {
	baseline := []Finding{
		{CheckName: "XSS-Reflected", URL: "https://Example.COM/Search?q=test", Parameter: "Q"},
	}
	current := []Finding{
		{CheckName: "xss-reflected", URL: "https://example.com/search?q=test", Parameter: "q"},
	}

	added, removed := DiffFindings(current, baseline)
	if len(added) != 0 {
		t.Errorf("expected 0 added (case-insensitive match), got %d", len(added))
	}
	if len(removed) != 0 {
		t.Errorf("expected 0 removed, got %d", len(removed))
	}
}

func TestDiffFindingsEmptyBoth(t *testing.T) {
	added, removed := DiffFindings(nil, nil)
	if len(added) != 0 {
		t.Errorf("expected 0 added, got %d", len(added))
	}
	if len(removed) != 0 {
		t.Errorf("expected 0 removed, got %d", len(removed))
	}
}
