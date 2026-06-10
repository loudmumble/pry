package proxy

import (
	"path/filepath"
	"testing"
)

// SaveFindingFull must round-trip the full marshaled finding so rich fields
// (CVSS, confidence, raw request/response, remediation, …) survive a reload.
func TestSaveFindingFull_RoundTrip(t *testing.T) {
	h, err := OpenHistoryDBAt(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	full := `{"check_name":"sqli-error","severity":"high","cvss":8.2,"confidence":"firm","url":"http://x/?id=1","raw_response":"HTTP/1.1 500","remediation":"parameterize"}`
	if err := h.SaveFindingFull("sqli-error", "high", "http://x/?id=1", "id", "1' OR 1=1", "sql error", "SQLi", "active", full); err != nil {
		t.Fatalf("save: %v", err)
	}

	rows, err := h.GetFindings(10)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}
	if rows[0].FindingJSON != full {
		t.Fatalf("finding_json not preserved:\n got=%s\nwant=%s", rows[0].FindingJSON, full)
	}
	if rows[0].CheckName != "sqli-error" || rows[0].Severity != "high" {
		t.Errorf("summary columns wrong: %+v", rows[0])
	}
}

// The legacy column-only SaveFinding still works and leaves finding_json empty.
func TestSaveFinding_ColumnOnly(t *testing.T) {
	h, err := OpenHistoryDBAt(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := h.SaveFinding("xss-reflected", "medium", "http://x", "q", "<x>", "reflected", "XSS", "passive"); err != nil {
		t.Fatalf("save: %v", err)
	}
	rows, err := h.GetFindings(10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d (err %v)", len(rows), err)
	}
	if rows[0].FindingJSON != "" {
		t.Errorf("expected empty finding_json, got %q", rows[0].FindingJSON)
	}
}
