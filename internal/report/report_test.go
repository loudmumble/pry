package report

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/proteus/internal/tracker"
)

func sampleIssues() []tracker.Issue {
	now := time.Now().UTC()
	return []tracker.Issue{
		{
			ID:          "ISS-001",
			CheckName:   "sqli-error",
			Severity:    "critical",
			Confidence:  "certain",
			URL:         "https://example.com/users?id=1",
			Parameter:   "id",
			Payload:     "1' OR '1'='1",
			Evidence:    "SQL syntax error in response",
			Description: "Error-based SQL injection in user lookup",
			Status:      tracker.StatusConfirmed,
			Notes:       "Verified manually",
			Tags:        []string{"priority", "database"},
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "ISS-002",
			CheckName:   "xss-reflected",
			Severity:    "high",
			Confidence:  "firm",
			URL:         "https://example.com/search?q=test",
			Parameter:   "q",
			Payload:     "<script>alert(1)</script>",
			Evidence:    "Reflected in response body",
			Description: "Reflected XSS in search parameter",
			Status:      tracker.StatusNew,
			Tags:        []string{"web"},
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "ISS-003",
			CheckName:   "cors-misconfiguration",
			Severity:    "medium",
			Confidence:  "certain",
			URL:         "https://example.com/api/data",
			Description: "CORS allows any origin",
			Evidence:    "Access-Control-Allow-Origin: *",
			Status:      tracker.StatusNew,
			CreatedAt:   now,
			UpdatedAt:   now,
		},
		{
			ID:          "ISS-004",
			CheckName:   "info-disclosure",
			Severity:    "info",
			Confidence:  "tentative",
			URL:         "https://example.com/debug",
			Description: "Debug endpoint exposed",
			Evidence:    "Stack trace visible",
			Status:      tracker.StatusFalsePositive,
			Notes:       "Only accessible internally",
			CreatedAt:   now,
			UpdatedAt:   now,
		},
	}
}

func TestComputeStats(t *testing.T) {
	issues := sampleIssues()
	stats := ComputeStats(issues)

	if stats.TotalIssues != 4 {
		t.Errorf("expected 4 total, got %d", stats.TotalIssues)
	}
	if stats.BySeverity["critical"] != 1 {
		t.Errorf("expected 1 critical, got %d", stats.BySeverity["critical"])
	}
	if stats.BySeverity["high"] != 1 {
		t.Errorf("expected 1 high, got %d", stats.BySeverity["high"])
	}
	if stats.ByStatus[string(tracker.StatusNew)] != 2 {
		t.Errorf("expected 2 new, got %d", stats.ByStatus[string(tracker.StatusNew)])
	}
	if len(stats.TopVulnTypes) != 4 {
		t.Errorf("expected 4 vuln types, got %d", len(stats.TopVulnTypes))
	}
}

func TestGenerateHTML(t *testing.T) {
	issues := sampleIssues()
	stats := ComputeStats(issues)

	data := ReportData{
		Config: ReportConfig{
			Title:           "Security Assessment Report",
			Author:          "Proteus Scanner",
			Target:          "example.com",
			Description:     "Automated vulnerability scan results",
			IncludeEvidence: true,
		},
		Issues:     issues,
		ScanDate:   time.Now().UTC(),
		Statistics: stats,
	}

	html, err := GenerateHTML(data)
	if err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}

	htmlStr := string(html)

	// Verify essential HTML structure
	checks := []string{
		"<!DOCTYPE html>",
		"Security Assessment Report",
		"Proteus Scanner",
		"example.com",
		"Executive Summary",
		"Statistics",
		"Issue Details",
		"sqli-error",
		"xss-reflected",
		"cors-misconfiguration",
		"ISS-001",
		"@media print",
		"conic-gradient",
	}

	for _, check := range checks {
		if !strings.Contains(htmlStr, check) {
			t.Errorf("HTML missing expected content: %q", check)
		}
	}

	// Verify no external resources
	if strings.Contains(htmlStr, "<script src=") {
		t.Error("HTML contains external script references")
	}
	if strings.Contains(htmlStr, "<link rel=\"stylesheet\" href=") {
		t.Error("HTML contains external stylesheet references")
	}
}

func TestGenerateHTMLEmpty(t *testing.T) {
	data := ReportData{
		Config: ReportConfig{
			Title: "Empty Report",
		},
		Issues:     nil,
		ScanDate:   time.Now().UTC(),
		Statistics: ComputeStats(nil),
	}

	html, err := GenerateHTML(data)
	if err != nil {
		t.Fatalf("GenerateHTML empty: %v", err)
	}

	if !strings.Contains(string(html), "No issues to display") {
		t.Error("empty report should show 'No issues to display'")
	}
}

func TestGenerateJSON(t *testing.T) {
	issues := sampleIssues()
	stats := ComputeStats(issues)

	data := ReportData{
		Config: ReportConfig{
			Title:  "JSON Report",
			Author: "Test",
		},
		Issues:     issues,
		ScanDate:   time.Now().UTC(),
		Statistics: stats,
	}

	jsonBytes, err := GenerateJSON(data)
	if err != nil {
		t.Fatalf("GenerateJSON: %v", err)
	}

	// Verify valid JSON
	var parsed ReportData
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Fatalf("unmarshal JSON output: %v", err)
	}

	if parsed.Config.Title != "JSON Report" {
		t.Errorf("expected title 'JSON Report', got %q", parsed.Config.Title)
	}
	if len(parsed.Issues) != 4 {
		t.Errorf("expected 4 issues, got %d", len(parsed.Issues))
	}
	if parsed.Statistics.TotalIssues != 4 {
		t.Errorf("expected total 4, got %d", parsed.Statistics.TotalIssues)
	}
}

func TestGenerateCSV(t *testing.T) {
	issues := sampleIssues()

	csvBytes, err := GenerateCSV(issues)
	if err != nil {
		t.Fatalf("GenerateCSV: %v", err)
	}

	r := csv.NewReader(strings.NewReader(string(csvBytes)))
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}

	// Header + 4 data rows
	if len(records) != 5 {
		t.Errorf("expected 5 rows (1 header + 4 data), got %d", len(records))
	}

	// Verify header
	expectedHeaders := []string{"ID", "Check Name", "Severity", "Confidence", "Status",
		"URL", "Parameter", "Payload", "Evidence", "Description", "Notes", "Tags", "Created At", "Updated At"}
	if len(records[0]) != len(expectedHeaders) {
		t.Errorf("expected %d columns, got %d", len(expectedHeaders), len(records[0]))
	}
	for i, h := range expectedHeaders {
		if records[0][i] != h {
			t.Errorf("header[%d]: expected %q, got %q", i, h, records[0][i])
		}
	}

	// Verify first data row
	if records[1][0] != "ISS-001" {
		t.Errorf("expected first row ID ISS-001, got %q", records[1][0])
	}
	if records[1][2] != "critical" {
		t.Errorf("expected first row severity critical, got %q", records[1][2])
	}

	// Verify tags column contains semicolons
	if !strings.Contains(records[1][11], "priority") {
		t.Errorf("expected tags to contain 'priority', got %q", records[1][11])
	}
}

func TestGenerateCSVEmpty(t *testing.T) {
	csvBytes, err := GenerateCSV(nil)
	if err != nil {
		t.Fatalf("GenerateCSV empty: %v", err)
	}

	r := csv.NewReader(strings.NewReader(string(csvBytes)))
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}

	if len(records) != 1 {
		t.Errorf("expected 1 row (header only) for empty issues, got %d", len(records))
	}
}
