package report

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/tracker"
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
			CVSS:        9.8,
			Remediation: "Use parameterized queries or prepared statements.",
			CVEs:        "CVE-2021-12345",
			References:  "https://owasp.org/www-community/attacks/SQL_Injection",
			Status:      tracker.StatusConfirmed,
			Notes:       "Verified manually",
			Tags:        []string{"priority", "database"},
			RequestID:   "REQ-001",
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
			CVSS:        7.1,
			Remediation: "Encode output and use Content-Security-Policy headers.",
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
			CVSS:        5.3,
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

	// 6.18: AverageScore, HighestScore, RiskGrade
	// Issues 1-3 have CVSS: 9.8, 7.1, 5.3 -> avg = 7.4, highest = 9.8
	expectedAvg := (9.8 + 7.1 + 5.3) / 3.0
	if diff := stats.AverageScore - expectedAvg; diff > 0.01 || diff < -0.01 {
		t.Errorf("expected AverageScore ~%.2f, got %.2f", expectedAvg, stats.AverageScore)
	}
	if stats.HighestScore != 9.8 {
		t.Errorf("expected HighestScore 9.8, got %.1f", stats.HighestScore)
	}
	// Has 1 critical -> grade F
	if stats.RiskGrade != "F" {
		t.Errorf("expected RiskGrade F, got %q", stats.RiskGrade)
	}
}

func TestComputeStatsRiskGrades(t *testing.T) {
	tests := []struct {
		name     string
		severity string
		want     string
	}{
		{"critical", "critical", "F"},
		{"high", "high", "D"},
		{"medium", "medium", "C"},
		{"low", "low", "B"},
		{"info_only", "info", "A"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues := []tracker.Issue{{Severity: tt.severity, Status: tracker.StatusNew}}
			stats := ComputeStats(issues)
			if stats.RiskGrade != tt.want {
				t.Errorf("severity %q: expected grade %q, got %q", tt.severity, tt.want, stats.RiskGrade)
			}
		})
	}
}

func TestGenerateHTML(t *testing.T) {
	issues := sampleIssues()
	stats := ComputeStats(issues)

	data := ReportData{
		Config: ReportConfig{
			Title:                   "Security Assessment Report",
			Author:                  "pry Scanner",
			Target:                  "example.com",
			Description:             "Automated vulnerability scan results",
			IncludeEvidence:         true,
			IncludeExecutiveSummary: true,
			IncludeRequests:         true,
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
		"pry Scanner",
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
		// 6.7: CVSS display
		"CVSS 9.8",
		"Avg CVSS",
		// 6.8: Remediation
		"Use parameterized queries",
		"remediation-box",
		// 6.9: Compliance tags
		"Compliance Matrix",
		"A03:2021",
		"CWE-89",
		"PCI DSS 6.5.1",
		// 6.11: Request evidence
		"REQ-001",
		// 6.18: Risk grade
		"Risk Grade",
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
	// 6.18: JSON includes risk stats
	if parsed.Statistics.RiskGrade != "F" {
		t.Errorf("expected RiskGrade F in JSON, got %q", parsed.Statistics.RiskGrade)
	}
	// 6.9: JSON includes compliance matrix
	if len(parsed.ComplianceMatrix) == 0 {
		t.Error("expected compliance matrix in JSON output")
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

	// 6.17: CSV now has 19 columns (added CVSS, Remediation, CVEs, References, Request ID)
	expectedHeaders := []string{
		"ID", "Check Name", "Severity", "Confidence", "Status",
		"URL", "Parameter", "Payload", "Evidence", "Description",
		"CVSS", "Remediation", "CVEs", "References",
		"Notes", "Tags", "Request ID", "Created At", "Updated At",
	}
	if len(records[0]) != len(expectedHeaders) {
		t.Errorf("expected %d columns, got %d", len(expectedHeaders), len(records[0]))
	}
	for i, h := range expectedHeaders {
		if i < len(records[0]) && records[0][i] != h {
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

	// 6.17: CVSS column (index 10)
	if records[1][10] != "9.8" {
		t.Errorf("expected CVSS 9.8, got %q", records[1][10])
	}
	// 6.17: Remediation column (index 11)
	if !strings.Contains(records[1][11], "parameterized") {
		t.Errorf("expected remediation text, got %q", records[1][11])
	}
	// 6.17: CVEs column (index 12)
	if records[1][12] != "CVE-2021-12345" {
		t.Errorf("expected CVEs, got %q", records[1][12])
	}
	// 6.17: References column (index 13)
	if !strings.Contains(records[1][13], "owasp.org") {
		t.Errorf("expected references URL, got %q", records[1][13])
	}

	// Tags column is now at index 15
	if !strings.Contains(records[1][15], "priority") {
		t.Errorf("expected tags to contain 'priority', got %q", records[1][15])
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

// --- 6.9: Compliance mapping tests ---

func TestLookupCompliance(t *testing.T) {
	entry, ok := LookupCompliance("sqli-error")
	if !ok {
		t.Fatal("expected compliance entry for sqli-error")
	}
	if entry.OWASP != "A03:2021" {
		t.Errorf("expected OWASP A03:2021, got %q", entry.OWASP)
	}
	if entry.CWE != "CWE-89" {
		t.Errorf("expected CWE-89, got %q", entry.CWE)
	}
	if entry.PCIDSS != "6.5.1" {
		t.Errorf("expected PCI DSS 6.5.1, got %q", entry.PCIDSS)
	}

	_, ok = LookupCompliance("nonexistent-check")
	if ok {
		t.Error("expected no compliance entry for nonexistent check")
	}
}

func TestBuildComplianceMatrix(t *testing.T) {
	issues := sampleIssues()
	matrix := BuildComplianceMatrix(issues)

	if len(matrix) == 0 {
		t.Fatal("expected non-empty compliance matrix")
	}

	// sqli-error, xss-reflected, and cors-misconfiguration all have compliance entries
	found := make(map[string]bool)
	for _, row := range matrix {
		found[row.CheckName] = true
	}
	for _, name := range []string{"sqli-error", "xss-reflected", "cors-misconfiguration"} {
		if !found[name] {
			t.Errorf("expected %q in compliance matrix", name)
		}
	}
}

// --- 6.6: PDF generation test ---

func TestGeneratePDFMissingTool(t *testing.T) {
	// GeneratePDF should fail gracefully when wkhtmltopdf is not installed
	data := ReportData{
		Config: ReportConfig{
			Title: "PDF Test",
		},
		Issues:     sampleIssues(),
		ScanDate:   time.Now().UTC(),
		Statistics: ComputeStats(sampleIssues()),
	}

	_, err := GeneratePDF(data)
	if err == nil {
		// wkhtmltopdf might actually be installed; that is fine
		return
	}
	if !strings.Contains(err.Error(), "wkhtmltopdf") {
		t.Errorf("expected error mentioning wkhtmltopdf, got: %v", err)
	}
}

// --- 6.10: Custom template tests ---

func TestCustomTemplate(t *testing.T) {
	tmpDir := t.TempDir()
	tmplPath := filepath.Join(tmpDir, "custom.html")
	customHTML := `<!DOCTYPE html><html><body><h1>{{.Config.Title}}</h1><p>{{.Statistics.TotalIssues}} issues</p></body></html>`
	if err := os.WriteFile(tmplPath, []byte(customHTML), 0644); err != nil {
		t.Fatal(err)
	}

	data := ReportData{
		Config: ReportConfig{
			Title:        "Custom Template Test",
			TemplatePath: tmplPath,
		},
		Issues:     sampleIssues(),
		ScanDate:   time.Now().UTC(),
		Statistics: ComputeStats(sampleIssues()),
	}

	html, err := GenerateHTML(data)
	if err != nil {
		t.Fatalf("GenerateHTML with custom template: %v", err)
	}

	htmlStr := string(html)
	if !strings.Contains(htmlStr, "Custom Template Test") {
		t.Error("custom template output missing title")
	}
	if !strings.Contains(htmlStr, "4 issues") {
		t.Error("custom template output missing issue count")
	}
}

func TestCustomTemplateNotFoundFallback(t *testing.T) {
	data := ReportData{
		Config: ReportConfig{
			Title:        "Fallback Test",
			TemplatePath: "/nonexistent/template.html",
		},
		Issues:     nil,
		ScanDate:   time.Now().UTC(),
		Statistics: ComputeStats(nil),
	}

	html, err := GenerateHTML(data)
	if err != nil {
		t.Fatalf("GenerateHTML with missing template should fallback: %v", err)
	}
	if !strings.Contains(string(html), "Fallback Test") {
		t.Error("fallback template missing title")
	}
}
