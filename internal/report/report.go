// Package report generates professional vulnerability scan reports in HTML, JSON, CSV, and PDF formats.
package report

import (
	"bytes"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/tracker"
)

//go:embed templates/default.html
var defaultTemplateFS embed.FS

// ReportConfig configures report generation parameters.
type ReportConfig struct {
	Title                   string   `json:"title"`
	Author                  string   `json:"author"`
	Target                  string   `json:"target"`
	Description             string   `json:"description"`
	IncludeEvidence         bool     `json:"include_evidence"`
	IncludeRequests         bool     `json:"include_requests"`
	IncludeExecutiveSummary bool     `json:"include_executive_summary"`
	SeverityFilter          []string `json:"severity_filter,omitempty"` // empty = all
	TemplatePath            string   `json:"template_path,omitempty"`   // custom HTML template path; empty uses embedded default
}

// ReportData contains all data needed to render a report.
type ReportData struct {
	Config           ReportConfig          `json:"config"`
	Issues           []tracker.Issue       `json:"issues"`
	ScanDate         time.Time             `json:"scan_date"`
	Statistics       ReportStats           `json:"statistics"`
	ComplianceMatrix []ComplianceMatrixRow `json:"compliance_matrix,omitempty"`
}

// ReportStats contains aggregate statistics for the report.
type ReportStats struct {
	TotalIssues  int             `json:"total_issues"`
	BySeverity   map[string]int  `json:"by_severity"`
	ByStatus     map[string]int  `json:"by_status"`
	TopVulnTypes []VulnTypeCount `json:"top_vuln_types"`
	AverageScore float64         `json:"average_score"`
	HighestScore float64         `json:"highest_score"`
	RiskGrade    string          `json:"risk_grade"`
}

// VulnTypeCount represents a vulnerability type and its occurrence count.
type VulnTypeCount struct {
	CheckName string `json:"check_name"`
	Count     int    `json:"count"`
}

// ComputeStats calculates report statistics from the issue list.
func ComputeStats(issues []tracker.Issue) ReportStats {
	stats := ReportStats{
		TotalIssues: len(issues),
		BySeverity:  make(map[string]int),
		ByStatus:    make(map[string]int),
	}

	vulnCounts := make(map[string]int)
	var totalCVSS float64
	var cvssCount int

	for _, iss := range issues {
		stats.BySeverity[iss.Severity]++
		stats.ByStatus[string(iss.Status)]++
		vulnCounts[iss.CheckName]++
		if iss.CVSS > 0 {
			totalCVSS += iss.CVSS
			cvssCount++
			if iss.CVSS > stats.HighestScore {
				stats.HighestScore = iss.CVSS
			}
		}
	}

	if cvssCount > 0 {
		stats.AverageScore = totalCVSS / float64(cvssCount)
	}

	stats.RiskGrade = computeRiskGrade(stats.BySeverity)

	for name, count := range vulnCounts {
		stats.TopVulnTypes = append(stats.TopVulnTypes, VulnTypeCount{
			CheckName: name,
			Count:     count,
		})
	}

	sort.Slice(stats.TopVulnTypes, func(i, j int) bool {
		return stats.TopVulnTypes[i].Count > stats.TopVulnTypes[j].Count
	})

	if len(stats.TopVulnTypes) > 10 {
		stats.TopVulnTypes = stats.TopVulnTypes[:10]
	}

	return stats
}

// computeRiskGrade assigns a letter grade (A-F) based on severity distribution.
func computeRiskGrade(bySeverity map[string]int) string {
	critical := bySeverity["critical"]
	high := bySeverity["high"]
	medium := bySeverity["medium"]

	switch {
	case critical > 0:
		return "F"
	case high >= 3:
		return "D"
	case high > 0:
		return "D"
	case medium >= 5:
		return "C"
	case medium > 0:
		return "C"
	case bySeverity["low"] > 0:
		return "B"
	default:
		return "A"
	}
}

// GenerateHTML generates a self-contained HTML vulnerability report.
func GenerateHTML(data ReportData) ([]byte, error) {
	// Sort issues by severity order
	sortedIssues := make([]tracker.Issue, len(data.Issues))
	copy(sortedIssues, data.Issues)
	sort.Slice(sortedIssues, func(i, j int) bool {
		return severityOrder(sortedIssues[i].Severity) < severityOrder(sortedIssues[j].Severity)
	})
	data.Issues = sortedIssues

	// Build compliance matrix
	data.ComplianceMatrix = BuildComplianceMatrix(data.Issues)

	// Group by severity
	grouped := make(map[string][]tracker.Issue)
	for _, iss := range data.Issues {
		grouped[iss.Severity] = append(grouped[iss.Severity], iss)
	}

	funcMap := template.FuncMap{
		"upper":           strings.ToUpper,
		"severityColor":   severityColor,
		"severityBgColor": severityBgColor,
		"statusColor":     statusColor,
		"piePercent": func(count, total int) float64 {
			if total == 0 {
				return 0
			}
			return float64(count) / float64(total) * 100
		},
		"pieDegrees": func(count, total int) float64 {
			if total == 0 {
				return 0
			}
			return float64(count) / float64(total) * 360
		},
		"severityOrder": func() []string {
			return []string{"critical", "high", "medium", "low", "info"}
		},
		"groupedIssues": func(sev string) []tracker.Issue {
			return grouped[sev]
		},
		"hasIssues": func(sev string) bool {
			return len(grouped[sev]) > 0
		},
		"formatTime": func(t time.Time) string {
			if t.IsZero() {
				return "N/A"
			}
			return t.Format("2006-01-02 15:04:05 UTC")
		},
		"add": func(a, b int) int { return a + b },
		"getCount": func(m map[string]int, key string) int {
			return m[key]
		},
		"nl2br": func(s string) template.HTML {
			return template.HTML(strings.ReplaceAll(template.HTMLEscapeString(s), "\n", "<br>"))
		},
		"truncate": func(s string, max int) string {
			if len(s) <= max {
				return s
			}
			return s[:max] + "..."
		},
		"formatCVSS": func(score float64) string {
			if score <= 0 {
				return "N/A"
			}
			return fmt.Sprintf("%.1f", score)
		},
		"cvssColor": func(score float64) string {
			switch {
			case score >= 9.0:
				return "#dc2626"
			case score >= 7.0:
				return "#ea580c"
			case score >= 4.0:
				return "#d97706"
			case score > 0:
				return "#2563eb"
			default:
				return "#6b7280"
			}
		},
		"cvssSeverity": func(score float64) string {
			switch {
			case score >= 9.0:
				return "Critical"
			case score >= 7.0:
				return "High"
			case score >= 4.0:
				return "Medium"
			case score > 0:
				return "Low"
			default:
				return "None"
			}
		},
		"lookupCompliance": func(checkName string) ComplianceEntry {
			entry, _ := LookupCompliance(checkName)
			return entry
		},
		"hasCompliance": func(checkName string) bool {
			_, ok := LookupCompliance(checkName)
			return ok
		},
		"riskGradeColor": func(grade string) string {
			switch grade {
			case "A":
				return "#16a34a"
			case "B":
				return "#2563eb"
			case "C":
				return "#d97706"
			case "D":
				return "#ea580c"
			case "F":
				return "#dc2626"
			default:
				return "#6b7280"
			}
		},
	}

	tmplStr, err := loadTemplate(data.Config.TemplatePath)
	if err != nil {
		return nil, fmt.Errorf("load template: %w", err)
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(tmplStr)
	if err != nil {
		return nil, fmt.Errorf("parse template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute template: %w", err)
	}

	return buf.Bytes(), nil
}

// loadTemplate returns the HTML template string. If customPath is non-empty
// and the file exists, it reads that file; otherwise it uses the embedded default.
func loadTemplate(customPath string) (string, error) {
	if customPath != "" {
		data, err := os.ReadFile(customPath)
		if err != nil {
			if os.IsNotExist(err) {
				// Fall through to embedded default.
			} else {
				return "", fmt.Errorf("read custom template %q: %w", customPath, err)
			}
		} else {
			return string(data), nil
		}
	}
	data, err := defaultTemplateFS.ReadFile("templates/default.html")
	if err != nil {
		return "", fmt.Errorf("read embedded template: %w", err)
	}
	return string(data), nil
}

// GeneratePDF generates a PDF report. It first produces HTML, then converts it
// to PDF using wkhtmltopdf if available on the system PATH.
func GeneratePDF(data ReportData) ([]byte, error) {
	htmlBytes, err := GenerateHTML(data)
	if err != nil {
		return nil, fmt.Errorf("generate HTML for PDF: %w", err)
	}

	wkPath, lookErr := exec.LookPath("wkhtmltopdf")
	if lookErr != nil {
		return nil, fmt.Errorf("wkhtmltopdf not found in PATH; install it (https://wkhtmltopdf.org/) or use 'pry report generate --format html' and print to PDF from a browser")
	}

	// Write HTML to temp file
	tmpDir, err := os.MkdirTemp("", "pry-report-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	htmlPath := filepath.Join(tmpDir, "report.html")
	pdfPath := filepath.Join(tmpDir, "report.pdf")

	if err := os.WriteFile(htmlPath, htmlBytes, 0600); err != nil {
		return nil, fmt.Errorf("write temp HTML: %w", err)
	}

	cmd := exec.Command(wkPath,
		"--disable-local-file-access",
		"--print-media-type",
		"--page-size", "A4",
		"--margin-top", "15mm",
		"--margin-bottom", "15mm",
		"--margin-left", "10mm",
		"--margin-right", "10mm",
		htmlPath,
		pdfPath,
	)

	if output, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("wkhtmltopdf failed: %w\nOutput: %s", err, string(output))
	}

	pdfBytes, err := os.ReadFile(pdfPath)
	if err != nil {
		return nil, fmt.Errorf("read PDF output: %w", err)
	}

	return pdfBytes, nil
}

// GenerateJSON exports report data as formatted JSON.
func GenerateJSON(data ReportData) ([]byte, error) {
	// Populate compliance matrix for JSON output too
	if data.ComplianceMatrix == nil {
		data.ComplianceMatrix = BuildComplianceMatrix(data.Issues)
	}

	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal report: %w", err)
	}
	return out, nil
}

// csvSafeCell neutralizes spreadsheet formula injection by prefixing cells
// that start with =, +, -, @, tab, or CR with a single quote.
func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// GenerateCSV exports issues as CSV for spreadsheet import.
func GenerateCSV(issues []tracker.Issue) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	// Header row
	if err := w.Write([]string{
		"ID", "Check Name", "Severity", "Confidence", "Status",
		"URL", "Parameter", "Payload", "Evidence", "Description",
		"CVSS", "Remediation", "CVEs", "References",
		"Notes", "Tags", "Request ID", "Created At", "Updated At",
	}); err != nil {
		return nil, fmt.Errorf("write header: %w", err)
	}

	for _, iss := range issues {
		tags := strings.Join(iss.Tags, "; ")
		cvssStr := ""
		if iss.CVSS > 0 {
			cvssStr = fmt.Sprintf("%.1f", iss.CVSS)
		}
		if err := w.Write([]string{
			csvSafeCell(iss.ID),
			csvSafeCell(iss.CheckName),
			csvSafeCell(iss.Severity),
			csvSafeCell(iss.Confidence),
			csvSafeCell(string(iss.Status)),
			csvSafeCell(iss.URL),
			csvSafeCell(iss.Parameter),
			csvSafeCell(iss.Payload),
			csvSafeCell(iss.Evidence),
			csvSafeCell(iss.Description),
			cvssStr,
			csvSafeCell(iss.Remediation),
			csvSafeCell(iss.CVEs),
			csvSafeCell(iss.References),
			csvSafeCell(iss.Notes),
			csvSafeCell(tags),
			csvSafeCell(iss.RequestID),
			iss.CreatedAt.Format(time.RFC3339),
			iss.UpdatedAt.Format(time.RFC3339),
		}); err != nil {
			return nil, fmt.Errorf("write row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flush csv: %w", err)
	}
	return buf.Bytes(), nil
}

// --- helpers ---

func severityOrder(sev string) int {
	switch sev {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

func severityColor(sev string) string {
	switch sev {
	case "critical":
		return "#dc2626"
	case "high":
		return "#ea580c"
	case "medium":
		return "#d97706"
	case "low":
		return "#2563eb"
	case "info":
		return "#6b7280"
	default:
		return "#374151"
	}
}

func severityBgColor(sev string) string {
	switch sev {
	case "critical":
		return "#fef2f2"
	case "high":
		return "#fff7ed"
	case "medium":
		return "#fffbeb"
	case "low":
		return "#eff6ff"
	case "info":
		return "#f9fafb"
	default:
		return "#f3f4f6"
	}
}

func statusColor(status string) string {
	switch status {
	case "new":
		return "#2563eb"
	case "confirmed":
		return "#dc2626"
	case "false_positive":
		return "#6b7280"
	case "fixed":
		return "#16a34a"
	case "accepted":
		return "#d97706"
	case "retest":
		return "#7c3aed"
	default:
		return "#374151"
	}
}
