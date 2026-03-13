// Package report generates professional vulnerability scan reports in HTML, JSON, and CSV formats.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/proteus/internal/tracker"
)

// ReportConfig configures report generation parameters.
type ReportConfig struct {
	Title           string   `json:"title"`
	Author          string   `json:"author"`
	Target          string   `json:"target"`
	Description     string   `json:"description"`
	IncludeEvidence bool     `json:"include_evidence"`
	IncludeRequests bool     `json:"include_requests"`
	SeverityFilter  []string `json:"severity_filter,omitempty"` // empty = all
}

// ReportData contains all data needed to render a report.
type ReportData struct {
	Config     ReportConfig    `json:"config"`
	Issues     []tracker.Issue `json:"issues"`
	ScanDate   time.Time       `json:"scan_date"`
	Statistics ReportStats     `json:"statistics"`
}

// ReportStats contains aggregate statistics for the report.
type ReportStats struct {
	TotalIssues  int             `json:"total_issues"`
	BySeverity   map[string]int  `json:"by_severity"`
	ByStatus     map[string]int  `json:"by_status"`
	TopVulnTypes []VulnTypeCount `json:"top_vuln_types"`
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

	for _, iss := range issues {
		stats.BySeverity[iss.Severity]++
		stats.ByStatus[string(iss.Status)]++
		vulnCounts[iss.CheckName]++
	}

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

// GenerateHTML generates a self-contained HTML vulnerability report.
func GenerateHTML(data ReportData) ([]byte, error) {
	// Sort issues by severity order
	sortedIssues := make([]tracker.Issue, len(data.Issues))
	copy(sortedIssues, data.Issues)
	sort.Slice(sortedIssues, func(i, j int) bool {
		return severityOrder(sortedIssues[i].Severity) < severityOrder(sortedIssues[j].Severity)
	})
	data.Issues = sortedIssues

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
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(htmlTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse template: %w", err)
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute template: %w", err)
	}

	return buf.Bytes(), nil
}

// GenerateJSON exports report data as formatted JSON.
func GenerateJSON(data ReportData) ([]byte, error) {
	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal report: %w", err)
	}
	return out, nil
}

// GenerateCSV exports issues as CSV for spreadsheet import.
func GenerateCSV(issues []tracker.Issue) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)

	// Header row
	if err := w.Write([]string{
		"ID", "Check Name", "Severity", "Confidence", "Status",
		"URL", "Parameter", "Payload", "Evidence", "Description",
		"Notes", "Tags", "Created At", "Updated At",
	}); err != nil {
		return nil, fmt.Errorf("write header: %w", err)
	}

	for _, iss := range issues {
		tags := strings.Join(iss.Tags, "; ")
		if err := w.Write([]string{
			iss.ID,
			iss.CheckName,
			iss.Severity,
			iss.Confidence,
			string(iss.Status),
			iss.URL,
			iss.Parameter,
			iss.Payload,
			iss.Evidence,
			iss.Description,
			iss.Notes,
			tags,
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

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.Config.Title}}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
    line-height: 1.6; color: #1f2937; background: #f9fafb;
  }
  .container { max-width: 1100px; margin: 0 auto; padding: 2rem; }
  .header {
    background: linear-gradient(135deg, #1e3a5f 0%, #0f172a 100%);
    color: white; padding: 3rem 2rem; margin-bottom: 2rem; border-radius: 12px;
  }
  .header h1 { font-size: 2rem; margin-bottom: 0.5rem; }
  .header .meta { opacity: 0.85; font-size: 0.95rem; }
  .header .meta span { margin-right: 2rem; }
  .card {
    background: white; border-radius: 8px; padding: 1.5rem;
    margin-bottom: 1.5rem; box-shadow: 0 1px 3px rgba(0,0,0,0.1);
  }
  .card h2 { font-size: 1.3rem; margin-bottom: 1rem; color: #1e3a5f; border-bottom: 2px solid #e5e7eb; padding-bottom: 0.5rem; }
  .card h3 { font-size: 1.1rem; margin: 1rem 0 0.5rem; color: #374151; }

  /* Executive Summary */
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
  .stat-box {
    text-align: center; padding: 1.2rem 0.5rem; border-radius: 8px;
    border: 1px solid #e5e7eb;
  }
  .stat-box .number { font-size: 2rem; font-weight: 700; }
  .stat-box .label { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; opacity: 0.8; }

  /* Pie chart (CSS-only) */
  .pie-container { display: flex; align-items: center; gap: 2rem; flex-wrap: wrap; margin: 1rem 0; }
  .pie {
    width: 180px; height: 180px; border-radius: 50%;
    position: relative; overflow: hidden; flex-shrink: 0;
  }
  .pie-legend { list-style: none; }
  .pie-legend li { display: flex; align-items: center; margin-bottom: 0.4rem; font-size: 0.9rem; }
  .pie-legend .dot { width: 12px; height: 12px; border-radius: 50%; margin-right: 0.5rem; flex-shrink: 0; }

  /* Statistics table */
  table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
  th, td { text-align: left; padding: 0.6rem 1rem; border-bottom: 1px solid #e5e7eb; }
  th { background: #f8fafc; font-weight: 600; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.03em; color: #64748b; }
  td { font-size: 0.95rem; }
  tr:hover td { background: #f8fafc; }

  /* Severity badges */
  .badge {
    display: inline-block; padding: 0.2rem 0.7rem; border-radius: 9999px;
    font-size: 0.75rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em;
  }
  .badge-critical { background: #fef2f2; color: #dc2626; border: 1px solid #fecaca; }
  .badge-high { background: #fff7ed; color: #ea580c; border: 1px solid #fed7aa; }
  .badge-medium { background: #fffbeb; color: #d97706; border: 1px solid #fde68a; }
  .badge-low { background: #eff6ff; color: #2563eb; border: 1px solid #bfdbfe; }
  .badge-info { background: #f9fafb; color: #6b7280; border: 1px solid #d1d5db; }

  .status-badge {
    display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px;
    font-size: 0.75rem; font-weight: 500;
  }

  /* Issue sections */
  .severity-section { margin-top: 1.5rem; }
  .severity-section h3 {
    display: flex; align-items: center; gap: 0.5rem;
    padding: 0.6rem 1rem; border-radius: 6px; margin-bottom: 1rem;
  }
  .issue-card {
    border: 1px solid #e5e7eb; border-radius: 8px; padding: 1.2rem;
    margin-bottom: 1rem; border-left: 4px solid;
  }
  .issue-card .issue-header {
    display: flex; justify-content: space-between; align-items: flex-start;
    margin-bottom: 0.8rem; flex-wrap: wrap; gap: 0.5rem;
  }
  .issue-card .issue-title { font-weight: 600; font-size: 1rem; }
  .issue-card .issue-id { font-family: monospace; font-size: 0.85rem; color: #64748b; }
  .issue-detail { margin-bottom: 0.5rem; }
  .issue-detail .label { font-weight: 600; font-size: 0.85rem; color: #64748b; min-width: 90px; display: inline-block; }
  .issue-detail .value { font-size: 0.9rem; word-break: break-all; }
  .evidence-box {
    background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px;
    padding: 0.8rem; margin-top: 0.5rem; font-family: monospace; font-size: 0.85rem;
    white-space: pre-wrap; word-break: break-all; max-height: 200px; overflow-y: auto;
  }

  .footer {
    text-align: center; padding: 2rem; color: #9ca3af; font-size: 0.85rem;
    border-top: 1px solid #e5e7eb; margin-top: 2rem;
  }

  /* Print styles */
  @media print {
    body { background: white; font-size: 11pt; }
    .container { padding: 0; max-width: none; }
    .header { background: #1e3a5f !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .card { box-shadow: none; border: 1px solid #ddd; break-inside: avoid; }
    .issue-card { break-inside: avoid; }
    .badge, .status-badge { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .pie { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  }
</style>
</head>
<body>
<div class="container">

  <!-- Header -->
  <div class="header">
    <h1>{{.Config.Title}}</h1>
    {{if .Config.Description}}<p style="margin-top: 0.5rem; opacity: 0.9;">{{.Config.Description}}</p>{{end}}
    <div class="meta" style="margin-top: 1rem;">
      {{if .Config.Author}}<span>Author: {{.Config.Author}}</span>{{end}}
      {{if .Config.Target}}<span>Target: {{.Config.Target}}</span>{{end}}
      <span>Date: {{formatTime .ScanDate}}</span>
    </div>
  </div>

  <!-- Executive Summary -->
  <div class="card">
    <h2>Executive Summary</h2>
    <div class="summary-grid">
      <div class="stat-box" style="border-color: #dc2626;">
        <div class="number" style="color: #dc2626;">{{getCount .Statistics.BySeverity "critical"}}</div>
        <div class="label">Critical</div>
      </div>
      <div class="stat-box" style="border-color: #ea580c;">
        <div class="number" style="color: #ea580c;">{{getCount .Statistics.BySeverity "high"}}</div>
        <div class="label">High</div>
      </div>
      <div class="stat-box" style="border-color: #d97706;">
        <div class="number" style="color: #d97706;">{{getCount .Statistics.BySeverity "medium"}}</div>
        <div class="label">Medium</div>
      </div>
      <div class="stat-box" style="border-color: #2563eb;">
        <div class="number" style="color: #2563eb;">{{getCount .Statistics.BySeverity "low"}}</div>
        <div class="label">Low</div>
      </div>
      <div class="stat-box" style="border-color: #6b7280;">
        <div class="number" style="color: #6b7280;">{{getCount .Statistics.BySeverity "info"}}</div>
        <div class="label">Info</div>
      </div>
    </div>

    <!-- Pie chart -->
    {{if gt .Statistics.TotalIssues 0}}
    <div class="pie-container">
      <div class="pie" style="background: conic-gradient(
        #dc2626 0deg {{pieDegrees (getCount .Statistics.BySeverity "critical") .Statistics.TotalIssues}}deg,
        #ea580c {{pieDegrees (getCount .Statistics.BySeverity "critical") .Statistics.TotalIssues}}deg {{pieDegrees (add (getCount .Statistics.BySeverity "critical") (getCount .Statistics.BySeverity "high")) .Statistics.TotalIssues}}deg,
        #d97706 {{pieDegrees (add (getCount .Statistics.BySeverity "critical") (getCount .Statistics.BySeverity "high")) .Statistics.TotalIssues}}deg {{pieDegrees (add (add (getCount .Statistics.BySeverity "critical") (getCount .Statistics.BySeverity "high")) (getCount .Statistics.BySeverity "medium")) .Statistics.TotalIssues}}deg,
        #2563eb {{pieDegrees (add (add (getCount .Statistics.BySeverity "critical") (getCount .Statistics.BySeverity "high")) (getCount .Statistics.BySeverity "medium")) .Statistics.TotalIssues}}deg {{pieDegrees (add (add (add (getCount .Statistics.BySeverity "critical") (getCount .Statistics.BySeverity "high")) (getCount .Statistics.BySeverity "medium")) (getCount .Statistics.BySeverity "low")) .Statistics.TotalIssues}}deg,
        #6b7280 {{pieDegrees (add (add (add (getCount .Statistics.BySeverity "critical") (getCount .Statistics.BySeverity "high")) (getCount .Statistics.BySeverity "medium")) (getCount .Statistics.BySeverity "low")) .Statistics.TotalIssues}}deg 360deg
      );"></div>
      <ul class="pie-legend">
        <li><span class="dot" style="background: #dc2626;"></span> Critical ({{getCount .Statistics.BySeverity "critical"}})</li>
        <li><span class="dot" style="background: #ea580c;"></span> High ({{getCount .Statistics.BySeverity "high"}})</li>
        <li><span class="dot" style="background: #d97706;"></span> Medium ({{getCount .Statistics.BySeverity "medium"}})</li>
        <li><span class="dot" style="background: #2563eb;"></span> Low ({{getCount .Statistics.BySeverity "low"}})</li>
        <li><span class="dot" style="background: #6b7280;"></span> Info ({{getCount .Statistics.BySeverity "info"}})</li>
      </ul>
    </div>
    {{end}}

    <p style="margin-top: 1rem; color: #4b5563;">
      A total of <strong>{{.Statistics.TotalIssues}}</strong> issue{{if ne .Statistics.TotalIssues 1}}s were{{else}} was{{end}} identified during the security assessment.
      {{if gt (getCount .Statistics.BySeverity "critical") 0}}
      <strong style="color: #dc2626;">{{getCount .Statistics.BySeverity "critical"}} critical</strong> issue{{if ne (getCount .Statistics.BySeverity "critical") 1}}s require{{else}} requires{{end}} immediate attention.
      {{end}}
    </p>
  </div>

  <!-- Statistics -->
  <div class="card">
    <h2>Statistics</h2>

    <h3>Issues by Severity</h3>
    <table>
      <thead><tr><th>Severity</th><th>Count</th><th>Percentage</th></tr></thead>
      <tbody>
        {{range severityOrder}}
        {{if hasIssues .}}
        <tr>
          <td><span class="badge badge-{{.}}">{{upper .}}</span></td>
          <td>{{getCount $.Statistics.BySeverity .}}</td>
          <td>{{printf "%.1f" (piePercent (getCount $.Statistics.BySeverity .) $.Statistics.TotalIssues)}}%</td>
        </tr>
        {{end}}
        {{end}}
      </tbody>
    </table>

    {{if gt (len .Statistics.TopVulnTypes) 0}}
    <h3>Top Vulnerability Types</h3>
    <table>
      <thead><tr><th>Check Name</th><th>Count</th></tr></thead>
      <tbody>
        {{range .Statistics.TopVulnTypes}}
        <tr>
          <td>{{.CheckName}}</td>
          <td>{{.Count}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}

    {{if gt (len .Statistics.ByStatus) 0}}
    <h3>Issues by Status</h3>
    <table>
      <thead><tr><th>Status</th><th>Count</th></tr></thead>
      <tbody>
        {{range $status, $count := .Statistics.ByStatus}}
        <tr>
          <td><span class="status-badge" style="background: {{statusColor $status}}22; color: {{statusColor $status}};">{{$status}}</span></td>
          <td>{{$count}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}
  </div>

  <!-- Issue Details -->
  <div class="card">
    <h2>Issue Details</h2>

    {{range severityOrder}}
    {{if hasIssues .}}
    <div class="severity-section">
      <h3 style="background: {{severityBgColor .}}; color: {{severityColor .}};">
        <span class="badge badge-{{.}}">{{upper .}}</span>
        {{len (groupedIssues .)}} Issue{{if ne (len (groupedIssues .)) 1}}s{{end}}
      </h3>

      {{range groupedIssues .}}
      <div class="issue-card" style="border-left-color: {{severityColor .Severity}};">
        <div class="issue-header">
          <div>
            <span class="issue-title">{{.CheckName}}</span>
            <span class="issue-id">{{.ID}}</span>
          </div>
          <div>
            <span class="badge badge-{{.Severity}}">{{upper .Severity}}</span>
            <span class="status-badge" style="background: {{statusColor (printf "%s" .Status)}}22; color: {{statusColor (printf "%s" .Status)}}; margin-left: 0.3rem;">{{.Status}}</span>
          </div>
        </div>

        {{if .Description}}
        <div class="issue-detail">
          <span class="label">Description</span>
          <span class="value">{{.Description}}</span>
        </div>
        {{end}}

        <div class="issue-detail">
          <span class="label">URL</span>
          <span class="value">{{.URL}}</span>
        </div>

        {{if .Parameter}}
        <div class="issue-detail">
          <span class="label">Parameter</span>
          <span class="value">{{.Parameter}}</span>
        </div>
        {{end}}

        {{if .Confidence}}
        <div class="issue-detail">
          <span class="label">Confidence</span>
          <span class="value">{{.Confidence}}</span>
        </div>
        {{end}}

        {{if .Payload}}
        <div class="issue-detail">
          <span class="label">Payload</span>
          <div class="evidence-box">{{.Payload}}</div>
        </div>
        {{end}}

        {{if .Evidence}}
        <div class="issue-detail">
          <span class="label">Evidence</span>
          <div class="evidence-box">{{.Evidence}}</div>
        </div>
        {{end}}

        {{if .Notes}}
        <div class="issue-detail">
          <span class="label">Notes</span>
          <div class="evidence-box">{{.Notes}}</div>
        </div>
        {{end}}

        {{if .Tags}}
        <div class="issue-detail" style="margin-top: 0.5rem;">
          {{range .Tags}}
          <span style="display: inline-block; background: #e0e7ff; color: #3730a3; padding: 0.1rem 0.5rem; border-radius: 4px; font-size: 0.75rem; margin-right: 0.3rem;">{{.}}</span>
          {{end}}
        </div>
        {{end}}
      </div>
      {{end}}
    </div>
    {{end}}
    {{end}}

    {{if eq .Statistics.TotalIssues 0}}
    <p style="text-align: center; padding: 2rem; color: #6b7280;">No issues to display.</p>
    {{end}}
  </div>

  <!-- Footer -->
  <div class="footer">
    <p>Generated by Proteus Security Scanner &mdash; {{formatTime .ScanDate}}</p>
    <p style="margin-top: 0.3rem;">This report is confidential and intended for authorized recipients only.</p>
  </div>

</div>
</body>
</html>`
