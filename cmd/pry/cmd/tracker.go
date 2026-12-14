package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/loudmumble/pry/internal/burp"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/tracker"
	"github.com/spf13/cobra"
)

var trackerFlags struct {
	dbPath       string
	scanResults  string
	id           string
	status       string
	severity     string
	confidence   string
	checkName    string
	urlPattern   string
	tag          string
	note         string
	reason       string
	limit        int
	offset       int
	format       string
	parameter    string
	description  string
	evidence     string
	remediation  string
	output       string
	exportFormat string // dedicated: export defaults to json, not the shared table default
	includeFP    bool
	exportLimit  int // dedicated: export defaults to a high cap, not list's 100
}

func defaultTrackerDB() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "pry-tracker.db"
	}
	return filepath.Join(home, ".pry", "tracker.db")
}

var trackerCmd = &cobra.Command{
	Use:   "tracker",
	Short: "Manage vulnerability findings with status workflow",
	Long: `The tracker provides issue management for vulnerability findings with
status workflow, false positive marking, tagging, and search.

Issues flow through: new → confirmed → fixed/accepted/false_positive → retest`,
}

var trackerImportCmd = &cobra.Command{
	Use:   "import",
	Short: "Import findings from scanner JSON output",
	Example: `  pry tracker import --scan-results findings.json
  pry tracker import --scan-results findings.json --db tracker.db`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if trackerFlags.scanResults == "" {
			return fmt.Errorf("--scan-results is required")
		}

		data, err := os.ReadFile(trackerFlags.scanResults)
		if err != nil {
			return fmt.Errorf("read scan results: %w", err)
		}

		var findings []scanner.Finding
		if err := json.Unmarshal(data, &findings); err != nil {
			return fmt.Errorf("parse scan results: %w", err)
		}

		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		imported, err := tr.ImportFromScanner(findings)
		if err != nil {
			return fmt.Errorf("import findings: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Imported %d new issues from %d findings (%d duplicates skipped)\n",
			imported, len(findings), len(findings)-imported)
		return nil
	},
}

var trackerListCmd = &cobra.Command{
	Use:   "list",
	Short: "List tracked issues with optional filters",
	Example: `  pry tracker list
  pry tracker list --status new --severity high
  pry tracker list --tag priority --limit 20
  pry tracker list -f json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		filter := tracker.IssueFilter{
			Status:     tracker.IssueStatus(trackerFlags.status),
			Severity:   trackerFlags.severity,
			Confidence: trackerFlags.confidence,
			CheckName:  trackerFlags.checkName,
			URLPattern: trackerFlags.urlPattern,
			Tag:        trackerFlags.tag,
		}

		issues, err := tr.ListIssues(filter, trackerFlags.limit, trackerFlags.offset)
		if err != nil {
			return fmt.Errorf("list issues: %w", err)
		}

		if trackerFlags.format == "json" {
			data, _ := marshalJSON(issues)
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}

		if len(issues) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No issues found matching the filter criteria.")
			return nil
		}

		// Table output
		fmt.Fprintf(cmd.OutOrStdout(), "%-16s %-10s %-15s %-25s %s\n",
			"ID", "SEVERITY", "STATUS", "CHECK", "URL")
		fmt.Fprintf(cmd.OutOrStdout(), "%s\n", strings.Repeat("─", 110))

		for _, iss := range issues {
			urlDisplay := iss.URL
			if len(urlDisplay) > 45 {
				urlDisplay = urlDisplay[:42] + "..."
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-16s %-10s %-15s %-25s %s\n",
				iss.ID,
				strings.ToUpper(iss.Severity),
				iss.Status,
				iss.CheckName,
				urlDisplay,
			)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "\nShowing %d issue(s)\n", len(issues))
		return nil
	},
}

var trackerUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update the status of an issue",
	Example: `  pry tracker update --id ISS-001 --status confirmed --note "Verified manually"
  pry tracker update --id ISS-002 --status fixed`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if trackerFlags.id == "" {
			return fmt.Errorf("--id is required")
		}
		if trackerFlags.status == "" {
			return fmt.Errorf("--status is required")
		}

		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		if err := tr.UpdateStatus(trackerFlags.id, tracker.IssueStatus(trackerFlags.status), trackerFlags.note); err != nil {
			return fmt.Errorf("update status: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Updated %s → %s\n", trackerFlags.id, trackerFlags.status)
		return nil
	},
}

var trackerMarkFPCmd = &cobra.Command{
	Use:   "mark-fp",
	Short: "Mark an issue as false positive",
	Example: `  pry tracker mark-fp --id ISS-002 --reason "WAF blocks this payload"
  pry tracker mark-fp --id ISS-003 --reason "Test environment only"`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if trackerFlags.id == "" {
			return fmt.Errorf("--id is required")
		}
		if trackerFlags.reason == "" {
			return fmt.Errorf("--reason is required")
		}

		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		if err := tr.MarkFalsePositive(trackerFlags.id, trackerFlags.reason); err != nil {
			return fmt.Errorf("mark false positive: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Marked %s as false positive: %s\n", trackerFlags.id, trackerFlags.reason)
		return nil
	},
}

var trackerStatsCmd = &cobra.Command{
	Use:   "stats",
	Short: "Show issue statistics by severity and status",
	Example: `  pry tracker stats
  pry tracker stats -f json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		bySeverity, err := tr.CountBySeverity()
		if err != nil {
			return fmt.Errorf("count by severity: %w", err)
		}

		byStatus, err := tr.CountByStatus()
		if err != nil {
			return fmt.Errorf("count by status: %w", err)
		}

		if trackerFlags.format == "json" {
			out := map[string]interface{}{
				"by_severity": bySeverity,
				"by_status":   byStatus,
			}
			data, _ := marshalJSON(out)
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}

		w := cmd.OutOrStdout()
		fmt.Fprintln(w, "Issues by Severity:")
		fmt.Fprintf(w, "  Critical:  %d\n", bySeverity["critical"])
		fmt.Fprintf(w, "  High:      %d\n", bySeverity["high"])
		fmt.Fprintf(w, "  Medium:    %d\n", bySeverity["medium"])
		fmt.Fprintf(w, "  Low:       %d\n", bySeverity["low"])
		fmt.Fprintf(w, "  Info:      %d\n", bySeverity["info"])

		total := 0
		for _, c := range bySeverity {
			total += c
		}
		fmt.Fprintf(w, "  Total:     %d\n", total)

		fmt.Fprintln(w, "\nIssues by Status:")
		statusOrder := []tracker.IssueStatus{
			tracker.StatusNew, tracker.StatusConfirmed, tracker.StatusRetest,
			tracker.StatusFixed, tracker.StatusAccepted, tracker.StatusFalsePositive,
		}
		for _, s := range statusOrder {
			if c := byStatus[s]; c > 0 {
				fmt.Fprintf(w, "  %-15s %d\n", s, c)
			}
		}
		return nil
	},
}

var trackerAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a new issue to the tracker",
	Example: `  pry tracker add --check-name "Reflected XSS" --severity high --url "https://example.com/search?q=test"
  pry tracker add --check-name "IDOR" --severity critical --confidence firm \
    --url "https://api.example.com/users/1" --parameter id --description "Sequential object reference"`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if trackerFlags.checkName == "" {
			return fmt.Errorf("--check-name is required")
		}
		if trackerFlags.urlPattern == "" {
			return fmt.Errorf("--url is required")
		}

		severity := strings.ToLower(trackerFlags.severity)
		if severity == "" {
			severity = "info"
		}
		confidence := strings.ToLower(trackerFlags.confidence)
		if confidence == "" {
			confidence = "tentative"
		}

		status := tracker.IssueStatus(trackerFlags.status)
		if status == "" {
			status = tracker.StatusNew
		}

		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		issue := tracker.Issue{
			CheckName:   trackerFlags.checkName,
			Severity:    severity,
			Confidence:  confidence,
			URL:         trackerFlags.urlPattern,
			Parameter:   trackerFlags.parameter,
			Description: trackerFlags.description,
			Evidence:    trackerFlags.evidence,
			Remediation: trackerFlags.remediation,
			Notes:       trackerFlags.note,
			Status:      status,
		}
		if trackerFlags.tag != "" {
			issue.Tags = []string{trackerFlags.tag}
		}

		if err := tr.CreateIssue(issue); err != nil {
			return fmt.Errorf("create issue: %w", err)
		}

		id := tracker.IssueID(issue.CheckName, issue.URL, issue.Parameter, issue.Evidence)
		fmt.Fprintf(cmd.OutOrStdout(), "Added issue %s — [%s] %s (%s)\n",
			id, strings.ToUpper(severity), issue.CheckName, issue.URL)
		return nil
	},
}

var trackerExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export tracked issues to JSON, CSV, or SARIF",
	Example: `  pry tracker export --format json
  pry tracker export --format sarif -o issues.sarif
  pry tracker export --format csv --status confirmed -o confirmed.csv`,
	RunE: func(cmd *cobra.Command, args []string) error {
		format := strings.ToLower(trackerFlags.exportFormat)
		if format == "table" || format == "" {
			format = "json" // export defaults to a machine format, not a table
		}

		tr, err := tracker.OpenTracker(trackerFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		filter := tracker.IssueFilter{
			Status:     tracker.IssueStatus(trackerFlags.status),
			Severity:   trackerFlags.severity,
			Confidence: trackerFlags.confidence,
			CheckName:  trackerFlags.checkName,
			URLPattern: trackerFlags.urlPattern,
			Tag:        trackerFlags.tag,
		}

		issues, err := tr.ListIssues(filter, trackerFlags.exportLimit, trackerFlags.offset)
		if err != nil {
			return fmt.Errorf("list issues: %w", err)
		}
		if filter.Status == "" && !trackerFlags.includeFP {
			issues = tracker.WithoutFalsePositives(issues)
		}

		findings := make([]burp.Finding, 0, len(issues))
		for _, iss := range issues {
			host, path := splitURL(iss.URL)
			findings = append(findings, burp.Finding{
				ID:          iss.ID,
				Name:        iss.CheckName,
				Host:        host,
				Path:        path,
				Severity:    iss.Severity,
				Confidence:  iss.Confidence,
				Description: iss.Description,
				Remediation: iss.Remediation,
				Source:      "pry-tracker",
			})
		}

		var out []byte
		switch format {
		case "json":
			out, err = burp.ExportFindingsJSON(findings)
		case "csv":
			out = []byte(burp.ExportFindingsCSV(findings))
		case "sarif":
			out, err = burp.ExportFindingsSARIF(findings)
		default:
			return fmt.Errorf("unsupported format: %s (supported: json, csv, sarif)", format)
		}
		if err != nil {
			return fmt.Errorf("export: %w", err)
		}

		if trackerFlags.output != "" {
			if err := os.WriteFile(trackerFlags.output, out, 0644); err != nil {
				return fmt.Errorf("write output: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Exported %d issue(s) to %s (%s format)\n",
				len(findings), trackerFlags.output, format)
			return nil
		}

		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

// splitURL separates a URL into "scheme://host" and "path?query" for export.
// Non-URL inputs are returned unchanged as the host with an empty path.
func splitURL(raw string) (host, path string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw, ""
	}
	host = u.Scheme + "://" + u.Host
	path = u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return host, path
}

func init() {
	defaultDB := defaultTrackerDB()

	// tracker import
	trackerImportCmd.Flags().StringVar(&trackerFlags.scanResults, "scan-results", "", "Path to scanner JSON output file")
	trackerImportCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")

	// tracker list
	trackerListCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")
	trackerListCmd.Flags().StringVar(&trackerFlags.status, "status", "", "Filter by status (new, confirmed, false_positive, fixed, accepted, retest)")
	trackerListCmd.Flags().StringVar(&trackerFlags.severity, "severity", "", "Filter by severity (critical, high, medium, low, info)")
	trackerListCmd.Flags().StringVar(&trackerFlags.confidence, "confidence", "", "Filter by confidence (certain, firm, tentative)")
	trackerListCmd.Flags().StringVar(&trackerFlags.checkName, "check", "", "Filter by check name")
	trackerListCmd.Flags().StringVar(&trackerFlags.urlPattern, "url", "", "Filter by URL pattern")
	trackerListCmd.Flags().StringVar(&trackerFlags.tag, "tag", "", "Filter by tag")
	trackerListCmd.Flags().IntVar(&trackerFlags.limit, "limit", 100, "Max results to return")
	trackerListCmd.Flags().IntVar(&trackerFlags.offset, "offset", 0, "Result offset for pagination")
	trackerListCmd.Flags().StringVarP(&trackerFlags.format, "format", "f", "table", "Output format: table, json")

	// tracker update
	trackerUpdateCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")
	trackerUpdateCmd.Flags().StringVar(&trackerFlags.id, "id", "", "Issue ID to update")
	trackerUpdateCmd.Flags().StringVar(&trackerFlags.status, "status", "", "New status")
	trackerUpdateCmd.Flags().StringVar(&trackerFlags.note, "note", "", "Note to add with status change")

	// tracker mark-fp
	trackerMarkFPCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")
	trackerMarkFPCmd.Flags().StringVar(&trackerFlags.id, "id", "", "Issue ID to mark as false positive")
	trackerMarkFPCmd.Flags().StringVar(&trackerFlags.reason, "reason", "", "Reason for marking as false positive")

	// tracker stats
	trackerStatsCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")
	trackerStatsCmd.Flags().StringVarP(&trackerFlags.format, "format", "f", "table", "Output format: table, json")

	// tracker add
	trackerAddCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")
	trackerAddCmd.Flags().StringVar(&trackerFlags.checkName, "check-name", "", "Issue/check name (required)")
	trackerAddCmd.Flags().StringVar(&trackerFlags.urlPattern, "url", "", "Affected URL (required)")
	trackerAddCmd.Flags().StringVar(&trackerFlags.severity, "severity", "info", "Severity (critical, high, medium, low, info)")
	trackerAddCmd.Flags().StringVar(&trackerFlags.confidence, "confidence", "tentative", "Confidence (certain, firm, tentative)")
	trackerAddCmd.Flags().StringVar(&trackerFlags.parameter, "parameter", "", "Affected parameter")
	trackerAddCmd.Flags().StringVar(&trackerFlags.description, "description", "", "Issue description")
	trackerAddCmd.Flags().StringVar(&trackerFlags.evidence, "evidence", "", "Supporting evidence")
	trackerAddCmd.Flags().StringVar(&trackerFlags.remediation, "remediation", "", "Remediation guidance")
	trackerAddCmd.Flags().StringVar(&trackerFlags.note, "note", "", "Initial note")
	trackerAddCmd.Flags().StringVar(&trackerFlags.tag, "tag", "", "Tag to attach")
	trackerAddCmd.Flags().StringVar(&trackerFlags.status, "status", "", "Initial status (default: new)")

	// tracker export
	trackerExportCmd.Flags().StringVar(&trackerFlags.dbPath, "db", defaultDB, "Tracker database path")
	trackerExportCmd.Flags().StringVarP(&trackerFlags.exportFormat, "format", "f", "json", "Export format: json, csv, sarif")
	trackerExportCmd.Flags().StringVarP(&trackerFlags.output, "output", "o", "", "Output file path (default: stdout)")
	trackerExportCmd.Flags().StringVar(&trackerFlags.status, "status", "", "Filter by status")
	trackerExportCmd.Flags().BoolVar(&trackerFlags.includeFP, "include-fp", false, "Include issues marked false positive (left out unless --status asks for them)")
	trackerExportCmd.Flags().StringVar(&trackerFlags.severity, "severity", "", "Filter by severity")
	trackerExportCmd.Flags().StringVar(&trackerFlags.confidence, "confidence", "", "Filter by confidence")
	trackerExportCmd.Flags().StringVar(&trackerFlags.checkName, "check", "", "Filter by check name")
	trackerExportCmd.Flags().StringVar(&trackerFlags.urlPattern, "url", "", "Filter by URL pattern")
	trackerExportCmd.Flags().StringVar(&trackerFlags.tag, "tag", "", "Filter by tag")
	trackerExportCmd.Flags().IntVar(&trackerFlags.exportLimit, "limit", 10000, "Max issues to export")
	trackerExportCmd.Flags().IntVar(&trackerFlags.offset, "offset", 0, "Result offset")

	trackerCmd.AddCommand(trackerImportCmd)
	trackerCmd.AddCommand(trackerListCmd)
	trackerCmd.AddCommand(trackerUpdateCmd)
	trackerCmd.AddCommand(trackerMarkFPCmd)
	trackerCmd.AddCommand(trackerStatsCmd)
	trackerCmd.AddCommand(trackerAddCmd)
	trackerCmd.AddCommand(trackerExportCmd)
	rootCmd.AddCommand(trackerCmd)
}
