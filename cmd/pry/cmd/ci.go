package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/burp"
	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/pipeline"
	"github.com/loudmumble/pry/internal/report"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/tracker"
	"github.com/spf13/cobra"
)

var ciFlags struct {
	profile    string
	failOn     string
	output     string
	outputFile string
	baseline   string
	crawl      bool
	depth      int
	authHeader string
	cookie     string
}

var ciCmd = &cobra.Command{
	Use:   "ci <url>",
	Short: "Run crawl, scan, and report in one step for CI/CD pipelines",
	Long: `CI/CD-oriented command that combines crawl -> scan -> report in a single step.
Produces SARIF, JSON, or HTML output and returns a severity-based exit code.

Exit codes:
  0  No findings at or above the --fail-on threshold
  1  Findings found at or above --fail-on threshold
  2  Error during execution`,
	Example: `  # Basic CI scan with SARIF output
  pry ci https://example.com

  # Deep scan, fail on medium+ findings
  pry ci https://example.com --profile deep --fail-on medium

  # API scan with auth, JSON output to file
  pry ci https://api.example.com --profile api --output json --output-file results.json --auth-header "Bearer tok123"

  # Differential scan against previous baseline
  pry ci https://example.com --baseline previous-scan.sarif

  # Skip crawl, scan only the given URL
  pry ci https://example.com/login --crawl=false`,
	Args: cobra.ExactArgs(1),
	RunE: runCI,
}

func runCI(cmd *cobra.Command, args []string) error {
	targetURL := args[0]
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}

	if _, err := url.Parse(targetURL); err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	// Validate --fail-on.
	failSeverity := parseSeverityThreshold(ciFlags.failOn)
	if ciFlags.failOn != "" && failSeverity < 0 {
		return fmt.Errorf("invalid --fail-on value %q: use info, low, medium, high, or critical", ciFlags.failOn)
	}

	// Validate --output format.
	switch ciFlags.output {
	case "sarif", "json", "html":
	default:
		return fmt.Errorf("invalid --output format %q: use sarif, json, or html", ciFlags.output)
	}

	// Build auth config.
	var auth *scanner.AuthConfig
	if ciFlags.authHeader != "" || ciFlags.cookie != "" {
		auth = &scanner.AuthConfig{Headers: make(map[string]string)}
		if ciFlags.authHeader != "" {
			auth.Headers["Authorization"] = ciFlags.authHeader
		}
		if ciFlags.cookie != "" {
			auth.Headers["Cookie"] = ciFlags.cookie
		}
	}

	// Build pipeline.
	p := &pipeline.Pipeline{
		CrawlEnabled: ciFlags.crawl,
		ScanProfile:  ciFlags.profile,
		Auth:         auth,
	}

	if ciFlags.crawl {
		p.CrawlConfig = &crawler.CrawlConfig{
			MaxDepth:    ciFlags.depth,
			MaxPages:    200,
			Concurrency: 5,
			Timeout:     10 * time.Second,
			UserAgent:   "pry-ci/1.0",
		}
		// Propagate auth headers to crawler.
		if auth != nil {
			p.CrawlConfig.Headers = make(map[string]string)
			for k, v := range auth.Headers {
				p.CrawlConfig.Headers[k] = v
			}
		}
	}

	// Run with cancellation support.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	go func() {
		<-sigCh
		fmt.Fprintln(cmd.ErrOrStderr(), "\nInterrupted, generating partial report...")
		cancel()
	}()

	fmt.Fprintf(cmd.ErrOrStderr(), "pry ci: scanning %s", targetURL)
	if ciFlags.crawl {
		fmt.Fprintf(cmd.ErrOrStderr(), " (crawl depth=%d)", ciFlags.depth)
	}
	if ciFlags.profile != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), " [profile=%s]", ciFlags.profile)
	}
	fmt.Fprintln(cmd.ErrOrStderr())

	result, err := p.Run(ctx, targetURL)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "error: %v\n", err)
		os.Exit(2)
	}

	findings := result.Findings

	// Differential scanning: filter against baseline.
	if ciFlags.baseline != "" {
		baselineFindings, err := loadBaselineFindings(ciFlags.baseline)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not load baseline %s: %v\n", ciFlags.baseline, err)
		} else {
			added, _ := scanner.DiffFindings(findings, baselineFindings)
			fmt.Fprintf(cmd.ErrOrStderr(), "baseline diff: %d total findings, %d new (after excluding %d known)\n",
				len(findings), len(added), len(findings)-len(added))
			findings = added
		}
	}

	// Summary to stderr.
	fmt.Fprintf(cmd.ErrOrStderr(), "scan complete: %d findings in %s", len(findings), result.Duration.Round(time.Millisecond))
	if len(result.CrawledURLs) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), " (%d URLs crawled)", len(result.CrawledURLs))
	}
	fmt.Fprintln(cmd.ErrOrStderr())

	// Generate output.
	outputBytes, err := generateCIOutput(findings, ciFlags.output)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "report generation error: %v\n", err)
		os.Exit(2)
	}

	// Write output.
	if ciFlags.outputFile != "" {
		if err := os.WriteFile(ciFlags.outputFile, outputBytes, 0644); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "write output error: %v\n", err)
			os.Exit(2)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "report written to %s\n", ciFlags.outputFile)
	} else {
		fmt.Fprint(cmd.OutOrStdout(), string(outputBytes))
	}

	// Determine exit code based on --fail-on threshold.
	if ciFlags.failOn != "" {
		for _, f := range findings {
			if f.Severity.Order() <= failSeverity {
				fmt.Fprintf(cmd.ErrOrStderr(), "FAIL: findings at or above %s severity found\n", ciFlags.failOn)
				os.Exit(1)
			}
		}
	}

	return nil
}

// parseSeverityThreshold returns the Severity.Order() value for the threshold,
// or -1 if the string is invalid.
func parseSeverityThreshold(s string) int {
	switch strings.ToLower(s) {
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
		return -1
	}
}

// scannerToBurpFindings converts scanner.Finding slice to burp.Finding slice
// for SARIF export via the existing ExportFindingsSARIF.
func scannerToBurpFindings(findings []scanner.Finding) []burp.Finding {
	out := make([]burp.Finding, len(findings))
	for i, f := range findings {
		host := f.URL
		path := ""
		if u, err := url.Parse(f.URL); err == nil {
			host = u.Scheme + "://" + u.Host
			path = u.Path
			if u.RawQuery != "" {
				path += "?" + u.RawQuery
			}
		}
		out[i] = burp.Finding{
			ID:          f.CheckName,
			Name:        f.CheckName,
			Host:        host,
			Path:        path,
			Severity:    string(f.Severity),
			Confidence:  string(f.Confidence),
			Description: f.Description,
			Remediation: f.Remediation,
			Source:      "pry-ci",
		}
	}
	return out
}

// generateCIOutput renders findings in the requested format.
func generateCIOutput(findings []scanner.Finding, format string) ([]byte, error) {
	switch format {
	case "sarif":
		return burp.ExportFindingsSARIF(scannerToBurpFindings(findings))

	case "json":
		return json.MarshalIndent(findings, "", "  ")

	case "html":
		issues := findingsToIssues(findings)
		stats := report.ComputeStats(issues)
		data := report.ReportData{
			Config: report.ReportConfig{
				Title:                   "pry CI Security Scan",
				Author:                  "pry-ci",
				IncludeEvidence:         true,
				IncludeExecutiveSummary: true,
			},
			Issues:     issues,
			ScanDate:   time.Now().UTC(),
			Statistics: stats,
		}
		return report.GenerateHTML(data)

	default:
		return nil, fmt.Errorf("unsupported output format: %s", format)
	}
}

// findingsToIssues converts scanner findings to tracker issues for report generation.
func findingsToIssues(findings []scanner.Finding) []tracker.Issue {
	issues := make([]tracker.Issue, len(findings))
	now := time.Now().UTC()
	for i, f := range findings {
		issues[i] = tracker.Issue{
			ID:          fmt.Sprintf("ci-%d", i+1),
			CheckName:   f.CheckName,
			Severity:    string(f.Severity),
			Confidence:  string(f.Confidence),
			URL:         f.URL,
			Parameter:   f.Parameter,
			Payload:     f.Payload,
			Evidence:    f.Evidence,
			Description: f.Description,
			CVSS:        f.CVSS,
			Remediation: f.Remediation,
			PoC:         f.PoC,
			Status:      tracker.StatusNew,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
	}
	return issues
}

// loadBaselineFindings loads a previous scan's findings from a SARIF or JSON file
// and returns them as scanner.Finding for diffing.
func loadBaselineFindings(path string) ([]scanner.Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline file: %w", err)
	}

	// Try SARIF first.
	if strings.HasSuffix(strings.ToLower(path), ".sarif") || strings.HasSuffix(strings.ToLower(path), ".sarif.json") {
		return loadBaselineSARIF(data)
	}

	// Try JSON array of scanner findings.
	var findings []scanner.Finding
	if err := json.Unmarshal(data, &findings); err == nil && len(findings) > 0 {
		return findings, nil
	}

	// Try SARIF as fallback (file might not have .sarif extension).
	sarif, err := loadBaselineSARIF(data)
	if err == nil {
		return sarif, nil
	}

	return nil, fmt.Errorf("unrecognized baseline format (expected SARIF or JSON findings array)")
}

// loadBaselineSARIF parses SARIF data into scanner.Finding for diffing.
func loadBaselineSARIF(data []byte) ([]scanner.Finding, error) {
	burpFindings, err := burp.ParseSARIF(data)
	if err != nil {
		return nil, err
	}

	findings := make([]scanner.Finding, len(burpFindings))
	for i, bf := range burpFindings {
		fullURL := bf.Host
		if bf.Path != "" {
			fullURL += bf.Path
		}
		findings[i] = scanner.Finding{
			CheckName:   bf.Name,
			Severity:    scanner.Severity(bf.Severity),
			URL:         fullURL,
			Description: bf.Description,
			Remediation: bf.Remediation,
		}
	}
	return findings, nil
}

func init() {
	ciCmd.Flags().StringVar(&ciFlags.profile, "profile", "", "Scan profile (quick, normal, deep, api)")
	ciCmd.Flags().StringVar(&ciFlags.failOn, "fail-on", "", "Exit non-zero if findings at this severity or above (info, low, medium, high, critical)")
	ciCmd.Flags().StringVar(&ciFlags.output, "output", "sarif", "Output format: sarif, json, html")
	ciCmd.Flags().StringVar(&ciFlags.outputFile, "output-file", "", "Write report to file (default: stdout for sarif/json)")
	ciCmd.Flags().StringVar(&ciFlags.baseline, "baseline", "", "Previous scan JSON/SARIF to diff against (only report new findings)")
	ciCmd.Flags().BoolVar(&ciFlags.crawl, "crawl", true, "Crawl the target first to discover endpoints")
	ciCmd.Flags().IntVar(&ciFlags.depth, "depth", 2, "Crawl depth")
	ciCmd.Flags().StringVar(&ciFlags.authHeader, "auth-header", "", "Authorization header value")
	ciCmd.Flags().StringVar(&ciFlags.cookie, "cookie", "", "Cookie header value")
	rootCmd.AddCommand(ciCmd)
}
