package cmd

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/output"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/spf13/cobra"
)

var (
	scanChecks      string
	scanConcurrency int
	scanJSON        bool
	scanTimeout     int
	scanProfile     string
)

var scanCmd = &cobra.Command{
	Use:   "scan <url>",
	Short: "Run active vulnerability checks against a target URL",
	Long: `Scan a target URL for common web vulnerabilities including XSS, SQL injection,
path traversal, command injection, CORS misconfiguration, GraphQL, and more.

Use --profile to select a predefined scan configuration:
  quick   — fast, least intrusive (16 checks)
  normal  — balanced coverage (49 checks)
  deep    — comprehensive, all checks (111 checks)
  api     — API-focused with GraphQL (35 checks)

Run 'pry scan profiles' to see all available profiles.`,
	Example: `  # Scan with all checks (default)
  pry scan https://example.com/search?q=test

  # Scan with a profile
  pry scan https://example.com --profile quick
  pry scan https://example.com/api --profile api

  # Scan with specific checks only
  pry scan https://example.com/api --checks xss-reflected,sqli-error

  # JSON output for pipeline integration
  pry scan https://example.com --json

  # List available scan profiles
  pry scan profiles`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetURL := args[0]

		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			targetURL = "http://" + targetURL
		}

		if scanProfile != "" && scanChecks != "" {
			return fmt.Errorf("--profile and --checks are mutually exclusive")
		}

		// Pre-flight reachability check: an unreachable target otherwise yields
		// zero findings, which is indistinguishable from a clean scan. TLS
		// verification is skipped so a self-signed/invalid cert (still reachable)
		// does not produce a false "unreachable" — only transport failures do.
		probe := &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // scanner intentionally probes hosts with invalid certs
		}
		if resp, err := probe.Get(targetURL); err != nil {
			return fmt.Errorf("target unreachable: %w", err)
		} else {
			resp.Body.Close()
		}

		timeout := time.Duration(scanTimeout) * time.Second
		s := scanner.New(scanConcurrency, timeout)

		var findings []scanner.Finding
		var totalChecks int

		if scanProfile != "" {
			profile := scanner.GetProfile(scanProfile)
			if profile == nil {
				return fmt.Errorf("unknown profile %q — run 'pry scan profiles' to list available profiles", scanProfile)
			}
			if profile.Checks != nil {
				totalChecks = len(profile.Checks)
			} else {
				totalChecks = len(s.Checks)
			}
			statusOut := cmd.OutOrStdout()
			if scanJSON {
				statusOut = cmd.ErrOrStderr()
			}
			fmt.Fprintf(statusOut, "Scanning %s with profile '%s' (%d checks, concurrency: %d, timeout: %v)\n\n",
				targetURL, profile.Name, totalChecks, profile.Concurrency, profile.Timeout)

			done := make(chan struct{})
			startSpinner(done)
			start := time.Now()
			var err error
			findings, err = s.ScanWithProfile(targetURL, scanProfile)
			close(done)
			if err != nil {
				return err
			}
			elapsed := time.Since(start)
			printProgressComplete(totalChecks, elapsed)
		} else {
			if scanChecks != "" {
				names := strings.Split(scanChecks, ",")
				for i, n := range names {
					names[i] = strings.TrimSpace(n)
				}
				if unknown := s.UnknownChecks(names); len(unknown) > 0 {
					return fmt.Errorf("unknown check(s): %s\nValid checks: %s",
						strings.Join(unknown, ", "), strings.Join(s.CheckNames(), ", "))
				}
				s.FilterChecks(names)
			}

			totalChecks = len(s.Checks)
			statusOut2 := cmd.OutOrStdout()
			if scanJSON {
				statusOut2 = cmd.ErrOrStderr()
			}
			fmt.Fprintf(statusOut2, "Scanning %s with %d checks (concurrency: %d, timeout: %ds)\n\n",
				targetURL, totalChecks, scanConcurrency, scanTimeout)

			done := make(chan struct{})
			startSpinner(done)
			start := time.Now()
			findings = s.Scan(targetURL)
			close(done)
			elapsed := time.Since(start)
			printProgressComplete(totalChecks, elapsed)
		}

		printFindings(cmd, findings, totalChecks)
		return nil
	},
}

func startSpinner(done chan struct{}) {
	if !output.IsTTY() {
		return
	}
	go func() {
		frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		i := 0
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		start := time.Now()
		for {
			select {
			case <-done:
				fmt.Fprintf(os.Stderr, "\r%s\r", strings.Repeat(" ", 60))
				return
			case <-ticker.C:
				elapsed := time.Since(start).Round(time.Millisecond)
				fmt.Fprintf(os.Stderr, "\r  %s Scanning... (%v elapsed)", frames[i%len(frames)], elapsed)
				i++
			}
		}
	}()
}

func printProgressComplete(totalChecks int, elapsed time.Duration) {
	if !output.IsTTY() {
		return
	}
	bar := output.ProgressBar(totalChecks, totalChecks, 20)
	fmt.Fprintf(os.Stderr, "\r  Scanning [%s] %d/%d checks complete (%v)\n\n",
		output.ColorWrap(output.Green, bar), totalChecks, totalChecks, elapsed.Round(time.Millisecond))
}

func printFindings(cmd *cobra.Command, findings []scanner.Finding, totalChecks int) {
	if scanJSON {
		if findings == nil {
			findings = []scanner.Finding{} // print [] rather than null
		}
		out, err := json.MarshalIndent(findings, "", "  ")
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "marshal findings: %v\n", err)
			return
		}
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Severity.Order() < findings[j].Severity.Order()
	})

	if len(findings) == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "%s No vulnerabilities found.\n",
			output.ColorWrap(output.Green, "✓"))
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "%-10s %-25s %-50s %s\n",
			"SEVERITY", "CHECK", "URL", "EVIDENCE")
		fmt.Fprintf(cmd.OutOrStdout(), "%s\n", strings.Repeat("─", 120))

		for _, f := range findings {
			urlDisplay := f.URL
			if len(urlDisplay) > 50 {
				urlDisplay = urlDisplay[:47] + "..."
			}
			evidence := f.Evidence
			if len(evidence) > 40 {
				evidence = evidence[:37] + "..."
			}

			badge := output.SeverityBadge(string(f.Severity))
			fmt.Fprintf(cmd.OutOrStdout(), "%s %-25s %-50s %s\n",
				badge, f.CheckName, urlDisplay, evidence)
		}
	}

	counts := map[scanner.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}

	var parts []string
	if c := counts[scanner.SeverityCritical]; c > 0 {
		parts = append(parts, output.ColorWrap(output.BrightRed+output.Bold, fmt.Sprintf("%d CRITICAL", c)))
	}
	if c := counts[scanner.SeverityHigh]; c > 0 {
		parts = append(parts, output.ColorWrap(output.Red, fmt.Sprintf("%d HIGH", c)))
	}
	if c := counts[scanner.SeverityMedium]; c > 0 {
		parts = append(parts, output.ColorWrap(output.Yellow, fmt.Sprintf("%d MEDIUM", c)))
	}
	if c := counts[scanner.SeverityLow]; c > 0 {
		parts = append(parts, output.ColorWrap(output.Cyan, fmt.Sprintf("%d LOW", c)))
	}
	if c := counts[scanner.SeverityInfo]; c > 0 {
		parts = append(parts, output.ColorWrap(output.White, fmt.Sprintf("%d INFO", c)))
	}

	summary := "none"
	if len(parts) > 0 {
		summary = strings.Join(parts, ", ")
	}

	fmt.Fprintf(cmd.OutOrStdout(), "\nFound %d findings: %s\n", len(findings), summary)
}

var scanProfilesCmd = &cobra.Command{
	Use:   "profiles",
	Short: "List available scan profiles",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		profiles := scanner.GetProfiles()
		fmt.Fprintf(cmd.OutOrStdout(), "Available scan profiles:\n\n")
		for _, p := range profiles {
			checkCount := "all"
			if p.Checks != nil {
				checkCount = fmt.Sprintf("%d", len(p.Checks))
			}
			fmt.Fprintf(cmd.OutOrStdout(), "  %-10s %s\n", p.Name, p.Description)
			fmt.Fprintf(cmd.OutOrStdout(), "             Checks: %s, Concurrency: %d, Timeout: %v\n",
				checkCount, p.Concurrency, p.Timeout)
			if p.Checks != nil {
				fmt.Fprintf(cmd.OutOrStdout(), "             %s\n", strings.Join(p.Checks, ", "))
			}
			fmt.Fprintln(cmd.OutOrStdout())
		}
		return nil
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanChecks, "checks", "", "Comma-separated list of checks to run (default: all)")
	scanCmd.Flags().IntVar(&scanConcurrency, "concurrency", 10, "Number of concurrent checks")
	scanCmd.Flags().BoolVar(&scanJSON, "json", false, "Output findings in JSON format")
	scanCmd.Flags().IntVar(&scanTimeout, "timeout", 10, "Per-request timeout in seconds")
	scanCmd.Flags().StringVar(&scanProfile, "profile", "", "Scan profile (quick, normal, deep, api)")
	scanCmd.AddCommand(scanProfilesCmd)
	rootCmd.AddCommand(scanCmd)
}
