package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/proteus/internal/output"
	"github.com/loudmumble/proteus/internal/scanner"
	"github.com/spf13/cobra"
)

var (
	scanChecks      string
	scanConcurrency int
	scanJSON        bool
	scanTimeout     int
)

var scanCmd = &cobra.Command{
	Use:   "scan <url>",
	Short: "Run active vulnerability checks against a target URL",
	Long: `Scan a target URL for common web vulnerabilities including XSS, SQL injection,
path traversal, command injection, CORS misconfiguration, and more.

The scanner runs 21 checks organized by category:
  - XSS (3): reflected, DOM sinks, tag injection
  - SQL Injection (4): error-based, boolean, time-based, union
  - Path Traversal (3): Linux, Windows, null byte
  - Command Injection (3): pipe, semicolon, backtick
  - Open Redirect (2): parameter, header
  - SSTI (2): Jinja2/Twig, Freemarker
  - CRLF Injection (1)
  - CORS Misconfiguration (1)
  - Information Disclosure (1)`,
	Example: `  # Scan a target with all checks
  proteus scan https://example.com/search?q=test

  # Scan with specific checks only
  proteus scan https://example.com/api --checks xss-reflected,sqli-error

  # Scan with JSON output for pipeline integration
  proteus scan https://example.com --json

  # Scan with higher concurrency and custom timeout
  proteus scan https://example.com --concurrency 20 --timeout 15`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetURL := args[0]

		// Validate URL
		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			targetURL = "http://" + targetURL
		}

		timeout := time.Duration(scanTimeout) * time.Second
		s := scanner.New(scanConcurrency, timeout)

		// Filter checks if specified
		if scanChecks != "" {
			names := strings.Split(scanChecks, ",")
			for i, n := range names {
				names[i] = strings.TrimSpace(n)
			}
			s.FilterChecks(names)
		}

		totalChecks := len(s.Checks)
		fmt.Fprintf(cmd.OutOrStdout(), "Scanning %s with %d checks (concurrency: %d, timeout: %ds)\n\n",
			targetURL, totalChecks, scanConcurrency, scanTimeout)

		// Start spinner while scanning
		done := make(chan struct{})
		if output.IsTTY() {
			go func() {
				frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
				i := 0
				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()
				start := time.Now()
				for {
					select {
					case <-done:
						// Clear spinner line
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

		start := time.Now()
		findings := s.Scan(targetURL)
		close(done)
		elapsed := time.Since(start)

		// Print completion bar
		if output.IsTTY() {
			bar := output.ProgressBar(totalChecks, totalChecks, 20)
			fmt.Fprintf(os.Stderr, "\r  Scanning [%s] %d/%d checks complete (%v)\n\n",
				output.ColorWrap(output.Green, bar), totalChecks, totalChecks, elapsed.Round(time.Millisecond))
		}

		if scanJSON {
			out, err := json.MarshalIndent(findings, "", "  ")
			if err != nil {
				return fmt.Errorf("marshal findings: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			// Sort findings by severity (critical first)
			sort.Slice(findings, func(i, j int) bool {
				return findings[i].Severity.Order() < findings[j].Severity.Order()
			})

			if len(findings) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "%s No vulnerabilities found.\n",
					output.ColorWrap(output.Green, "✓"))
			} else {
				// Table header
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
						badge,
						f.CheckName,
						urlDisplay,
						evidence,
					)
				}
			}

			// Colored summary line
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

			fmt.Fprintf(cmd.OutOrStdout(), "\nFound %d findings in %v: %s\n",
				len(findings), elapsed.Round(time.Millisecond), summary)
		}

		return nil
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanChecks, "checks", "", "Comma-separated list of checks to run (default: all)")
	scanCmd.Flags().IntVar(&scanConcurrency, "concurrency", 10, "Number of concurrent checks")
	scanCmd.Flags().BoolVar(&scanJSON, "json", false, "Output findings in JSON format")
	scanCmd.Flags().IntVar(&scanTimeout, "timeout", 10, "Per-request timeout in seconds")
	rootCmd.AddCommand(scanCmd)
}
