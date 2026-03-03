package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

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

		fmt.Fprintf(cmd.OutOrStdout(), "Scanning %s with %d checks (concurrency: %d, timeout: %ds)\n\n",
			targetURL, len(s.Checks), scanConcurrency, scanTimeout)

		start := time.Now()
		findings := s.Scan(targetURL)
		elapsed := time.Since(start)

		if scanJSON {
			output, err := json.MarshalIndent(findings, "", "  ")
			if err != nil {
				return fmt.Errorf("marshal findings: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(output))
		} else {
			if len(findings) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "No vulnerabilities found.\n")
			} else {
				// Table header
				fmt.Fprintf(cmd.OutOrStdout(), "%-10s %-25s %-50s %s\n",
					"SEVERITY", "CHECK", "URL", "EVIDENCE")
				fmt.Fprintf(cmd.OutOrStdout(), "%s\n", strings.Repeat("-", 120))

				for _, f := range findings {
					urlDisplay := f.URL
					if len(urlDisplay) > 50 {
						urlDisplay = urlDisplay[:47] + "..."
					}
					evidence := f.Evidence
					if len(evidence) > 40 {
						evidence = evidence[:37] + "..."
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%-10s %-25s %-50s %s\n",
						strings.ToUpper(string(f.Severity)),
						f.CheckName,
						urlDisplay,
						evidence,
					)
				}
			}

			// Summary
			counts := map[scanner.Severity]int{}
			for _, f := range findings {
				counts[f.Severity]++
			}
			fmt.Fprintf(cmd.OutOrStdout(), "\nFound %d vulnerabilities in %v: %d critical, %d high, %d medium, %d low, %d info\n",
				len(findings), elapsed.Round(time.Millisecond),
				counts[scanner.SeverityCritical],
				counts[scanner.SeverityHigh],
				counts[scanner.SeverityMedium],
				counts[scanner.SeverityLow],
				counts[scanner.SeverityInfo],
			)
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
