package cmd

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/loudmumble/proteus/internal/output"
	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var intruderFlags struct {
	url     string
	method  string
	attack  string
	payload []string
	marker  string
	threads int
	timeout int
	output  string
	headers []string
	body    string
}

var intruderCmd = &cobra.Command{
	Use:   "intruder",
	Short: "Run intruder/fuzzer attacks against a target URL",
	Long: `Run automated payload fuzzing against a target URL with configurable attack types.

Mark payload positions in the URL or body with § characters (or custom --marker).
Example: proteus intruder --url "https://example.com/login?user=§admin§" --payload admin --payload root

Attack types:
  sniper        - Test one position at a time with each payload (default)
  battering-ram - Use the same payload in all positions simultaneously
  pitchfork     - Iterate payloads in lockstep across positions
  cluster-bomb  - Cartesian product of all payloads across all positions`,
	Example: `  # Fuzz a login parameter with a wordlist
  proteus intruder -u "https://example.com/login?user=§admin§" -P admin -P root -P test

  # Battering-ram attack on multiple positions
  proteus intruder -u "https://example.com/§path§?q=§test§" -t battering-ram -P "' OR 1=1--"

  # Fuzz with custom headers and POST body
  proteus intruder -u "https://example.com/api" -m POST \
    -H "Content-Type: application/json" \
    -b '{"user":"§admin§"}' -P admin -P root

  # Output results as CSV for analysis
  proteus intruder -u "https://example.com/§path§" -P secret -P admin -o csv`,
	RunE: runIntruder,
}

func runIntruder(cmd *cobra.Command, args []string) error {
	if intruderFlags.url == "" {
		return fmt.Errorf("--url is required")
	}
	if len(intruderFlags.payload) == 0 {
		return fmt.Errorf("at least one --payload is required")
	}

	method := strings.ToUpper(intruderFlags.method)

	// Map attack type string to AttackType
	var attackType proxy.AttackType
	switch strings.ToLower(strings.ReplaceAll(intruderFlags.attack, "-", "_")) {
	case "sniper":
		attackType = proxy.AttackSniper
	case "battering_ram", "batteringram":
		attackType = proxy.AttackBatteringRam
	case "pitchfork":
		attackType = proxy.AttackPitchfork
	case "cluster_bomb", "clusterbomb":
		attackType = proxy.AttackClusterBomb
	default:
		return fmt.Errorf("unknown attack type %q (use: sniper, battering-ram, pitchfork, cluster-bomb)", intruderFlags.attack)
	}

	// Build the HTTP template from flags
	urlStr := intruderFlags.url
	cleanURL := strings.ReplaceAll(urlStr, intruderFlags.marker, "")
	parsedURL, _ := url.Parse(cleanURL)
	host := ""
	if parsedURL != nil {
		host = parsedURL.Host
	}

	var tmpl strings.Builder
	tmpl.WriteString(method + " " + urlStr + " HTTP/1.1\n")
	if host != "" {
		tmpl.WriteString("Host: " + host + "\n")
	}
	for _, h := range intruderFlags.headers {
		tmpl.WriteString(h + "\n")
	}
	tmpl.WriteString("\n")
	if intruderFlags.body != "" {
		tmpl.WriteString(intruderFlags.body)
	}

	cfg := proxy.IntruderConfig{
		Template:    tmpl.String(),
		Payloads:    intruderFlags.payload,
		AttackType:  attackType,
		Concurrency: intruderFlags.threads,
	}

	// Validate positions exist
	positions := proxy.ExtractPositions(cfg.Template)
	if len(positions) == 0 {
		return fmt.Errorf("no %s marker positions found in URL or body", intruderFlags.marker)
	}

	// Compute total request count for progress bar
	combos := proxy.GenerateCombinations(positions, intruderFlags.payload, attackType)
	total := len(combos)

	// Capitalize attack name for display
	attackLabel := strings.ToUpper(intruderFlags.attack[:1]) + intruderFlags.attack[1:]

	fmt.Fprintf(cmd.ErrOrStderr(), "Intruder: %s attack on %s (%d positions, %d payloads, %d threads)\n\n",
		intruderFlags.attack, cleanURL, len(positions), len(intruderFlags.payload), intruderFlags.threads)

	resultCh := make(chan proxy.IntruderResult, 100)
	var results []proxy.IntruderResult
	statusCounts := map[int]int{}
	errCount := 0

	start := time.Now()
	go func() {
		proxy.RunIntruder(cfg, resultCh)
	}()

	isTTY := output.IsTTY()
	for r := range resultCh {
		results = append(results, r)
		if r.Error != "" {
			errCount++
		} else {
			statusCounts[r.Status]++
		}

		// Live progress bar
		if isTTY {
			bar := output.ProgressBar(len(results), total, 20)
			progress := fmt.Sprintf("\r  %s [%s] %d/%d",
				attackLabel, output.ColorWrap(output.Cyan, bar), len(results), total)
			for s, c := range statusCounts {
				color := output.StatusColor(s)
				progress += fmt.Sprintf(" · %s", output.ColorWrap(color, fmt.Sprintf("%d: %d", s, c)))
			}
			if errCount > 0 {
				progress += fmt.Sprintf(" · %s", output.ColorWrap(output.Red, fmt.Sprintf("Error: %d", errCount)))
			}
			fmt.Fprint(os.Stderr, progress)
		}
	}
	if isTTY {
		fmt.Fprintln(os.Stderr)
	}
	elapsed := time.Since(start)

	switch intruderFlags.output {
	case "json":
		out, _ := json.MarshalIndent(results, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))

	case "csv":
		w := csv.NewWriter(cmd.OutOrStdout())
		w.Write([]string{"id", "payload", "status", "length", "duration_ms", "error"})
		for _, r := range results {
			w.Write([]string{
				fmt.Sprintf("%d", r.ID),
				r.Payload,
				fmt.Sprintf("%d", r.Status),
				fmt.Sprintf("%d", r.Length),
				fmt.Sprintf("%d", r.Duration),
				r.Error,
			})
		}
		w.Flush()

	default: // table
		fmt.Fprintf(cmd.OutOrStdout(), "%-6s %-40s %-8s %-10s %-12s %s\n",
			"#", "PAYLOAD", "STATUS", "LENGTH", "DURATION", "ERROR")
		fmt.Fprintf(cmd.OutOrStdout(), "%s\n", strings.Repeat("─", 100))
		for _, r := range results {
			payload := r.Payload
			if len(payload) > 40 {
				payload = payload[:37] + "..."
			}
			errStr := r.Error
			if len(errStr) > 30 {
				errStr = errStr[:27] + "..."
			}

			// Color status code in table
			statusStr := fmt.Sprintf("%-8d", r.Status)
			if r.Status > 0 {
				statusStr = output.ColorWrap(output.StatusColor(r.Status), statusStr)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-6d %-40s %s %-10d %-12d %s\n",
				r.ID, payload, statusStr, r.Length, r.Duration, errStr)
		}
	}

	fmt.Fprintf(cmd.ErrOrStderr(), "\nCompleted %d requests in %v\n", len(results), elapsed.Round(time.Millisecond))
	return nil
}

func init() {
	intruderCmd.Flags().StringVarP(&intruderFlags.url, "url", "u", "", "Target URL with §marker§ positions (required)")
	intruderCmd.Flags().StringVarP(&intruderFlags.method, "method", "m", "GET", "HTTP method")
	intruderCmd.Flags().StringVarP(&intruderFlags.attack, "type", "t", "sniper", "Attack type: sniper, battering-ram, pitchfork, cluster-bomb")
	intruderCmd.Flags().StringSliceVarP(&intruderFlags.payload, "payload", "P", nil, "Payload values (repeatable)")
	intruderCmd.Flags().StringVar(&intruderFlags.marker, "marker", "§", "Position marker character")
	intruderCmd.Flags().IntVar(&intruderFlags.threads, "threads", 10, "Concurrent threads")
	intruderCmd.Flags().IntVar(&intruderFlags.timeout, "timeout", 30, "Request timeout in seconds")
	intruderCmd.Flags().StringVarP(&intruderFlags.output, "output", "o", "table", "Output format: table, json, csv")
	intruderCmd.Flags().StringSliceVarP(&intruderFlags.headers, "header", "H", nil, "Custom headers (repeatable, format: Key: Value)")
	intruderCmd.Flags().StringVarP(&intruderFlags.body, "body", "b", "", "Request body (may contain §marker§ positions)")

	_ = os.Stdout // ensure os import is used
	rootCmd.AddCommand(intruderCmd)
}
