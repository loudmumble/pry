package cmd

import (
	"encoding/csv"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/output"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/spf13/cobra"
)

var intruderFlags struct {
	url         string
	method      string
	attack      string
	payload     []string
	marker      string
	threads     int
	timeout     int
	output      string
	headers     []string
	body        string
	processors  []string
	generator   string
	grepMatch   []string
	grepExtract []string
}

var intruderCmd = &cobra.Command{
	Use:   "intruder",
	Short: "Run intruder/fuzzer attacks against a target URL",
	Long: `Run automated payload fuzzing against a target URL with configurable attack types.

Mark payload positions in the URL or body with § characters (or custom --marker).
Example: pry intruder --url "https://example.com/login?user=§admin§" --payload admin --payload root

Attack types:
  sniper        - Test one position at a time with each payload (default)
  battering-ram - Use the same payload in all positions simultaneously
  pitchfork     - Iterate payloads in lockstep across positions
  cluster-bomb  - Cartesian product of all payloads across all positions`,
	Example: `  # Fuzz a login parameter with a wordlist
  pry intruder -u "https://example.com/login?user=§admin§" -P admin -P root -P test

  # Battering-ram attack on multiple positions
  pry intruder -u "https://example.com/§path§?q=§test§" -t battering-ram -P "' OR 1=1--"

  # Fuzz with custom headers and POST body
  pry intruder -u "https://example.com/api" -m POST \
    -H "Content-Type: application/json" \
    -b '{"user":"§admin§"}' -P admin -P root

  # Output results as CSV for analysis
  pry intruder -u "https://example.com/§path§" -P secret -P admin -o csv`,
	RunE: runIntruder,
}

func runIntruder(cmd *cobra.Command, args []string) error {
	if intruderFlags.url == "" {
		return fmt.Errorf("--url is required")
	}
	if len(intruderFlags.payload) == 0 && intruderFlags.generator == "" {
		return fmt.Errorf("at least one --payload or --generator is required")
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
	marker := intruderFlags.marker
	if marker == "" {
		marker = "§"
	}
	cleanURL := strings.ReplaceAll(urlStr, marker, "")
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

	templateStr := tmpl.String()
	if marker != "§" {
		templateStr = strings.ReplaceAll(templateStr, marker, "§")
	}

	cfg := proxy.IntruderConfig{
		Template:    templateStr,
		Payloads:    intruderFlags.payload,
		AttackType:  attackType,
		Concurrency: intruderFlags.threads,
		Timeout:     intruderFlags.timeout,
	}

	if len(intruderFlags.processors) > 0 {
		var rules []proxy.ProcessingRule
		for _, p := range intruderFlags.processors {
			parts := strings.SplitN(p, ":", 2)
			rule := proxy.ProcessingRule{Type: parts[0]}
			if len(parts) > 1 {
				rule.Value = parts[1]
			}
			if err := rule.Validate(); err != nil {
				return fmt.Errorf("invalid --processor %q: %w", p, err)
			}
			rules = append(rules, rule)
		}
		cfg.Processor = &proxy.PayloadProcessor{Rules: rules}
	}

	if intruderFlags.generator != "" {
		gen, err := parseGenerator(intruderFlags.generator)
		if err != nil {
			return fmt.Errorf("invalid generator: %w", err)
		}
		cfg.Generator = gen
	}

	for _, gm := range intruderFlags.grepMatch {
		isRegex := strings.HasPrefix(gm, "regex:")
		pattern := gm
		if isRegex {
			pattern = strings.TrimPrefix(gm, "regex:")
		}
		cfg.GrepMatches = append(cfg.GrepMatches, proxy.GrepMatch{Pattern: pattern, IsRegex: isRegex})
	}

	for _, ge := range intruderFlags.grepExtract {
		parts := strings.SplitN(ge, ":", 3)
		if len(parts) < 2 {
			return fmt.Errorf("invalid grep-extract format %q (expected name:pattern[:group])", ge)
		}
		group := 1
		if len(parts) == 3 {
			g, err := strconv.Atoi(parts[2])
			if err != nil {
				return fmt.Errorf("invalid grep-extract group %q: %w", parts[2], err)
			}
			group = g
		}
		cfg.GrepExtracts = append(cfg.GrepExtracts, proxy.GrepExtract{Name: parts[0], Pattern: parts[1], Group: group})
	}

	switch intruderFlags.output {
	case "table", "json", "csv":
	default:
		return fmt.Errorf("invalid --output %q: use table, json or csv", intruderFlags.output)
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
		proxy.RunIntruder(cmd.Context(), cfg, resultCh)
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

	// Requests run concurrently; report them in the order they were made.
	sort.Slice(results, func(i, j int) bool { return results[i].ID < results[j].ID })

	switch intruderFlags.output {
	case "json":
		out, _ := marshalJSON(results)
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

func parseGenerator(spec string) (proxy.PayloadGenerator, error) {
	parts := strings.SplitN(spec, ":", -1)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty generator spec")
	}
	switch parts[0] {
	case "numbers":
		if len(parts) < 3 {
			return nil, fmt.Errorf("numbers generator requires numbers:from:to[:step[:format[:minlen]]]")
		}
		from, err := strconv.ParseFloat(parts[1], 64)
		if err != nil {
			return nil, fmt.Errorf("invalid from: %w", err)
		}
		to, err := strconv.ParseFloat(parts[2], 64)
		if err != nil {
			return nil, fmt.Errorf("invalid to: %w", err)
		}
		step := 1.0
		format := "decimal"
		minLen := 0
		if len(parts) > 3 {
			step, err = strconv.ParseFloat(parts[3], 64)
			if err != nil {
				return nil, fmt.Errorf("invalid step: %w", err)
			}
		}
		if len(parts) > 4 {
			format = parts[4]
		}
		if len(parts) > 5 {
			minLen, err = strconv.Atoi(parts[5])
			if err != nil {
				return nil, fmt.Errorf("invalid minlen: %w", err)
			}
		}
		return proxy.NewNumberGenerator(from, to, step, format, minLen), nil

	case "dates":
		if len(parts) < 3 {
			return nil, fmt.Errorf("dates generator requires dates:from:to[:step[:format]]")
		}
		from, err := time.Parse("2006-01-02", parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid from date: %w", err)
		}
		to, err := time.Parse("2006-01-02", parts[2])
		if err != nil {
			return nil, fmt.Errorf("invalid to date: %w", err)
		}
		step := 24 * time.Hour
		format := "2006-01-02"
		if len(parts) > 3 {
			switch parts[3] {
			case "day":
				step = 24 * time.Hour
			case "hour":
				step = time.Hour
			default:
				d, err := time.ParseDuration(parts[3])
				if err != nil {
					return nil, fmt.Errorf("invalid step duration: %w", err)
				}
				step = d
			}
		}
		if len(parts) > 4 {
			format = parts[4]
		}
		return proxy.NewDateGenerator(from, to, step, format), nil

	case "brute":
		if len(parts) < 4 {
			return nil, fmt.Errorf("brute generator requires brute:charset:min:max")
		}
		minLen, err := strconv.Atoi(parts[2])
		if err != nil {
			return nil, fmt.Errorf("invalid min length: %w", err)
		}
		maxLen, err := strconv.Atoi(parts[3])
		if err != nil {
			return nil, fmt.Errorf("invalid max length: %w", err)
		}
		return proxy.NewBruteForceGenerator(parts[1], minLen, maxLen), nil

	case "username":
		if len(parts) < 3 {
			return nil, fmt.Errorf("username generator requires username:first:last")
		}
		return proxy.NewUsernameGenerator(parts[1], parts[2]), nil

	case "null":
		if len(parts) < 2 {
			return nil, fmt.Errorf("null generator requires null:count")
		}
		count, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid count: %w", err)
		}
		return proxy.NewNullPayloadGenerator(count), nil

	default:
		return nil, fmt.Errorf("unknown generator type %q (use: numbers, dates, brute, username, null)", parts[0])
	}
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
	intruderCmd.Flags().StringSliceVar(&intruderFlags.processors, "processor", nil, "Payload processing rule, repeatable, as type:value. Types: prefix, suffix, match_replace (pattern/replacement), encode/decode (an encoding), hash (md5, sha1, sha256, sha384, sha512), skip_if_matches (regex), url_encode")
	intruderCmd.Flags().StringVar(&intruderFlags.generator, "generator", "", "Payload generator (e.g. numbers:1:100:1, brute:abc:1:3, username:john:smith, null:10)")
	intruderCmd.Flags().StringSliceVar(&intruderFlags.grepMatch, "grep-match", nil, "Grep match patterns (repeatable, prefix regex: for regex)")
	intruderCmd.Flags().StringSliceVar(&intruderFlags.grepExtract, "grep-extract", nil, "Grep extract rules (repeatable, format: name:pattern[:group])")

	rootCmd.AddCommand(intruderCmd)
}
