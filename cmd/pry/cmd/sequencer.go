package cmd

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/output"
	"github.com/loudmumble/pry/internal/sequencer"
	"github.com/spf13/cobra"
)

var (
	seqTokensFile string
	seqJSON       bool
)

var sequencerCmd = &cobra.Command{
	Use:   "sequencer",
	Short: "Analyze token randomness and quality (session IDs, CSRF tokens, etc.)",
	Long: `Sequencer analyzes the quality of randomness in tokens such as session IDs,
CSRF tokens, and other security-critical values. Implements FIPS 140-2 statistical
tests, character entropy analysis, bit-level bias detection, compression analysis,
and autocorrelation testing.

Equivalent to Burp Suite Pro's Sequencer tool.`,
}

var seqAnalyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Analyze tokens from a file",
	Long:  "Read tokens from a file (one per line) and perform comprehensive randomness analysis.",
	Example: `  # Analyze tokens from a file
  pry sequencer analyze --tokens-file tokens.txt

  # Analyze with JSON output
  pry sequencer analyze --tokens-file tokens.txt --json

  # Analyze tokens from stdin
  cat tokens.txt | pry sequencer analyze`,
	RunE: func(cmd *cobra.Command, args []string) error {
		tokens, err := readTokens(cmd)
		if err != nil {
			return err
		}

		result, err := sequencer.AnalyzeTokens(tokens)
		if err != nil {
			return err
		}

		if seqJSON {
			return printJSON(cmd.OutOrStdout(), result)
		}
		printAnalysisTable(cmd.OutOrStdout(), result)
		return nil
	},
}

var (
	seqCaptureURL      string
	seqCaptureLocation string
	seqCaptureCount    int
	seqCaptureInsecure bool
)

var seqCaptureCmd = &cobra.Command{
	Use:   "capture",
	Short: "Capture tokens from a live URL",
	Long: `Send repeated requests to a URL and extract tokens from the response.
Supports extracting from cookies, headers, or response body via regex.`,
	Example: `  # Capture 100 session tokens from a cookie
  pry sequencer capture --url https://example.com/login --location cookie:session_id --count 100

  # Capture CSRF tokens from response body
  pry sequencer capture --url https://example.com/form --location 'body-regex:csrf_token" value="([^"]+)"' --count 50

  # Capture from a custom header
  pry sequencer capture --url https://api.example.com/auth --location header:X-Request-Id --count 200 --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if seqCaptureURL == "" {
			return fmt.Errorf("--url is required")
		}
		if seqCaptureLocation == "" {
			return fmt.Errorf("--location is required")
		}

		locType, locValue, err := parseLocation(seqCaptureLocation)
		if err != nil {
			return err
		}

		var bodyRegex *regexp.Regexp
		if locType == "body-regex" {
			bodyRegex, err = regexp.Compile(locValue)
			if err != nil {
				return fmt.Errorf("invalid body-regex pattern: %w", err)
			}
			if bodyRegex.NumSubexp() < 1 {
				return fmt.Errorf("body-regex must contain at least one capture group")
			}
		}

		jar, _ := cookiejar.New(nil)
		client := &http.Client{
			Timeout: 30 * time.Second,
			Jar:     jar,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: seqCaptureInsecure},
			},
		}

		collector := sequencer.NewCollector()
		w := cmd.OutOrStdout()

		for i := 0; i < seqCaptureCount; i++ {
			resp, err := client.Get(seqCaptureURL)
			if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "request %d failed: %v\n", i+1, err)
				continue
			}

			var token string
			switch locType {
			case "cookie":
				for _, c := range resp.Cookies() {
					if c.Name == locValue {
						token = c.Value
						break
					}
				}
			case "header":
				token = resp.Header.Get(locValue)
			case "body-regex":
				body, readErr := io.ReadAll(resp.Body)
				if readErr == nil {
					matches := bodyRegex.FindSubmatch(body)
					if len(matches) > 1 {
						token = string(matches[1])
					}
				}
			}
			resp.Body.Close()

			if token != "" {
				collector.Add(token)
			}

			if !seqJSON {
				fmt.Fprintf(w, "\r  Captured %d/%d tokens...", collector.Count(), seqCaptureCount)
			}
		}

		if !seqJSON {
			fmt.Fprintln(w)
		}

		tokens := collector.Tokens()
		if len(tokens) < 2 {
			return fmt.Errorf("only captured %d tokens; need at least 2 for analysis", len(tokens))
		}

		result, err := sequencer.AnalyzeTokens(tokens)
		if err != nil {
			return err
		}

		if seqJSON {
			return printJSON(w, result)
		}
		printAnalysisTable(w, result)
		return nil
	},
}

// parseLocation parses a --location flag value into type and name.
// Formats: "cookie:<name>", "header:<name>", "body-regex:<pattern>"
func parseLocation(loc string) (string, string, error) {
	parts := strings.SplitN(loc, ":", 2)
	if len(parts) != 2 || parts[1] == "" {
		return "", "", fmt.Errorf("invalid location format %q; expected cookie:<name>, header:<name>, or body-regex:<pattern>", loc)
	}
	switch parts[0] {
	case "cookie", "header", "body-regex":
		return parts[0], parts[1], nil
	default:
		return "", "", fmt.Errorf("unsupported location type %q; supported: cookie, header, body-regex", parts[0])
	}
}

// readTokens reads tokens from --tokens-file or stdin.
func readTokens(cmd *cobra.Command) ([]string, error) {
	var r io.Reader

	if seqTokensFile != "" {
		f, err := os.Open(seqTokensFile)
		if err != nil {
			return nil, fmt.Errorf("cannot open tokens file: %w", err)
		}
		defer f.Close()
		r = f
	} else if !isTerminal() {
		r = os.Stdin
	} else {
		return nil, fmt.Errorf("--tokens-file or stdin required")
	}

	var tokens []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			tokens = append(tokens, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading tokens: %w", err)
	}

	if len(tokens) == 0 {
		return nil, fmt.Errorf("no tokens found in input")
	}

	return tokens, nil
}

func printJSON(w io.Writer, result *sequencer.AnalysisResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(result)
}

func printAnalysisTable(w io.Writer, r *sequencer.AnalysisResult) {
	sep := strings.Repeat("─", 60)

	fmt.Fprintf(w, "\n%s\n", output.ColorWrap(output.Bold, "  Sequencer Analysis Report"))
	fmt.Fprintf(w, "%s\n", sep)

	// Summary
	fmt.Fprintf(w, "  Tokens analyzed:  %d\n", r.TokenCount)
	fmt.Fprintf(w, "  Token length:     %d chars\n", r.TokenLength)
	if r.PaddedTokens > 0 {
		fmt.Fprintf(w, "  Padded:           %d shorter tokens left-padded with 0\n", r.PaddedTokens)
	}

	scoreColor := output.Green
	switch {
	case r.OverallScore < 40:
		scoreColor = output.Red
	case r.OverallScore < 60:
		scoreColor = output.Yellow
	case r.OverallScore < 80:
		scoreColor = output.Cyan
	}
	fmt.Fprintf(w, "  Overall score:    %s\n",
		output.ColorWrap(scoreColor+output.Bold, fmt.Sprintf("%d/100 (%s)", r.OverallScore, r.OverallRating)))
	if r.Verdict != "" {
		fmt.Fprintf(w, "  Why:              %s\n", r.Verdict)
	}
	fmt.Fprintf(w, "  Effective bits:   %.1f\n", r.EffectiveBits)
	fmt.Fprintf(w, "  Unique tokens:    %d of %d\n", r.UniqueTokens, r.TokenCount)
	if p := r.Predictability; p != nil && p.Pattern != "unknown" {
		fmt.Fprintf(w, "  Predictable:      %s (next: %s)\n", p.Explanation, strings.Join(p.NextTokens, ", "))
	}
	fmt.Fprintf(w, "  Compression:      %.4f\n", r.CompressionRatio)
	fmt.Fprintf(w, "  Autocorrelation:  %.4f\n", r.Autocorrelation)

	// FIPS 140-2 Results
	fmt.Fprintf(w, "\n%s\n", output.ColorWrap(output.Bold, "  FIPS 140-2 Tests"))
	fmt.Fprintf(w, "%s\n", sep)
	printFIPSRow(w, r.FIPSResults.MonobitTest)
	printFIPSRow(w, r.FIPSResults.PokerTest)
	printFIPSRow(w, r.FIPSResults.RunsTest)
	printFIPSRow(w, r.FIPSResults.LongRunsTest)

	allPassedLabel := output.ColorWrap(output.Green+output.Bold, "ALL PASSED")
	if !r.FIPSResults.AllPassed {
		allPassedLabel = output.ColorWrap(output.Red+output.Bold, "SOME FAILED")
	}
	fmt.Fprintf(w, "  Result: %s\n", allPassedLabel)

	// Monte Carlo π-estimation test
	fmt.Fprintf(w, "\n%s\n", output.ColorWrap(output.Bold, "  Monte Carlo π Test"))
	fmt.Fprintf(w, "%s\n", sep)
	mc := r.MonteCarlo
	mcLabel := output.ColorWrap(output.Green+output.Bold, "PASS")
	if !mc.Passed {
		mcLabel = output.ColorWrap(output.Red+output.Bold, "FAIL")
	}
	if mc.Points == 0 {
		fmt.Fprintf(w, "  %s\n", mc.Details)
	} else {
		fmt.Fprintf(w, "  [%s] π≈%.5f  error %.3f%%  (tolerance %.3f%%, %d points)\n",
			mcLabel, mc.PiEstimate, mc.ErrorPct, mc.Tolerance, mc.Points)
	}

	// Character Entropy (top 10 lowest entropy positions)
	if len(r.CharAnalysis) > 0 {
		fmt.Fprintf(w, "\n%s\n", output.ColorWrap(output.Bold, "  Character Entropy (lowest positions)"))
		fmt.Fprintf(w, "%s\n", sep)
		fmt.Fprintf(w, "  %-8s %-12s %-12s %-10s\n", "Position", "Entropy", "Max Bits", "Unique")

		sorted := make([]sequencer.CharPosition, len(r.CharAnalysis))
		copy(sorted, r.CharAnalysis)
		// Sort by entropy ascending (worst first)
		for i := 0; i < len(sorted)-1; i++ {
			for j := i + 1; j < len(sorted); j++ {
				if sorted[j].Entropy < sorted[i].Entropy {
					sorted[i], sorted[j] = sorted[j], sorted[i]
				}
			}
		}
		limit := 10
		if len(sorted) < limit {
			limit = len(sorted)
		}
		for _, cp := range sorted[:limit] {
			fmt.Fprintf(w, "  %-8d %-12.4f %-12.4f %-10d\n",
				cp.Position, cp.Entropy, cp.MaxBits, len(cp.CharCount))
		}
	}

	// Bit Bias (top 10 most biased positions)
	if len(r.BitAnalysis) > 0 {
		fmt.Fprintf(w, "\n%s\n", output.ColorWrap(output.Bold, "  Bit Bias (most biased positions)"))
		fmt.Fprintf(w, "%s\n", sep)
		fmt.Fprintf(w, "  %-8s %-10s %-10s %-10s\n", "Bit", "Zeros", "Ones", "Bias")

		sorted := make([]sequencer.BitPosition, len(r.BitAnalysis))
		copy(sorted, r.BitAnalysis)
		// Sort by bias descending (worst first)
		for i := 0; i < len(sorted)-1; i++ {
			for j := i + 1; j < len(sorted); j++ {
				if sorted[j].Bias > sorted[i].Bias {
					sorted[i], sorted[j] = sorted[j], sorted[i]
				}
			}
		}
		limit := 10
		if len(sorted) < limit {
			limit = len(sorted)
		}
		for _, bp := range sorted[:limit] {
			biasColor := output.Green
			if bp.Bias > 0.1 {
				biasColor = output.Yellow
			}
			if bp.Bias > 0.3 {
				biasColor = output.Red
			}
			fmt.Fprintf(w, "  %-8d %-10d %-10d %s\n",
				bp.Position, bp.ZeroCount, bp.OneCount,
				output.ColorWrap(biasColor, fmt.Sprintf("%.4f", bp.Bias)))
		}
	}

	fmt.Fprintln(w)
}

func printFIPSRow(w io.Writer, t sequencer.FIPSTestResult) {
	status := output.ColorWrap(output.Green, "PASS")
	if !t.Passed {
		status = output.ColorWrap(output.Red, "FAIL")
	}
	fmt.Fprintf(w, "  [%s] %-20s %.4f\n", status, t.Name, t.Value)
	if t.Details != "" {
		fmt.Fprintf(w, "         %s\n", t.Details)
	}
}

func init() {
	seqAnalyzeCmd.Flags().StringVar(&seqTokensFile, "tokens-file", "", "File containing tokens (one per line)")
	seqAnalyzeCmd.Flags().BoolVar(&seqJSON, "json", false, "Output results as JSON")

	seqCaptureCmd.Flags().StringVar(&seqCaptureURL, "url", "", "URL to send requests to")
	seqCaptureCmd.Flags().StringVar(&seqCaptureLocation, "location", "", "Token location: cookie:<name>, header:<name>, body-regex:<pattern>")
	seqCaptureCmd.Flags().IntVar(&seqCaptureCount, "count", 100, "Number of tokens to capture")
	seqCaptureCmd.Flags().BoolVar(&seqCaptureInsecure, "insecure", false, "Skip TLS certificate verification")
	seqCaptureCmd.Flags().BoolVar(&seqJSON, "json", false, "Output results as JSON")

	sequencerCmd.AddCommand(seqAnalyzeCmd)
	sequencerCmd.AddCommand(seqCaptureCmd)
	rootCmd.AddCommand(sequencerCmd)
}
