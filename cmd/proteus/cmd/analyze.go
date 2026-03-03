package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/loudmumble/proteus/internal/dom"
	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var analyzeURL string

var analyzeCmd = &cobra.Command{
	Use:   "analyze",
	Short: "Perform passive security analysis on a URL",
	Long:  "Fetch a URL and perform passive security analysis including header checks, technology detection, cookie analysis, CORS review, and sensitive data scanning.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if analyzeURL == "" {
			return fmt.Errorf("--url is required")
		}

		// Fetch the URL
		resp, err := proxy.Repeat(proxy.RepeatRequest{
			Method:  "GET",
			URL:     analyzeURL,
			Timeout: 30,
		})
		if err != nil {
			return fmt.Errorf("failed to fetch URL: %w", err)
		}

		// Build a RequestEntry for analysis
		respHeaders := make(http.Header)
		for k, v := range resp.Headers {
			respHeaders.Set(k, v)
		}

		entry := &proxy.RequestEntry{
			URL:             analyzeURL,
			Method:          "GET",
			ResponseStatus:  resp.Status,
			ResponseHeaders: respHeaders,
			ResponseBody:    []byte(resp.Body),
		}

		analysis := proxy.PerformPassiveAnalysis(entry)

		// Also detect injection points
		injectionPoints := dom.DetectInjectionPoints(resp.Body, analyzeURL)

		output, _ := json.MarshalIndent(map[string]interface{}{
			"url":              analyzeURL,
			"status":           resp.Status,
			"analysis":         analysis,
			"injection_points": injectionPoints,
		}, "", "  ")

		fmt.Fprintln(cmd.OutOrStdout(), string(output))
		return nil
	},
}

var compareItem1 string
var compareItem2 string
var compareMode string

var compareCmd = &cobra.Command{
	Use:   "compare",
	Short: "Compare two strings or files",
	Long:  "Compare two items line-by-line or byte-by-byte. Input can be strings or file paths prefixed with @.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if compareItem1 == "" || compareItem2 == "" {
			return fmt.Errorf("both --item1 and --item2 are required")
		}

		item1 := resolveInput(compareItem1)
		item2 := resolveInput(compareItem2)

		var output []byte
		if compareMode == "bytes" {
			result := proxy.DiffBytes(item1, item2)
			output, _ = json.MarshalIndent(result, "", "  ")
		} else {
			result := proxy.DiffLines(item1, item2)
			output, _ = json.MarshalIndent(result, "", "  ")
		}

		fmt.Fprintln(cmd.OutOrStdout(), string(output))
		return nil
	},
}

func resolveInput(input string) string {
	if strings.HasPrefix(input, "@") {
		data, err := os.ReadFile(input[1:])
		if err != nil {
			return input
		}
		return string(data)
	}
	return input
}

func init() {
	analyzeCmd.Flags().StringVarP(&analyzeURL, "url", "u", "", "URL to analyze (required)")
	rootCmd.AddCommand(analyzeCmd)

	compareCmd.Flags().StringVar(&compareItem1, "item1", "", "First item (string or @file)")
	compareCmd.Flags().StringVar(&compareItem2, "item2", "", "Second item (string or @file)")
	compareCmd.Flags().StringVar(&compareMode, "mode", "lines", "Comparison mode (lines, bytes)")
	rootCmd.AddCommand(compareCmd)
}
