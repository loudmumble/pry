package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var repeatMethod string
var repeatURL string
var repeatHeaders []string
var repeatBody string
var repeatBodyFile string
var repeatTimeout int

var repeatCmd = &cobra.Command{
	Use:   "repeat",
	Short: "Send an HTTP request (repeater)",
	Long:  "Send an arbitrary HTTP request, similar to Burp Repeater. Specify method, URL, headers, and body.",
	RunE: func(cmd *cobra.Command, args []string) error {
		if repeatURL == "" {
			return fmt.Errorf("--url is required")
		}

		body := repeatBody
		if repeatBodyFile != "" {
			data, err := os.ReadFile(repeatBodyFile)
			if err != nil {
				return fmt.Errorf("failed to read body file: %w", err)
			}
			body = string(data)
		}
		if body == "" && !isTerminal() {
			data, err := io.ReadAll(os.Stdin)
			if err == nil && len(data) > 0 {
				body = string(data)
			}
		}

		headers := make(map[string]string)
		for _, h := range repeatHeaders {
			parts := strings.SplitN(h, ":", 2)
			if len(parts) == 2 {
				headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
		}

		rr := proxy.RepeatRequest{
			Method:  repeatMethod,
			URL:     repeatURL,
			Headers: headers,
			Body:    body,
			Timeout: repeatTimeout,
		}

		resp, err := proxy.Repeat(rr)
		if err != nil {
			return fmt.Errorf("request failed: %w", err)
		}

		output, _ := json.MarshalIndent(map[string]interface{}{
			"status":      resp.Status,
			"status_text": resp.StatusText,
			"headers":     resp.Headers,
			"size":        resp.Size,
			"duration_ms": resp.DurationMs,
			"body":        resp.Body,
		}, "", "  ")

		fmt.Fprintln(cmd.OutOrStdout(), string(output))
		return nil
	},
}

func init() {
	repeatCmd.Flags().StringVarP(&repeatMethod, "method", "m", "GET", "HTTP method")
	repeatCmd.Flags().StringVarP(&repeatURL, "url", "u", "", "Request URL (required)")
	repeatCmd.Flags().StringSliceVarP(&repeatHeaders, "header", "H", nil, "Request headers (Key: Value)")
	repeatCmd.Flags().StringVarP(&repeatBody, "body", "b", "", "Request body")
	repeatCmd.Flags().StringVarP(&repeatBodyFile, "body-file", "f", "", "Read body from file")
	repeatCmd.Flags().IntVarP(&repeatTimeout, "timeout", "t", 30, "Request timeout in seconds")
	rootCmd.AddCommand(repeatCmd)
}

func isTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return true
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
