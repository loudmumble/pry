package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/loudmumble/proteus/internal/output"
	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var repeatMethod string
var repeatURL string
var repeatHeaders []string
var repeatBody string
var repeatBodyFile string
var repeatTimeout int
var repeatRaw bool

var repeatCmd = &cobra.Command{
	Use:   "repeat",
	Short: "Send an HTTP request (repeater)",
	Long: `Send an arbitrary HTTP request, similar to Burp Repeater.
Specify method, URL, headers, and body. Response is displayed with colored
status line, formatted headers, and auto-detected body pretty-printing
(JSON/XML). Use --raw for machine-readable JSON output.`,
	Example: `  # Simple GET request
  proteus repeat -u https://example.com/api/users

  # POST with JSON body and custom headers
  proteus repeat -u https://example.com/api/login -m POST \
    -H "Content-Type: application/json" \
    -b '{"username":"admin","password":"test"}'

  # Read body from file
  proteus repeat -u https://example.com/api -m PUT -f payload.json

  # Pipe body from stdin
  echo '{"key":"value"}' | proteus repeat -u https://example.com/api -m POST

  # Raw JSON output for scripting
  proteus repeat -u https://example.com --raw`,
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

		if repeatRaw {
			// Raw JSON output for scripting/piping
			rawOut, _ := json.MarshalIndent(map[string]interface{}{
				"status":      resp.Status,
				"status_text": resp.StatusText,
				"headers":     resp.Headers,
				"size":        resp.Size,
				"duration_ms": resp.DurationMs,
				"body":        resp.Body,
			}, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(rawOut))
			return nil
		}

		// Rich formatted output
		w := cmd.OutOrStdout()

		// Status line — colored by status code
		statusColor := output.StatusColor(resp.Status)
		fmt.Fprintln(w, output.ColorWrap(statusColor+output.Bold, resp.StatusText))
		fmt.Fprintln(w)

		// Headers — key dimmed, value normal, sorted for consistency
		headerKeys := make([]string, 0, len(resp.Headers))
		for k := range resp.Headers {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)
		for _, k := range headerKeys {
			for _, v := range resp.Headers[k] {
				fmt.Fprintf(w, "%s: %s\n",
					output.ColorWrap(output.Dim, k), v)
			}
		}
		fmt.Fprintln(w)

		// Body — detect Content-Type and format accordingly
		contentType := ""
		if vals, ok := resp.Headers["Content-Type"]; ok && len(vals) > 0 {
			contentType = strings.ToLower(vals[0])
		}

		respBody := resp.Body
		switch {
		case strings.Contains(contentType, "json"):
			respBody = output.FormatJSONBody(respBody)
		case strings.Contains(contentType, "xml"):
			respBody = output.FormatXMLBody(respBody)
		case strings.Contains(contentType, "html"):
			respBody = output.FormatXMLBody(respBody)
		}
		fmt.Fprintln(w, respBody)

		// Summary line
		fmt.Fprintf(w, "\n%s\n", output.ColorWrap(output.Dim,
			fmt.Sprintf("Duration: %dms │ Size: %d bytes", resp.DurationMs, resp.Size)))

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
	repeatCmd.Flags().BoolVar(&repeatRaw, "raw", false, "Output raw JSON (skip formatting)")
	rootCmd.AddCommand(repeatCmd)
}

func isTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return true
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
