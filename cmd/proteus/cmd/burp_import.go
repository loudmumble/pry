package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/loudmumble/proteus/internal/burp"
	"github.com/spf13/cobra"
)

var importFile string
var importFormat string

var burpImportCmd = &cobra.Command{
	Use:   "burp-import",
	Short: "Import findings from Burp Suite, ZAP, or SARIF files",
	Long: `Parse and import vulnerability findings from Burp XML, ZAP XML/JSON, or SARIF format files.
Format is auto-detected from file extension and content.`,
	Example: `  # Import Burp Suite XML report
  proteus burp-import -f burp-report.xml

  # Import ZAP JSON report
  proteus burp-import -f zap-alerts.json

  # Import SARIF file with explicit format
  proteus burp-import -f results.sarif --format sarif`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if importFile == "" {
			return fmt.Errorf("--file is required")
		}

		data, err := os.ReadFile(importFile)
		if err != nil {
			return fmt.Errorf("failed to read file: %w", err)
		}

		format := importFormat
		if format == "" {
			format = detectFormat(importFile, data)
		}

		var findings []burp.Finding

		switch format {
		case "burp-xml":
			findings, err = burp.ParseBurpXML(data)
		case "zap-xml":
			findings, err = burp.ParseZAPXML(data)
		case "zap-json":
			findings, err = burp.ParseZAPJSON(data)
		case "sarif":
			findings, err = burp.ParseSARIF(data)
		default:
			return fmt.Errorf("unsupported format: %s (supported: burp-xml, zap-xml, zap-json, sarif)", format)
		}

		if err != nil {
			return fmt.Errorf("parse error: %w", err)
		}

		output, _ := json.MarshalIndent(map[string]interface{}{
			"source":   format,
			"imported": len(findings),
			"findings": findings,
		}, "", "  ")

		fmt.Fprintln(cmd.OutOrStdout(), string(output))
		return nil
	},
}

func detectFormat(filename string, data []byte) string {
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".sarif"):
		return "sarif"
	case strings.HasSuffix(lower, ".json"):
		content := string(data)
		if strings.Contains(content, "\"site\"") || strings.Contains(content, "\"alerts\"") {
			return "zap-json"
		}
		if strings.Contains(content, "\"runs\"") {
			return "sarif"
		}
		return "zap-json"
	case strings.HasSuffix(lower, ".xml"):
		content := string(data)
		if strings.Contains(content, "OWASPZAPReport") {
			return "zap-xml"
		}
		return "burp-xml"
	default:
		if len(data) > 0 && data[0] == '<' {
			return "burp-xml"
		}
		return "sarif"
	}
}

func init() {
	burpImportCmd.Flags().StringVarP(&importFile, "file", "f", "", "Input file path (required)")
	burpImportCmd.Flags().StringVar(&importFormat, "format", "", "Force input format (burp-xml, zap-xml, zap-json, sarif)")
	rootCmd.AddCommand(burpImportCmd)
}
