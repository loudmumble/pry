package cmd

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/loudmumble/proteus/internal/burp"
	"github.com/spf13/cobra"
)

var exportFile string
var exportFormat string
var exportInput string

var burpExportCmd = &cobra.Command{
	Use:   "burp-export",
	Short: "Export findings in JSON, CSV, or SARIF format",
	Long: `Read findings from a JSON file and export them in the specified format (json, csv, sarif).
Useful for converting between scanner output formats.`,
	Example: `  # Export findings to SARIF format
  proteus burp-export --input findings.json --format sarif -o report.sarif

  # Export to CSV for spreadsheet analysis
  proteus burp-export --input findings.json --format csv -o findings.csv

  # Export to stdout as JSON
  proteus burp-export --input findings.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if exportInput == "" {
			return fmt.Errorf("--input is required")
		}

		data, err := os.ReadFile(exportInput)
		if err != nil {
			return fmt.Errorf("failed to read input: %w", err)
		}

		var findings []burp.Finding
		if err := json.Unmarshal(data, &findings); err != nil {
			// Try wrapped format
			var wrapped struct {
				Findings []burp.Finding `json:"findings"`
			}
			if err2 := json.Unmarshal(data, &wrapped); err2 != nil {
				return fmt.Errorf("failed to parse findings JSON: %w", err)
			}
			findings = wrapped.Findings
		}

		format := exportFormat
		if format == "" {
			format = "json"
		}

		var output []byte
		switch format {
		case "json":
			output, err = burp.ExportFindingsJSON(findings)
		case "csv":
			output = []byte(burp.ExportFindingsCSV(findings))
		case "sarif":
			output, err = burp.ExportFindingsSARIF(findings)
		default:
			return fmt.Errorf("unsupported format: %s (supported: json, csv, sarif)", format)
		}

		if err != nil {
			return fmt.Errorf("export error: %w", err)
		}

		if exportFile != "" {
			if err := os.WriteFile(exportFile, output, 0644); err != nil {
				return fmt.Errorf("failed to write output: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Exported %d findings to %s (%s format)\n", len(findings), exportFile, format)
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), string(output))
		}

		return nil
	},
}

func init() {
	burpExportCmd.Flags().StringVar(&exportInput, "input", "", "Input findings JSON file (required)")
	burpExportCmd.Flags().StringVarP(&exportFile, "output", "o", "", "Output file path (default: stdout)")
	burpExportCmd.Flags().StringVar(&exportFormat, "format", "json", "Export format (json, csv, sarif)")
	rootCmd.AddCommand(burpExportCmd)
}
