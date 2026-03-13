package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/loudmumble/proteus/internal/report"
	"github.com/loudmumble/proteus/internal/tracker"
	"github.com/spf13/cobra"
)

var reportFlags struct {
	dbPath   string
	title    string
	author   string
	target   string
	desc     string
	output   string
	format   string
	status   string
	severity string
}

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate vulnerability scan reports",
	Long: `Generate professional vulnerability scan reports in HTML, JSON, or CSV format
from tracked issues.`,
}

var reportGenerateCmd = &cobra.Command{
	Use:   "generate",
	Short: "Generate a vulnerability report",
	Example: `  proteus report generate --title "Security Assessment" --author "Proteus" --output report.html
  proteus report generate --format json --output report.json
  proteus report generate --format csv --output findings.csv
  proteus report generate --title "Q1 Pentest" --target example.com --output report.html`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if reportFlags.output == "" {
			return fmt.Errorf("--output is required")
		}

		tr, err := tracker.OpenTracker(reportFlags.dbPath)
		if err != nil {
			return fmt.Errorf("open tracker: %w", err)
		}
		defer tr.Close()

		// Build filter from flags
		filter := tracker.IssueFilter{}
		if reportFlags.status != "" {
			filter.Status = tracker.IssueStatus(reportFlags.status)
		}
		if reportFlags.severity != "" {
			filter.Severity = reportFlags.severity
		}

		issues, err := tr.ListIssues(filter, 10000, 0)
		if err != nil {
			return fmt.Errorf("load issues: %w", err)
		}

		format := reportFlags.format
		if format == "" {
			// Detect from output extension
			ext := filepath.Ext(reportFlags.output)
			switch ext {
			case ".json":
				format = "json"
			case ".csv":
				format = "csv"
			default:
				format = "html"
			}
		}

		var output []byte

		switch format {
		case "html":
			stats := report.ComputeStats(issues)
			data := report.ReportData{
				Config: report.ReportConfig{
					Title:           reportFlags.title,
					Author:          reportFlags.author,
					Target:          reportFlags.target,
					Description:     reportFlags.desc,
					IncludeEvidence: true,
				},
				Issues:     issues,
				ScanDate:   time.Now().UTC(),
				Statistics: stats,
			}
			if data.Config.Title == "" {
				data.Config.Title = "Proteus Security Assessment Report"
			}

			output, err = report.GenerateHTML(data)
			if err != nil {
				return fmt.Errorf("generate HTML: %w", err)
			}

		case "json":
			stats := report.ComputeStats(issues)
			data := report.ReportData{
				Config: report.ReportConfig{
					Title:  reportFlags.title,
					Author: reportFlags.author,
					Target: reportFlags.target,
				},
				Issues:     issues,
				ScanDate:   time.Now().UTC(),
				Statistics: stats,
			}
			if data.Config.Title == "" {
				data.Config.Title = "Proteus Security Assessment Report"
			}

			output, err = report.GenerateJSON(data)
			if err != nil {
				return fmt.Errorf("generate JSON: %w", err)
			}

		case "csv":
			output, err = report.GenerateCSV(issues)
			if err != nil {
				return fmt.Errorf("generate CSV: %w", err)
			}

		default:
			return fmt.Errorf("unsupported format: %s (use html, json, or csv)", format)
		}

		if err := os.WriteFile(reportFlags.output, output, 0644); err != nil {
			return fmt.Errorf("write output: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Generated %s report with %d issues → %s\n",
			format, len(issues), reportFlags.output)
		return nil
	},
}

func init() {
	defaultDB := defaultTrackerDB()

	reportGenerateCmd.Flags().StringVar(&reportFlags.dbPath, "db", defaultDB, "Tracker database path")
	reportGenerateCmd.Flags().StringVar(&reportFlags.title, "title", "", "Report title")
	reportGenerateCmd.Flags().StringVar(&reportFlags.author, "author", "", "Report author")
	reportGenerateCmd.Flags().StringVar(&reportFlags.target, "target", "", "Target URL or domain")
	reportGenerateCmd.Flags().StringVar(&reportFlags.desc, "description", "", "Report description")
	reportGenerateCmd.Flags().StringVarP(&reportFlags.output, "output", "o", "", "Output file path")
	reportGenerateCmd.Flags().StringVar(&reportFlags.format, "format", "", "Output format: html, json, csv (auto-detected from extension)")
	reportGenerateCmd.Flags().StringVar(&reportFlags.status, "status", "", "Filter issues by status")
	reportGenerateCmd.Flags().StringVar(&reportFlags.severity, "severity", "", "Filter issues by severity")

	reportCmd.AddCommand(reportGenerateCmd)
	rootCmd.AddCommand(reportCmd)
}
