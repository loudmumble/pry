package cmd

import (
	"fmt"
	"os"

	"github.com/loudmumble/pry/internal/project"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/spf13/cobra"
)

var projectFlags struct {
	name   string
	path   string
	output string
	limit  int
	format string
}

var projectCmd = &cobra.Command{
	Use:   "project",
	Short: "Manage .pry project files",
	Long: `Create, open, and inspect .pry project files.
Project files persist all proxy state (history, findings, scope, match/replace rules)
into a single portable SQLite database.`,
}

var projectCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new .pry project file",
	Example: `  pry project create --name "Bug Bounty - Example.com" --path example.pry
  pry project create --name "Pentest Q1" --path ~/projects/pentest.pry`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if projectFlags.path == "" {
			return fmt.Errorf("--path is required")
		}
		if projectFlags.name == "" {
			return fmt.Errorf("--name is required")
		}

		pf, err := project.CreateProject(projectFlags.path, projectFlags.name)
		if err != nil {
			return fmt.Errorf("create project: %w", err)
		}
		defer pf.Close()

		info := pf.GetInfo()
		fmt.Fprintf(cmd.OutOrStdout(), "Created project %q at %s\n", info.Name, info.Path)
		return nil
	},
}

var projectInfoCmd = &cobra.Command{
	Use:   "info",
	Short: "Show project file summary",
	Example: `  pry project info --path example.pry
  pry project info --path example.pry -f json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if projectFlags.path == "" {
			return fmt.Errorf("--path is required")
		}

		pf, err := project.OpenProject(projectFlags.path)
		if err != nil {
			return fmt.Errorf("open project: %w", err)
		}
		defer pf.Close()

		info := pf.GetInfo()

		if projectFlags.format == "json" {
			data, _ := marshalJSON(info)
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
			return nil
		}

		w := cmd.OutOrStdout()
		fmt.Fprintf(w, "Project:  %s\n", info.Name)
		fmt.Fprintf(w, "Path:     %s\n", info.Path)
		fmt.Fprintf(w, "Created:  %s\n", info.Created.Format("2006-01-02 15:04:05"))
		fmt.Fprintf(w, "Modified: %s\n", info.Modified.Format("2006-01-02 15:04:05"))
		fmt.Fprintf(w, "History:  %d entries\n", info.HistoryCount)
		fmt.Fprintf(w, "Findings: %d\n", info.FindingCount)
		fmt.Fprintf(w, "Scope:    %d patterns\n", info.ScopeCount)
		fmt.Fprintf(w, "Rules:    %d match/replace rules\n", info.RuleCount)
		return nil
	},
}

var projectExportHistoryCmd = &cobra.Command{
	Use:   "export-history",
	Short: "Export project history to JSON",
	Example: `  pry project export-history --path example.pry --output history.json
  pry project export-history --path example.pry --limit 100`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if projectFlags.path == "" {
			return fmt.Errorf("--path is required")
		}

		pf, err := project.OpenProject(projectFlags.path)
		if err != nil {
			return fmt.Errorf("open project: %w", err)
		}
		defer pf.Close()

		limit := projectFlags.limit
		if limit <= 0 {
			limit = 10000
		}

		entries, err := pf.LoadHistory(limit, 0)
		if err != nil {
			return fmt.Errorf("load history: %w", err)
		}

		if entries == nil {
			entries = []*proxy.RequestEntry{} // print [] rather than null
		}
		data, err := marshalJSON(entries)
		if err != nil {
			return fmt.Errorf("marshal history: %w", err)
		}

		if projectFlags.output != "" {
			if err := os.WriteFile(projectFlags.output, data, 0644); err != nil {
				return fmt.Errorf("write output file: %w", err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Exported %d entries to %s\n", len(entries), projectFlags.output)
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), string(data))
		}
		return nil
	},
}

func init() {
	// project create
	projectCreateCmd.Flags().StringVar(&projectFlags.name, "name", "", "Project name")
	projectCreateCmd.Flags().StringVar(&projectFlags.path, "path", "", "Path for the .pry project file")

	// project info
	projectInfoCmd.Flags().StringVar(&projectFlags.path, "path", "", "Path to .pry project file")
	projectInfoCmd.Flags().StringVarP(&projectFlags.format, "format", "f", "table", "Output format: table, json")

	// project export-history
	projectExportHistoryCmd.Flags().StringVar(&projectFlags.path, "path", "", "Path to .pry project file")
	projectExportHistoryCmd.Flags().StringVarP(&projectFlags.output, "output", "o", "", "Output file path (stdout if empty)")
	projectExportHistoryCmd.Flags().IntVarP(&projectFlags.limit, "limit", "n", 0, "Max entries to export (0 = all)")

	projectCmd.AddCommand(projectCreateCmd)
	projectCmd.AddCommand(projectInfoCmd)
	projectCmd.AddCommand(projectExportHistoryCmd)
	rootCmd.AddCommand(projectCmd)
}
