package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"

	"github.com/loudmumble/pry/internal/automation"
	"github.com/spf13/cobra"
)

var automationFlags struct {
	jsonOut bool
}

var automationCmd = &cobra.Command{
	Use:   "automation",
	Short: "Run declarative YAML automation plans (crawl -> scan -> report)",
	Long: `Declarative automation framework: define a plan in YAML and run it headlessly.

Example plan:

  name: nightly
  vars:
    target: https://example.com
  jobs:
    - type: crawl
      with: { max_depth: 2, max_pages: 100 }
    - type: scan
      with: { profile: balanced }
    - type: report
      with: { format: html, path: ./report.html }`,
}

var automationValidateCmd = &cobra.Command{
	Use:   "validate <plan.yaml>",
	Short: "Parse and validate a plan without running it",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		plan, err := automation.ParsePlan(data)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "OK: plan %q with %d job(s)\n", plan.Name, len(plan.Jobs))
		return nil
	},
}

var automationRunCmd = &cobra.Command{
	Use:   "run <plan.yaml>",
	Short: "Execute an automation plan",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		plan, err := automation.ParsePlan(data)
		if err != nil {
			return err
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()

		res, runErr := plan.Run(ctx)
		if automationFlags.jsonOut {
			out, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Plan %q — %d job(s), %d findings in %s\n", res.Plan, len(res.Jobs), len(res.Findings), res.Duration.Round(1e6))
			for _, jr := range res.Jobs {
				status := "ok"
				detail := jr.Summary
				if !jr.OK {
					status = "FAIL"
					detail = jr.Error
				}
				fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %-8s %s — %s\n", status, jr.Type, jr.Name, detail)
			}
		}
		return runErr
	},
}

func init() {
	automationRunCmd.Flags().BoolVar(&automationFlags.jsonOut, "json", false, "emit the full run result as JSON")
	automationCmd.AddCommand(automationValidateCmd)
	automationCmd.AddCommand(automationRunCmd)
	rootCmd.AddCommand(automationCmd)
}
