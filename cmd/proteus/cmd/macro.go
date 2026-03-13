package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	"github.com/loudmumble/proteus/internal/macro"
	"github.com/spf13/cobra"
)

var macroFile string
var macroName string
var macroOutput string
var macroJSON bool
var macroVerbose bool

var macroCmd = &cobra.Command{
	Use:   "macro",
	Short: "Session handling macros — record and replay HTTP sequences",
	Long: `Session handling macros for maintaining authentication during scanning.
Record login flows, CSRF token acquisition, and other multi-step sequences,
then replay them automatically to keep sessions alive.

This is the Proteus equivalent of Burp Suite Pro's Session Handling Rules.`,
}

var macroRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Execute a saved macro",
	Long:  "Load a macro from a JSON file and execute all steps in sequence, displaying extraction values and validation results.",
	Example: `  # Run a login macro
  proteus macro run --file login.json

  # Run with verbose output showing full request/response
  proteus macro run --file login.json --verbose

  # Run with JSON output for scripting
  proteus macro run --file login.json --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if macroFile == "" {
			return fmt.Errorf("--file is required")
		}

		m, err := macro.LoadMacro(macroFile)
		if err != nil {
			return fmt.Errorf("failed to load macro: %w", err)
		}

		jar, _ := cookiejar.New(nil)
		client := &http.Client{
			Jar:     jar,
			Timeout: 30 * time.Second,
		}

		out := cmd.OutOrStdout()
		if !macroJSON {
			fmt.Fprintf(out, "Executing macro: %s (%s)\n", m.Name, m.ID)
			if m.Description != "" {
				fmt.Fprintf(out, "Description: %s\n", m.Description)
			}
			fmt.Fprintf(out, "Steps: %d\n\n", len(m.Steps))
		}

		result, err := m.Execute(client)
		if err != nil {
			return fmt.Errorf("macro execution error: %w", err)
		}

		if macroJSON {
			return printMacroJSON(out, result)
		}

		for _, sr := range result.StepResults {
			step := m.Steps[sr.StepIndex]
			fmt.Fprintf(out, "--- Step %d: %s %s ---\n", sr.StepIndex, step.Method, step.URL)

			if sr.Error != "" {
				fmt.Fprintf(out, "  ERROR: %s\n", sr.Error)
				continue
			}

			fmt.Fprintf(out, "  Status: %d\n", sr.StatusCode)
			fmt.Fprintf(out, "  Duration: %dms\n", sr.DurationMs)

			if macroVerbose {
				fmt.Fprintf(out, "  Headers:\n")
				for k, v := range sr.Headers {
					fmt.Fprintf(out, "    %s: %s\n", k, strings.Join(v, ", "))
				}
				fmt.Fprintf(out, "  Body (%d bytes):\n", len(sr.Body))
				body := sr.Body
				if len(body) > 2000 {
					body = body[:2000] + "... (truncated)"
				}
				fmt.Fprintf(out, "    %s\n", body)
			}

			if len(sr.Extractions) > 0 {
				fmt.Fprintf(out, "  Extractions:\n")
				for k, v := range sr.Extractions {
					display := v
					if len(display) > 100 {
						display = display[:100] + "..."
					}
					fmt.Fprintf(out, "    %s = %s\n", k, display)
				}
			}

			if len(sr.Validations) > 0 {
				fmt.Fprintf(out, "  Validations:\n")
				for _, vr := range sr.Validations {
					status := "PASS"
					if !vr.Passed {
						status = "FAIL"
					}
					fmt.Fprintf(out, "    [%s] %s %q", status, vr.Validation.Source, vr.Validation.Pattern)
					if vr.Validation.Negate {
						fmt.Fprintf(out, " (negated)")
					}
					if vr.Validation.IsRegex {
						fmt.Fprintf(out, " (regex)")
					}
					fmt.Fprintln(out)
				}
			}
			fmt.Fprintln(out)
		}

		if result.Success {
			fmt.Fprintf(out, "Result: SUCCESS\n")
		} else {
			fmt.Fprintf(out, "Result: FAILED — %s\n", result.Error)
		}

		if len(result.Variables) > 0 {
			fmt.Fprintf(out, "\nExtracted Variables:\n")
			for k, v := range result.Variables {
				display := v
				if len(display) > 100 {
					display = display[:100] + "..."
				}
				fmt.Fprintf(out, "  %s = %s\n", k, display)
			}
		}

		return nil
	},
}

var macroValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate a macro JSON file",
	Long:  "Check a macro file for configuration errors without executing it.",
	Example: `  proteus macro validate --file login.json
  proteus macro validate --file login.json --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if macroFile == "" {
			return fmt.Errorf("--file is required")
		}

		m, err := macro.LoadMacro(macroFile)
		if err != nil {
			return fmt.Errorf("failed to load macro: %w", err)
		}

		errs := macro.ValidateMacro(m)
		out := cmd.OutOrStdout()

		if macroJSON {
			return printMacroJSON(out, map[string]interface{}{
				"file":   macroFile,
				"valid":  len(errs) == 0,
				"errors": errs,
				"macro": map[string]interface{}{
					"id":    m.ID,
					"name":  m.Name,
					"steps": len(m.Steps),
				},
			})
		}

		fmt.Fprintf(out, "Macro: %s (%s)\n", m.Name, m.ID)
		fmt.Fprintf(out, "Steps: %d\n", len(m.Steps))

		if len(errs) == 0 {
			fmt.Fprintln(out, "Status: VALID")
			return nil
		}

		fmt.Fprintf(out, "Status: INVALID (%d errors)\n", len(errs))
		for _, e := range errs {
			fmt.Fprintf(out, "  - %s\n", e)
		}
		return fmt.Errorf("macro validation failed with %d errors", len(errs))
	},
}

var macroCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a macro template",
	Long:  "Generate a starter macro JSON file with example steps, extractions, and validations.",
	Example: `  # Create a login macro template
  proteus macro create --name "Login Flow" --output login.json

  # Create with default name
  proteus macro create --output session.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if macroOutput == "" {
			return fmt.Errorf("--output is required")
		}

		name := macroName
		if name == "" {
			name = "New Macro"
		}

		m := macro.NewMacro(name)
		m.Description = "Auto-generated macro template. Edit steps to match your target application."
		m.AddStep(macro.MacroStep{
			Method: "POST",
			URL:    "https://example.com/login",
			Headers: map[string]string{
				"Content-Type": "application/x-www-form-urlencoded",
			},
			Body: "username=admin&password=changeme",
			Extractions: []macro.Extraction{
				{
					Name:    "csrf_token",
					Source:  "body",
					Pattern: `name="csrf_token" value="([^"]+)"`,
					Group:   1,
				},
				{
					Name:    "session_cookie",
					Source:  "cookie",
					Pattern: "session_id",
				},
			},
			Validations: []macro.Validation{
				{
					Source:  "status",
					Pattern: "200",
				},
				{
					Source:  "body",
					Pattern: "error",
					Negate:  true,
				},
			},
			Timeout: 10 * time.Second,
		})
		m.AddStep(macro.MacroStep{
			Method: "GET",
			URL:    "https://example.com/dashboard",
			Headers: map[string]string{
				"X-CSRF-Token": "{{csrf_token}}",
			},
			Validations: []macro.Validation{
				{
					Source:  "status",
					Pattern: "200",
				},
				{
					Source:  "body",
					Pattern: "Welcome",
				},
			},
			Timeout: 10 * time.Second,
		})

		if err := macro.SaveMacro(m, macroOutput); err != nil {
			return fmt.Errorf("failed to save macro: %w", err)
		}

		out := cmd.OutOrStdout()
		if macroJSON {
			return printMacroJSON(out, map[string]interface{}{
				"file":    macroOutput,
				"id":      m.ID,
				"name":    m.Name,
				"steps":   len(m.Steps),
				"created": true,
			})
		}

		fmt.Fprintf(out, "Created macro template: %s\n", macroOutput)
		fmt.Fprintf(out, "  ID: %s\n", m.ID)
		fmt.Fprintf(out, "  Name: %s\n", m.Name)
		fmt.Fprintf(out, "  Steps: %d\n", len(m.Steps))
		fmt.Fprintln(out, "\nEdit the file to customize for your target application.")
		return nil
	},
}

func printMacroJSON(w io.Writer, v interface{}) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Fprintln(w, string(data))
	return nil
}

func init() {
	macroRunCmd.Flags().StringVar(&macroFile, "file", "", "Path to macro JSON file")
	macroRunCmd.Flags().BoolVar(&macroJSON, "json", false, "Output results as JSON")
	macroRunCmd.Flags().BoolVar(&macroVerbose, "verbose", false, "Show full request/response details")

	macroValidateCmd.Flags().StringVar(&macroFile, "file", "", "Path to macro JSON file")
	macroValidateCmd.Flags().BoolVar(&macroJSON, "json", false, "Output results as JSON")

	macroCreateCmd.Flags().StringVar(&macroName, "name", "", "Macro name")
	macroCreateCmd.Flags().StringVar(&macroOutput, "output", "", "Output file path")
	macroCreateCmd.Flags().BoolVar(&macroJSON, "json", false, "Output results as JSON")

	macroCmd.AddCommand(macroRunCmd)
	macroCmd.AddCommand(macroValidateCmd)
	macroCmd.AddCommand(macroCreateCmd)

	rootCmd.AddCommand(macroCmd)
}
