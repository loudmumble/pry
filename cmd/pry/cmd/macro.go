package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/macro"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/spf13/cobra"
)

var macroFile string
var macroName string
var macroOutput string
var macroJSON bool
var macroVerbose bool
var macroDir string
var macroHost string
var macroLimit int
var macroHistory string

// defaultMacroDir returns the macro store directory (~/.pry/macros).
func defaultMacroDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "macros"
	}
	return filepath.Join(home, ".pry", "macros")
}

// sanitizeMacroFilename converts a macro name into a safe file name.
func sanitizeMacroFilename(name string) string {
	if name == "" {
		name = "macro"
	}
	repl := func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}
	return strings.Map(repl, name)
}

var macroCmd = &cobra.Command{
	Use:   "macro",
	Short: "Session handling macros — record and replay HTTP sequences",
	Long: `Session handling macros for maintaining authentication during scanning.
Record login flows, CSRF token acquisition, and other multi-step sequences,
then replay them automatically to keep sessions alive.

This is the Pry equivalent of Burp Suite Pro's Session Handling Rules.`,
}

var macroRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Execute a saved macro",
	Long:  "Load a macro from a JSON file and execute all steps in sequence, displaying extraction values and validation results.",
	Example: `  # Run a login macro
  pry macro run --file login.json

  # Run with verbose output showing full request/response
  pry macro run --file login.json --verbose

  # Run with JSON output for scripting
  pry macro run --file login.json --json`,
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
			if err := printMacroJSON(out, result); err != nil {
				return err
			}
			if !result.Success {
				return fmt.Errorf("macro failed: %s", result.Error)
			}
			return nil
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

		if !result.Success {
			// Exit non-zero so scripts and CI notice the failure.
			return fmt.Errorf("macro failed: %s", result.Error)
		}
		return nil
	},
}

var macroValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate a macro JSON file",
	Long:  "Check a macro file for configuration errors without executing it.",
	Example: `  pry macro validate --file login.json
  pry macro validate --file login.json --json`,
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
  pry macro create --name "Login Flow" --output login.json

  # Create with default name
  pry macro create --output session.json`,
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

var macroListCmd = &cobra.Command{
	Use:   "list",
	Short: "List saved macros in the macro store",
	Long:  "List all macros (*.json) in the macro store directory, showing name, ID, and step count.",
	Example: `  pry macro list
  pry macro list --dir ./my-macros
  pry macro list --json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		dir := macroDir
		if dir == "" {
			dir = defaultMacroDir()
		}

		out := cmd.OutOrStdout()
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				if macroJSON {
					return printMacroJSON(out, []any{})
				}
				fmt.Fprintf(out, "No macros found (store %s does not exist yet).\n", dir)
				return nil
			}
			return fmt.Errorf("read macro store: %w", err)
		}

		type macroInfo struct {
			File        string `json:"file"`
			ID          string `json:"id"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Steps       int    `json:"steps"`
		}
		var macros []macroInfo
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			m, err := macro.LoadMacro(path)
			if err != nil {
				continue // skip files that are not valid macros
			}
			macros = append(macros, macroInfo{
				File: path, ID: m.ID, Name: m.Name, Description: m.Description, Steps: len(m.Steps),
			})
		}
		sort.Slice(macros, func(i, j int) bool { return macros[i].Name < macros[j].Name })

		if macroJSON {
			return printMacroJSON(out, macros)
		}

		if len(macros) == 0 {
			fmt.Fprintf(out, "No macros found in %s\n", dir)
			return nil
		}

		fmt.Fprintf(out, "Macros in %s:\n\n", dir)
		fmt.Fprintf(out, "%-28s %-18s %-6s %s\n", "NAME", "ID", "STEPS", "FILE")
		fmt.Fprintf(out, "%s\n", strings.Repeat("─", 100))
		for _, m := range macros {
			name := m.Name
			if len(name) > 27 {
				name = name[:24] + "..."
			}
			fmt.Fprintf(out, "%-28s %-18s %-6d %s\n", name, m.ID, m.Steps, filepath.Base(m.File))
		}
		fmt.Fprintf(out, "\n%d macro(s)\n", len(macros))
		return nil
	},
}

var macroRecordCmd = &cobra.Command{
	Use:   "record",
	Short: "Record a macro from captured proxy history",
	Long: `Build a replayable macro from requests already captured in proxy history.
Requests are converted into ordered macro steps (method, URL, headers, body) and
saved to the macro store, ready to edit (add extractions/validations) and replay
with 'pry macro run'.`,
	Example: `  # Record the last 20 requests to example.com into a macro
  pry macro record --name "Login Flow" --host example.com

  # Limit to 5 steps and write to a specific file
  pry macro record --name session --host app.local --limit 5 --output session.json`,
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		var db *proxy.HistoryDB
		var err error
		if macroHistory != "" {
			db, err = proxy.OpenHistoryDBAt(macroHistory)
		} else {
			db, err = proxy.OpenHistoryDB()
		}
		if err != nil {
			return fmt.Errorf("open history: %w", err)
		}
		defer db.Close()

		limit := macroLimit
		if limit <= 0 {
			limit = 20
		}
		entries, err := db.FilterEntries(proxy.HistoryFilter{
			Host:  macroHost,
			Limit: limit,
		})
		if err != nil {
			return fmt.Errorf("read history: %w", err)
		}
		if len(entries) == 0 {
			return fmt.Errorf("no history entries found (host filter: %q) — proxy some traffic first", macroHost)
		}

		// History returns newest-first; replay order is chronological (oldest-first).
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Timestamp.Before(entries[j].Timestamp)
		})

		name := macroName
		if name == "" {
			if macroHost != "" {
				name = macroHost + " flow"
			} else {
				name = "Recorded macro"
			}
		}

		m := macro.NewMacro(name)
		m.Description = fmt.Sprintf("Recorded from proxy history (%d request(s)). Add extractions/validations as needed.", len(entries))
		for _, e := range entries {
			headers := make(map[string]string)
			for k, v := range e.RequestHeaders {
				// Content-Length is recomputed on replay; Host is derived from the URL.
				if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
					continue
				}
				headers[k] = strings.Join(v, ", ")
			}
			m.AddStep(macro.MacroStep{
				Method:  e.Method,
				URL:     e.URL,
				Headers: headers,
				Body:    string(e.RequestBody),
				Timeout: 30 * time.Second,
			})
		}

		outPath := macroOutput
		if outPath == "" {
			dir := macroDir
			if dir == "" {
				dir = defaultMacroDir()
			}
			if err := os.MkdirAll(dir, 0700); err != nil {
				return fmt.Errorf("create macro store: %w", err)
			}
			outPath = filepath.Join(dir, sanitizeMacroFilename(name)+".json")
		}

		if err := macro.SaveMacro(m, outPath); err != nil {
			return fmt.Errorf("save macro: %w", err)
		}

		if macroJSON {
			return printMacroJSON(out, map[string]any{
				"file": outPath, "id": m.ID, "name": m.Name, "steps": len(m.Steps),
			})
		}
		fmt.Fprintf(out, "Recorded macro: %s\n", outPath)
		fmt.Fprintf(out, "  ID: %s\n", m.ID)
		fmt.Fprintf(out, "  Name: %s\n", m.Name)
		fmt.Fprintf(out, "  Steps: %d\n", len(m.Steps))
		fmt.Fprintln(out, "\nEdit the file to add extractions/validations, then replay with 'pry macro run --file "+outPath+"'.")
		return nil
	},
}

func printMacroJSON(w io.Writer, v interface{}) error {
	data, err := marshalJSON(v)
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

	// macro list
	macroListCmd.Flags().StringVar(&macroDir, "dir", "", "Macro store directory (default: ~/.pry/macros)")
	macroListCmd.Flags().BoolVar(&macroJSON, "json", false, "Output results as JSON")

	// macro record
	macroRecordCmd.Flags().StringVar(&macroName, "name", "", "Macro name")
	macroRecordCmd.Flags().StringVar(&macroHost, "host", "", "Only record requests to this host")
	macroRecordCmd.Flags().IntVar(&macroLimit, "limit", 20, "Maximum number of requests to record")
	macroRecordCmd.Flags().StringVar(&macroHistory, "history", "", "History database path (default: ~/.pry/history.db)")
	macroRecordCmd.Flags().StringVar(&macroOutput, "output", "", "Output file path (default: macro store)")
	macroRecordCmd.Flags().StringVar(&macroDir, "dir", "", "Macro store directory (default: ~/.pry/macros)")
	macroRecordCmd.Flags().BoolVar(&macroJSON, "json", false, "Output results as JSON")

	macroCmd.AddCommand(macroRunCmd)
	macroCmd.AddCommand(macroValidateCmd)
	macroCmd.AddCommand(macroCreateCmd)
	macroCmd.AddCommand(macroListCmd)
	macroCmd.AddCommand(macroRecordCmd)

	rootCmd.AddCommand(macroCmd)
}
