// Package cmd implements the pry CLI using Cobra.
package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/loudmumble/pry/internal/config"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:     "pry",
	Short:   "pry — Web Testing Proxy with Intercept, Repeat, and Analysis",
	Long:    "pry is a CLI-based web testing proxy with HTTP/HTTPS interception, request repeating, intruder attacks, Burp Suite integration, DOM manipulation, and OOB testing via Interactsh.",
	Version: config.Version,
	// A failed command prints its error once; the usage text is only for
	// mistakes in how the command was typed (see SetFlagErrorFunc below).
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	rootCmd.SetOut(os.Stdout)
	rootCmd.SetErr(os.Stderr)
	rootCmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		return fmt.Errorf("%w\nRun '%s --help' for usage.", err, c.CommandPath())
	})
}

// Execute runs the root command.
func Execute() error {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return err
	}
	return nil
}

// marshalJSON indents v like json.MarshalIndent but leaves <, > and & as
// they are, so decoded payloads, HTML and URLs stay readable.
func marshalJSON(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
