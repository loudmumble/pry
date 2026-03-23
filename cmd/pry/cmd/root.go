// Package cmd implements the pry CLI using Cobra.
package cmd

import (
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
}

func init() {
	rootCmd.SetOut(os.Stdout)
	rootCmd.SetErr(os.Stderr)
}

// Execute runs the root command.
func Execute() error {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return err
	}
	return nil
}
