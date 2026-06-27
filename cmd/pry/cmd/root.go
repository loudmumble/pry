// Package cmd implements the pry CLI using Cobra.
package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/loudmumble/pry/internal/config"
	"github.com/loudmumble/pry/internal/darkwarden"
	"github.com/spf13/cobra"
)

var (
	dwURL       string
	dwToken     string
	dwCA        string
	marshaldURL string
	dataDir     string
)

var rootCmd = &cobra.Command{
	Use:     "pry",
	Short:   "pry — Web Testing Proxy with Intercept, Repeat, and Analysis",
	Long:    "pry is a CLI-based web testing proxy with HTTP/HTTPS interception, request repeating, intruder attacks, Burp Suite integration, DOM manipulation, and OOB testing via Interactsh.",
	Version: config.Version,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		if dwURL != "" {
			svidDir := dataDir + "/svid"
			var svid *darkwarden.SVID
			var err error
			svid, err = darkwarden.Load(svidDir)
			if err != nil {
				if dwToken == "" {
					return nil
				}
				trustCA := []byte(dwCA)
				if len(trustCA) == 0 {
					caPath := dataDir + "/ca.pem"
					if trustCA, err = os.ReadFile(caPath); err != nil {
						return fmt.Errorf("darkwarden: no CA: %w", err)
					}
				}
				svid, err = darkwarden.Enroll(ctx, dwURL, dwToken, trustCA)
				if err != nil {
					return fmt.Errorf("darkwarden enroll: %w", err)
				}
				svid.Save(svidDir)
			}
			go func() {
				darkwarden.AutoRenew(ctx, dwURL, svidDir, svid, 30*1000000000, nil)
			}()
		}
		return nil
	},
}

func init() {
	rootCmd.SetOut(os.Stdout)
	rootCmd.SetErr(os.Stderr)
	rootCmd.PersistentFlags().StringVar(&dwURL, "dw-url", "", "Darkwarden authority URL")
	rootCmd.PersistentFlags().StringVar(&dwToken, "dw-token", "", "Darkwarden join token")
	rootCmd.PersistentFlags().StringVar(&dwCA, "dw-ca", "", "Darkwarden CA PEM")
	rootCmd.PersistentFlags().StringVar(&marshaldURL, "marshald-url", "", "Marshald URL")
	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", os.Getenv("PRY_DATA_DIR"), "Data directory")
	if dataDir == "" {
		dataDir = "~/.pry"
	}
}

// Execute runs the root command.
func Execute() error {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return err
	}
	return nil
}
