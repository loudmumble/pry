package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/recon"
	"github.com/spf13/cobra"
)

var reconFlags struct {
	subdomains  bool
	techDetect  bool
	concurrency int
	timeout     int
	jsonOutput  bool
}

var reconCmd = &cobra.Command{
	Use:   "recon <domain>",
	Short: "Reconnaissance — subdomain enumeration, live host probing, tech fingerprinting",
	Long: `Run pre-scan reconnaissance on a target domain.

Discovers subdomains (via subfinder if installed), probes for live hosts,
and fingerprints technologies. Results feed directly into the scan pipeline.`,
	Example: `  # Basic recon
  pry recon example.com

  # With subdomain enumeration (requires subfinder)
  pry recon example.com --subdomains

  # JSON output for pipeline integration
  pry recon example.com --subdomains --tech --json`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]

		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		defer cancel()

		fmt.Fprintf(os.Stderr, "Recon: %s\n", domain)

		result, err := recon.Run(ctx, recon.Config{
			Domain:        domain,
			SubdomainEnum: reconFlags.subdomains,
			TechDetect:    reconFlags.techDetect,
			Concurrency:   reconFlags.concurrency,
			Timeout:       time.Duration(reconFlags.timeout) * time.Second,
		})
		if err != nil {
			return err
		}
		for _, w := range result.Warnings {
			fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
		}

		if reconFlags.jsonOutput {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			return enc.Encode(result)
		}

		// Human-readable output
		fmt.Fprintf(os.Stderr, "\nSubdomains: %d\n", len(result.Subdomains))
		for _, sub := range result.Subdomains {
			fmt.Printf("  %s\n", sub)
		}

		fmt.Fprintf(os.Stderr, "\nLive Hosts: %d\n", len(result.LiveHosts))
		for _, host := range result.LiveHosts {
			techs := ""
			if len(host.Tech) > 0 {
				techs = " [" + strings.Join(host.Tech, ", ") + "]"
			}
			if host.Server != "" {
				techs += " (server: " + host.Server + ")"
			}
			title := ""
			if host.Title != "" {
				title = " — " + host.Title
			}
			fmt.Printf("  [%d] %s%s%s\n", host.StatusCode, host.URL, title, techs)
		}

		fmt.Fprintf(os.Stderr, "\nDuration: %s\n", result.Duration.Round(time.Millisecond))
		return nil
	},
}

func init() {
	reconCmd.Flags().BoolVar(&reconFlags.subdomains, "subdomains", false, "Enumerate subdomains (requires subfinder on PATH)")
	reconCmd.Flags().BoolVar(&reconFlags.techDetect, "tech", true, "Detect technologies")
	reconCmd.Flags().IntVar(&reconFlags.concurrency, "concurrency", 10, "Concurrent probes")
	reconCmd.Flags().IntVar(&reconFlags.timeout, "timeout", 10, "Per-request timeout in seconds")
	reconCmd.Flags().BoolVar(&reconFlags.jsonOutput, "json", false, "JSON output")
	rootCmd.AddCommand(reconCmd)
}
