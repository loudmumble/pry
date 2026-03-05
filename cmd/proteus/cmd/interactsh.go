package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/loudmumble/proteus/internal/interactsh"
	"github.com/spf13/cobra"
)

var (
	interactshServer   string
	interactshPoll     bool
	interactshInterval int
)

var interactshCmd = &cobra.Command{
	Use:   "interactsh",
	Short: "Generate Interactsh OOB testing payloads",
	Long: `Register with an Interactsh server and generate out-of-band (OOB) testing payloads
for DNS, HTTP, SMTP, and LDAP. Use --poll to continuously monitor for incoming interactions.`,
	Example: `  # Generate OOB payloads
  proteus interactsh

  # Generate payloads and poll for interactions
  proteus interactsh --poll

  # Use a custom server with 10s poll interval
  proteus interactsh --server interact.sh --poll --interval 10`,
	RunE: func(cmd *cobra.Command, args []string) error {
		client := interactsh.New(interactshServer)

		if err := client.Register(); err != nil {
			return fmt.Errorf("failed to register with interactsh: %w", err)
		}

		payloads := client.GenerateAllPayloads()

		output, _ := json.MarshalIndent(map[string]interface{}{
			"server":         client.ServerURL(),
			"registered":     client.Registered(),
			"correlation_id": client.CorrelationID(),
			"payloads":       payloads,
		}, "", "  ")

		fmt.Fprintln(cmd.OutOrStdout(), string(output))

		if !interactshPoll {
			return nil
		}

		fmt.Fprintf(cmd.ErrOrStderr(), "\nPolling for interactions every %ds... (Ctrl+C to stop)\n", interactshInterval)

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

		ticker := time.NewTicker(time.Duration(interactshInterval) * time.Second)
		defer ticker.Stop()
		defer client.Deregister()

		for {
			select {
			case <-sigCh:
				fmt.Fprintln(cmd.ErrOrStderr(), "\nStopping poll...")
				return nil
			case <-ticker.C:
				interactions, err := client.Poll()
				if err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "Poll error: %v\n", err)
					continue
				}
				if len(interactions) == 0 {
					continue
				}
				for _, interaction := range interactions {
					data, _ := json.MarshalIndent(map[string]interface{}{
						"protocol":       interaction.Protocol,
						"full_id":        interaction.FullID,
						"unique_id":      interaction.UniqueID,
						"remote_address": interaction.RemoteAddress,
						"timestamp":      interaction.Timestamp,
						"raw_request":    interaction.RawRequest,
					}, "", "  ")
					fmt.Fprintf(cmd.OutOrStdout(), "[INTERACTION] %s\n", string(data))
				}
			}
		}
	},
}

func init() {
	interactshCmd.Flags().StringVar(&interactshServer, "server", "oast.pro", "Interactsh server URL")
	interactshCmd.Flags().BoolVar(&interactshPoll, "poll", false, "Continuously poll for OOB interactions")
	interactshCmd.Flags().IntVar(&interactshInterval, "interval", 5, "Poll interval in seconds (used with --poll)")
	rootCmd.AddCommand(interactshCmd)
}
