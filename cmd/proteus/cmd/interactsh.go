package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/loudmumble/proteus/internal/interactsh"
	"github.com/spf13/cobra"
)

var interactshServer string

var interactshCmd = &cobra.Command{
	Use:   "interactsh",
	Short: "Generate Interactsh OOB testing payloads",
	Long:  "Register with an Interactsh server and generate out-of-band (OOB) testing payloads for DNS, HTTP, SMTP, and LDAP.",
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
		return nil
	},
}

func init() {
	interactshCmd.Flags().StringVar(&interactshServer, "server", "oast.pro", "Interactsh server URL")
	rootCmd.AddCommand(interactshCmd)
}
