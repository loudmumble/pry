package cmd

import (
	"github.com/loudmumble/proteus/internal/mcp"
	"github.com/spf13/cobra"
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Start the MCP stdio server for AI agent integration",
	Long: "Start a Model Context Protocol (MCP) server on stdin/stdout. " +
		"This exposes Proteus tools to AI agents via the JSON-RPC MCP protocol, " +
		"enabling HTTP repeating, encoding/decoding, analysis, scope management, " +
		"and match/replace rule configuration.",
	RunE: func(cmd *cobra.Command, args []string) error {
		return mcp.ServeStdio()
	},
}

func init() {
	rootCmd.AddCommand(mcpCmd)
}
