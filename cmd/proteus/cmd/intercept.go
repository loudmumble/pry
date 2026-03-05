package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/loudmumble/proteus/internal/config"
	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var interceptPort int
var interceptScope []string
var interceptDrop bool

var interceptCmd = &cobra.Command{
	Use:   "intercept",
	Short: "Start proxy with request interception enabled",
	Long: `Start the proxy in intercept mode, logging all requests and optionally
auto-dropping out-of-scope traffic.`,
	Example: `  # Start intercept proxy on default port
  proteus intercept

  # Intercept with scope filtering
  proteus intercept -p 8080 -s ".*example\.com"

  # Auto-drop all intercepted requests (for logging only)
  proteus intercept --drop -s ".*\.internal"`,
	RunE: func(cmd *cobra.Command, args []string) error {
		p := proxy.New(
			proxy.WithPort(interceptPort),
		)

		p.SetIntercept(true)

		if len(interceptScope) > 0 {
			scope := proxy.NewScope()
			for _, pattern := range interceptScope {
				if err := scope.AddInclude(pattern); err != nil {
					return fmt.Errorf("invalid scope pattern %q: %w", pattern, err)
				}
			}
			p.SetScope(scope)
			p.SetScopeEnforced(true)
			fmt.Fprintf(cmd.OutOrStdout(), "Scope enforced: %v\n", interceptScope)
		}

		// In intercept mode, log intercepted requests to stdout
		p.SetInterceptHandler(func(entry *proxy.RequestEntry) proxy.InterceptDecision {
			data, _ := json.MarshalIndent(map[string]interface{}{
				"id":     entry.ID,
				"method": entry.Method,
				"url":    entry.URL,
				"host":   entry.Host,
			}, "", "  ")
			fmt.Fprintf(cmd.OutOrStdout(), "[INTERCEPTED] %s\n", string(data))

			if interceptDrop {
				fmt.Fprintf(cmd.OutOrStdout(), "  -> AUTO-DROPPED\n")
				return proxy.InterceptDecision{Action: proxy.ActionDrop}
			}
			return proxy.InterceptDecision{Action: proxy.ActionForward}
		})

		if err := p.Start(); err != nil {
			return fmt.Errorf("failed to start proxy: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Proteus intercept proxy on %s (intercept=on)\n", p.ListenAddr())

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		fmt.Fprintf(cmd.OutOrStdout(), "\nStopping...\n")
		p.Stop()
		return nil
	},
}

func init() {
	interceptCmd.Flags().IntVarP(&interceptPort, "port", "p", config.DefaultProxyPort, "Proxy listen port")
	interceptCmd.Flags().StringSliceVarP(&interceptScope, "scope", "s", nil, "Scope patterns (comma-separated)")
	interceptCmd.Flags().BoolVar(&interceptDrop, "drop", false, "Auto-drop all intercepted requests")
	rootCmd.AddCommand(interceptCmd)
}
