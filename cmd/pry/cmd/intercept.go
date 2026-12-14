package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/loudmumble/pry/internal/config"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/spf13/cobra"
)

var interceptPort int
var interceptScope []string
var interceptDrop bool

var interceptCmd = &cobra.Command{
	Use:   "intercept",
	Short: "Start a proxy that prints every request it intercepts",
	Long: `Start the proxy in intercept mode. Each intercepted request is printed
as JSON and then forwarded (or dropped with --drop). Requests are not held for
editing on the command line; use the GUI's Intercept tab for that.

With --scope, only in-scope requests are intercepted; out-of-scope traffic
passes through untouched and is not printed or dropped.`,
	Example: `  # Start intercept proxy on default port
  pry intercept

  # Intercept only requests to example.com
  pry intercept -p 8080 -s ".*example\.com"

  # Drop every in-scope request (block a host while logging the attempts)
  pry intercept --drop -s ".*\.internal"`,
	RunE: func(cmd *cobra.Command, args []string) error {
		p := proxy.New(
			proxy.WithPort(interceptPort),
			proxy.WithMatchReplace(loadSavedMatchReplace(cmd)),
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
			p.MatchReplace().SetScope(scope.InScope)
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

		fmt.Fprintf(cmd.OutOrStdout(), "Pry intercept proxy on %s (intercept=on)\n", p.ListenAddr())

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
	interceptCmd.Flags().BoolVar(&interceptDrop, "drop", false, "Drop every intercepted (in-scope) request instead of forwarding it")
	rootCmd.AddCommand(interceptCmd)
}
