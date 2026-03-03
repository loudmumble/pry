package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/loudmumble/proteus/internal/config"
	"github.com/loudmumble/proteus/internal/proxy"
	"github.com/spf13/cobra"
)

var (
	proxyPort  int
	proxyAddr  string
	proxyMITM  bool
	proxyScope string
)

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Start the intercepting HTTP/HTTPS proxy",
	Long: `Start an intercepting proxy that captures, logs, and optionally modifies HTTP/HTTPS traffic.

Use --mitm to enable TLS interception (generates a CA certificate at ~/.proteus/ca.pem).
Use --scope to filter which URLs are intercepted (regex pattern).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Open persistent history database
		histDB, err := proxy.OpenHistoryDB()
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: history DB unavailable: %v\n", err)
		}

		opts := []proxy.Option{
			proxy.WithAddr(proxyAddr),
			proxy.WithPort(proxyPort),
		}
		if histDB != nil {
			opts = append(opts, proxy.WithHistoryDB(histDB))
		}

		if proxyMITM {
			caDir := filepath.Join(os.Getenv("HOME"), ".proteus")
			ca, err := proxy.LoadOrCreateCA(caDir)
			if err != nil {
				return fmt.Errorf("failed to initialize CA: %w", err)
			}
			opts = append(opts, proxy.WithCA(ca))
			fmt.Fprintf(cmd.OutOrStdout(), "TLS MITM enabled (CA: %s/ca.pem)\n", caDir)
		}

		if proxyScope != "" {
			scope := proxy.NewScope()
			if err := scope.AddInclude(proxyScope); err != nil {
				return fmt.Errorf("invalid scope pattern: %w", err)
			}
			opts = append(opts, proxy.WithScope(scope))
			fmt.Fprintf(cmd.OutOrStdout(), "Scope filter: %s\n", proxyScope)
		}

		p := proxy.New(opts...)

		if err := p.Start(); err != nil {
			return fmt.Errorf("failed to start proxy: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Proteus proxy started on %s\n", p.ListenAddr())
		fmt.Fprintf(cmd.OutOrStdout(), "Press Ctrl+C to stop\n")

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		fmt.Fprintf(cmd.OutOrStdout(), "\nStopping proxy...\n")
		if err := p.Stop(); err != nil {
			return fmt.Errorf("failed to stop proxy: %w", err)
		}
		if histDB != nil {
			histDB.Close()
		}

		status := p.Status()
		fmt.Fprintf(cmd.OutOrStdout(), "Proxy stopped. Total requests captured: %v\n", status["requestCount"])
		return nil
	},
}

func init() {
	proxyCmd.Flags().IntVarP(&proxyPort, "port", "p", config.DefaultProxyPort, "Proxy listen port")
	proxyCmd.Flags().StringVarP(&proxyAddr, "addr", "a", config.DefaultProxyAddr, "Proxy listen address")
	proxyCmd.Flags().BoolVar(&proxyMITM, "mitm", false, "Enable TLS MITM interception")
	proxyCmd.Flags().StringVar(&proxyScope, "scope", "", "Regex pattern for URL scope filtering")
	rootCmd.AddCommand(proxyCmd)
}
