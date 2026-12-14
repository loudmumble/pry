package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/loudmumble/pry/internal/config"
	"github.com/loudmumble/pry/internal/output"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/spf13/cobra"
)

var (
	proxyPort        int
	proxyAddr        string
	proxyMITM        bool
	proxyScope       string
	proxyPassiveScan bool
	proxyAutoFuzz    bool
	proxyVerifyTLS   bool
)

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Start the intercepting HTTP/HTTPS proxy",
	Long: `Start an intercepting proxy that captures, logs, and optionally modifies HTTP/HTTPS traffic.

Use --mitm to enable TLS interception (generates a CA certificate at ~/.pry/ca.pem).
Use --scope to filter which URLs are intercepted (regex pattern).
Use --passive-scan to automatically scan proxied responses for vulnerabilities.
Use --auto-fuzz to automatically fuzz POST/PUT/PATCH parameters with security payloads.`,
	Example: `  # Start a basic proxy on port 8080
  pry proxy -p 8080

  # Start with MITM TLS interception
  pry proxy --mitm -p 8080

  # Proxy with scope filtering and passive scanning
  pry proxy --mitm --scope ".*example\.com" --passive-scan

  # Full-featured proxy with auto-fuzzing
  pry proxy --mitm --passive-scan --auto-fuzz --scope ".*target\.com"`,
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

		var caDir string
		if proxyMITM {
			caDir = filepath.Join(os.Getenv("HOME"), ".pry")
			ca, err := proxy.LoadOrCreateCA(caDir)
			if err != nil {
				return fmt.Errorf("failed to initialize CA: %w", err)
			}
			opts = append(opts, proxy.WithCA(ca))
		}

		if proxyScope != "" {
			scope := proxy.NewScope()
			if err := scope.AddInclude(proxyScope); err != nil {
				return fmt.Errorf("invalid scope pattern: %w", err)
			}
			opts = append(opts, proxy.WithScope(scope))
		}

		if proxyPassiveScan {
			opts = append(opts, proxy.WithPassiveScan(true))
		}

		if proxyAutoFuzz {
			opts = append(opts, proxy.WithAutoFuzz(true))
		}

		// Load trusted upstream CAs
		upstreamCAs, err := LoadUpstreamCAs()
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: loading upstream CAs: %v\n", err)
		}
		if upstreamCAs != nil {
			opts = append(opts, proxy.WithUpstreamCAs(upstreamCAs))
		}
		if proxyVerifyTLS {
			// Verify upstream certificates against the system roots plus any
			// CA added with `pry cert import`.
			opts = append(opts, proxy.WithUpstreamTLSVerify(true))
		}

		opts = append(opts, proxy.WithMatchReplace(loadSavedMatchReplace(cmd)))

		p := proxy.New(opts...)
		if proxyScope != "" {
			// --scope means "only touch these hosts": out-of-scope traffic is
			// passed through without capture, the same as `pry intercept`.
			p.SetScopeEnforced(true)
			p.MatchReplace().SetScope(p.Scope().InScope)
		}

		if err := p.Start(); err != nil {
			return fmt.Errorf("failed to start proxy: %w", err)
		}

		// Print startup banner
		printProxyBanner(cmd, p.ListenAddr(), caDir, upstreamCAs != nil)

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

func printProxyBanner(cmd *cobra.Command, listenAddr, caDir string, hasUpstreamCAs bool) {
	w := cmd.OutOrStdout()
	c := func(color, text string) string { return output.ColorWrap(color, text) }

	title := fmt.Sprintf("PRY %s — Security Proxy", config.Version)
	boxWidth := len(title) + 6
	if boxWidth < 40 {
		boxWidth = 40
	}

	border := strings.Repeat("═", boxWidth-2)
	padding := fmt.Sprintf("%-*s", boxWidth-6, title)

	fmt.Fprintf(w, "\n%s\n", c(output.Cyan, "╔"+border+"╗"))
	fmt.Fprintf(w, "%s\n", c(output.Cyan, "║  "+padding+"  ║"))
	fmt.Fprintf(w, "%s\n", c(output.Cyan, "╚"+border+"╝"))

	fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Listen "), c(output.Bold, listenAddr))
	if proxyMITM {
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Mode   "), "MITM (TLS intercept)")
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "CA Cert"), caDir+"/ca.pem")
	} else {
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Mode   "), "Forward proxy")
	}
	if proxyPassiveScan {
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Passive"), c(output.Green, "scan enabled"))
	}
	if proxyAutoFuzz {
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Fuzz   "), c(output.Yellow, "auto-fuzz enabled"))
	}
	if proxyScope != "" {
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Scope  "), proxyScope)
	}
	if hasUpstreamCAs {
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "CAs    "), "upstream trusted CAs loaded")
	}

	fmt.Fprintf(w, "\n  Press %s to stop\n\n", c(output.Bold, "Ctrl+C"))
}

func init() {
	proxyCmd.Flags().IntVarP(&proxyPort, "port", "p", config.DefaultProxyPort, "Proxy listen port")
	proxyCmd.Flags().StringVarP(&proxyAddr, "addr", "a", config.DefaultProxyAddr, "Proxy listen address")
	proxyCmd.Flags().BoolVar(&proxyMITM, "mitm", false, "Enable TLS MITM interception")
	proxyCmd.Flags().StringVar(&proxyScope, "scope", "", "Regex pattern for URL scope filtering")
	proxyCmd.Flags().BoolVar(&proxyPassiveScan, "passive-scan", false, "Enable automatic passive scanning of proxied responses")
	proxyCmd.Flags().BoolVar(&proxyAutoFuzz, "auto-fuzz", false, "Enable automatic fuzzing of POST/PUT/PATCH parameters")
	proxyCmd.Flags().BoolVar(&proxyVerifyTLS, "verify-upstream", false, "Verify upstream TLS certificates (system roots plus CAs added with 'pry cert import')")
	rootCmd.AddCommand(proxyCmd)
}

// loadSavedMatchReplace returns an engine holding the match/replace rules
// saved by the GUI or the MCP server, so the CLI proxy applies the same rules.
func loadSavedMatchReplace(cmd *cobra.Command) *proxy.MatchReplaceEngine {
	mr := proxy.NewMatchReplaceEngine()
	path := proxy.DefaultMatchReplacePath()
	skipped, err := mr.LoadFile(path)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: match/replace rules not loaded: %v\n", err)
	}
	for _, e := range skipped {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: match/replace %v (skipped)\n", e)
	}
	if n := len(mr.ListRules()); n > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Loaded %d match/replace rule(s) from %s\n", n, path)
	}
	return mr
}
