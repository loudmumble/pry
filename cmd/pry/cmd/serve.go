package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/loudmumble/pry/internal/apiserver"
	"github.com/loudmumble/pry/internal/config"
	"github.com/loudmumble/pry/internal/output"
	"github.com/spf13/cobra"
)

var (
	servePort int
	serveAddr string
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the REST API server",
	Long: `Start a REST API server for programmatic access to pry's capabilities.
Exposes JSON endpoints for proxy control, repeater, scanner, crawler,
tracker, encoder/decoder, and report generation.

Endpoints:
  GET  /api/status          Server status, proxy running, request count
  POST /api/proxy/start     Start the intercepting proxy
  POST /api/proxy/stop      Stop the proxy
  POST /api/repeat          Send a request (repeater)
  POST /api/scan            Start a vulnerability scan
  GET  /api/scan/findings   Get scan findings
  POST /api/crawl           Start a crawl
  GET  /api/history         Get proxy history (?limit=N&offset=N)
  GET  /api/tracker/issues  List tracker issues
  POST /api/encode          Encode data
  POST /api/decode          Decode data
  POST /api/report          Generate a report`,
	Example: `  # Start API server on default port 9305
  pry serve

  # Start on custom port and address
  pry serve --port 9000 --addr 0.0.0.0

  # Use from curl:
  curl http://localhost:9305/api/status
  curl -X POST http://localhost:9305/api/repeat \
    -d '{"method":"GET","url":"https://example.com"}'`,
	RunE: func(cmd *cobra.Command, args []string) error {
		srv := apiserver.New(servePort, serveAddr)

		w := cmd.OutOrStdout()
		c := func(color, text string) string { return output.ColorWrap(color, text) }

		fmt.Fprintf(w, "\n%s\n", c(output.Cyan, "PRY API Server v"+config.Version))
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Listen"), c(output.Bold, fmt.Sprintf("%s:%d", serveAddr, servePort)))
		fmt.Fprintf(w, "  %s : %s\n\n", c(output.Dim, "API   "), fmt.Sprintf("http://%s:%d/api/status", serveAddr, servePort))
		fmt.Fprintf(w, "  Press %s to stop\n\n", c(output.Bold, "Ctrl+C"))

		// Handle graceful shutdown.
		errCh := make(chan error, 1)
		go func() {
			errCh <- srv.Start()
		}()

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

		select {
		case err := <-errCh:
			return fmt.Errorf("server error: %w", err)
		case <-sigCh:
			fmt.Fprintf(w, "\nShutting down API server...\n")
			if err := srv.Stop(); err != nil {
				return fmt.Errorf("shutdown error: %w", err)
			}
			fmt.Fprintf(w, "Server stopped.\n")
			return nil
		}
	},
}

func init() {
	// One env var owns the port (PORTS.md — purple/agents band 9305).
	defPort := config.DefaultServePort
	if v := os.Getenv("PRY_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			defPort = n
		}
	}
	serveCmd.Flags().IntVar(&servePort, "port", defPort, "API server listen port (env: PRY_PORT)")
	serveCmd.Flags().StringVar(&serveAddr, "addr", "127.0.0.1", "API server listen address")
	rootCmd.AddCommand(serveCmd)
}
