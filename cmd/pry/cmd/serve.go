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
	servePort    int
	serveAddr    string
	serveOrigins []string
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the REST API server",
	Long: `Start a REST API server for programmatic access to pry's capabilities.
Exposes JSON endpoints for proxy control, repeater, scanner, crawler,
tracker, encoder/decoder, and report generation.

Every request must carry "Authorization: Bearer <token>". The token is
printed at start-up; set PRY_API_TOKEN to choose it. Browser pages may only
call the API from origins given with --cors-origin.

Endpoints (POST bodies are JSON):
  GET  /api/status          Server status, proxy running, request count
  POST /api/proxy/start     Start the intercepting proxy
                            {"port":8888,"addr":"127.0.0.1","upstream":"socks5://…",
                             "scope":["regex",…]}  (all optional)
  POST /api/proxy/stop      Stop the proxy
  POST /api/repeat          Send a request (repeater)
                            {"method","url","headers":{…},"body","timeout"}
  POST /api/scan            Run a vulnerability scan
                            {"url","profile","auth_header"}
  GET  /api/scan/findings   Findings of the last scan
  POST /api/crawl           Run a crawl {"url","depth","max_pages"}
  GET  /api/history         Proxy history (?limit=N&offset=N)
  GET  /api/tracker/issues  List tracker issues (first 100)
  POST /api/encode          Encode data {"input","encoding"}
  POST /api/decode          Decode data {"input","encoding"}
  POST /api/report          Generate a report {"format":"json|html|csv","title","target"}
                            from the tracker (false positives left out), or
                            from "issues":[…] when given`,
	Example: `  # Start API server on default port 9305
  pry serve

  # Start on custom port and address
  pry serve --port 9000 --addr 0.0.0.0

  # Use from curl (the token is printed when the server starts):
  curl -H "Authorization: Bearer $PRY_API_TOKEN" http://localhost:9305/api/status
  curl -H "Authorization: Bearer $PRY_API_TOKEN" -X POST http://localhost:9305/api/repeat \
    -d '{"method":"GET","url":"https://example.com"}'`,
	RunE: func(cmd *cobra.Command, args []string) error {
		srv := apiserver.New(servePort, serveAddr)
		srv.SetToken(os.Getenv("PRY_API_TOKEN"))
		srv.SetAllowedOrigins(serveOrigins)

		w := cmd.OutOrStdout()
		c := func(color, text string) string { return output.ColorWrap(color, text) }

		fmt.Fprintf(w, "\n%s\n", c(output.Cyan, "PRY API Server "+config.Version))
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Listen"), c(output.Bold, fmt.Sprintf("%s:%d", serveAddr, servePort)))
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "API   "), fmt.Sprintf("http://%s:%d/api/status", serveAddr, servePort))
		fmt.Fprintf(w, "  %s : %s\n", c(output.Dim, "Token "), c(output.Bold, srv.Token()))
		fmt.Fprintf(w, "  %s : curl -H 'Authorization: Bearer %s' http://%s:%d/api/status\n\n", c(output.Dim, "Try   "), srv.Token(), serveAddr, servePort)
		if serveAddr != "127.0.0.1" && serveAddr != "localhost" && serveAddr != "::1" {
			fmt.Fprintf(w, "  %s\n\n", c(output.Yellow, "Listening beyond this machine: anyone who can reach this port and has the token can drive pry."))
		}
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
	// PRY_PORT overrides the default REST API port (9305).
	defPort := config.DefaultServePort
	if v := os.Getenv("PRY_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			defPort = n
		}
	}
	serveCmd.Flags().IntVar(&servePort, "port", defPort, "API server listen port (env: PRY_PORT)")
	serveCmd.Flags().StringVar(&serveAddr, "addr", "127.0.0.1", "API server listen address")
	serveCmd.Flags().StringSliceVar(&serveOrigins, "cors-origin", nil, "browser origin allowed to call the API, e.g. http://localhost:3000 (repeatable)")
	rootCmd.AddCommand(serveCmd)
}
