package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/loudmumble/pry/internal/output"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/spf13/cobra"
)

var historyFlags struct {
	query     string
	method    string
	host      string
	minStatus int
	maxStatus int
	body      string
	limit     int
	format    string
}

var historyCmd = &cobra.Command{
	Use:   "history",
	Short: "Search and filter proxy request history",
	Long: `Browse, search, and filter the proxy request/response history.
The history is stored in a local SQLite database at ~/.pry/history.db.`,
	Example: `  # List recent requests
  pry history

  # Search by URL pattern
  pry history -q "api/users"

  # Filter by method and status range
  pry history -m POST --min-status 400 --max-status 499

  # Filter by host with JSON output
  pry history --host example.com -f json

  # Search response bodies for sensitive data
  pry history -b "password" -n 100`,
	RunE: runHistory,
}

var historyClearCmd = &cobra.Command{
	Use:   "clear",
	Short: "Clear all request history",
	RunE: func(cmd *cobra.Command, args []string) error {
		db, err := proxy.OpenHistoryDB()
		if err != nil {
			return err
		}
		defer db.Close()

		count, err := db.Count()
		if err != nil {
			return err
		}
		if err := db.Clear(); err != nil {
			return fmt.Errorf("clearing history: %w", err)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Cleared %d entries from history.\n", count)
		return nil
	},
}

var historyCountCmd = &cobra.Command{
	Use:   "count",
	Short: "Show total number of history entries",
	RunE: func(cmd *cobra.Command, args []string) error {
		db, err := proxy.OpenHistoryDB()
		if err != nil {
			return err
		}
		defer db.Close()

		count, err := db.Count()
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%d\n", count)
		return nil
	},
}

func runHistory(cmd *cobra.Command, args []string) error {
	db, err := proxy.OpenHistoryDB()
	if err != nil {
		return err
	}
	defer db.Close()

	filter := proxy.HistoryFilter{
		Query:     historyFlags.query,
		Method:    strings.ToUpper(historyFlags.method),
		Host:      historyFlags.host,
		MinStatus: historyFlags.minStatus,
		MaxStatus: historyFlags.maxStatus,
		Body:      historyFlags.body,
		Limit:     historyFlags.limit,
	}

	entries, err := db.FilterEntries(filter)
	if err != nil {
		return fmt.Errorf("querying history: %w", err)
	}

	if len(entries) == 0 {
		fmt.Fprintln(cmd.ErrOrStderr(), "No matching entries.")
		return nil
	}

	if historyFlags.format == "json" {
		out, _ := json.MarshalIndent(entries, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	}

	// IDs are shown in full so they can be passed to other commands.
	idWidth := len("ID")
	for _, e := range entries {
		if len(e.ID) > idWidth {
			idWidth = len(e.ID)
		}
	}

	// Auto-fit URL column to terminal width
	termW := output.TermWidth()
	// Fixed columns: ID + Method(7) + Status(7) + Time(9) + When(16) + separators(5)
	urlWidth := termW - idWidth - 44
	if urlWidth < 20 {
		urlWidth = 20
	}

	w := cmd.OutOrStdout()

	// Table header
	fmt.Fprintf(w, "%-*s %-6s %-*s %-6s %8s  %s\n",
		idWidth, "ID", "METHOD", urlWidth, "URL", "STATUS", "TIME(ms)", "WHEN")
	fmt.Fprintf(w, "%-*s %-6s %-*s %-6s %8s  %s\n",
		idWidth, strings.Repeat("-", idWidth), "------", urlWidth, strings.Repeat("─", urlWidth), "──────", "────────", "────────────────")

	for _, e := range entries {
		url := e.URL
		if len(url) > urlWidth {
			url = url[:urlWidth-3] + "..."
		}

		// Color the status code
		statusStr := fmt.Sprintf("%-6d", e.ResponseStatus)
		coloredStatus := output.ColorWrap(output.StatusColor(e.ResponseStatus), statusStr)

		// Relative timestamp
		when := output.RelativeTime(e.Timestamp)

		fmt.Fprintf(w, "%-*s %-6s %-*s %s %8d  %s\n",
			idWidth, e.ID, e.Method, urlWidth, url, coloredStatus, e.DurationMs, when)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "\n%d entries shown.\n", len(entries))
	return nil
}

func init() {
	historyCmd.Flags().StringVarP(&historyFlags.query, "query", "q", "", "Search in URL, host, or path")
	historyCmd.Flags().StringVarP(&historyFlags.method, "method", "m", "", "Filter by HTTP method (GET, POST, etc.)")
	historyCmd.Flags().StringVar(&historyFlags.host, "host", "", "Filter by exact host")
	historyCmd.Flags().IntVar(&historyFlags.minStatus, "min-status", 0, "Minimum response status code")
	historyCmd.Flags().IntVar(&historyFlags.maxStatus, "max-status", 0, "Maximum response status code")
	historyCmd.Flags().IntVarP(&historyFlags.limit, "limit", "n", 50, "Max entries to show")
	historyCmd.Flags().StringVarP(&historyFlags.body, "body", "b", "", "Search in response body content")
	historyCmd.Flags().StringVarP(&historyFlags.format, "format", "f", "table", "Output format: table, json")

	historyCmd.AddCommand(historyClearCmd)
	historyCmd.AddCommand(historyCountCmd)
	rootCmd.AddCommand(historyCmd)
}
