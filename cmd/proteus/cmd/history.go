package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/loudmumble/proteus/internal/proxy"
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
The history is stored in a local SQLite database at ~/.proteus/history.db.`,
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

	// Table format
	fmt.Fprintf(cmd.OutOrStdout(), "%-8s %-6s %-60s %-6s %8s\n", "ID", "Method", "URL", "Status", "Time(ms)")
	fmt.Fprintf(cmd.OutOrStdout(), "%-8s %-6s %-60s %-6s %8s\n", "--------", "------", strings.Repeat("-", 60), "------", "--------")
	for _, e := range entries {
		url := e.URL
		if len(url) > 60 {
			url = url[:57] + "..."
		}
		id := e.ID
		if len(id) > 8 {
			id = id[:8]
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-8s %-6s %-60s %-6d %8d\n",
			id, e.Method, url, e.ResponseStatus, e.DurationMs)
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
