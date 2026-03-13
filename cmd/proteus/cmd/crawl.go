package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/loudmumble/proteus/internal/crawler"
	"github.com/spf13/cobra"
)

var crawlURL string
var crawlDepth int
var crawlMaxPages int
var crawlConcurrency int
var crawlTimeout int
var crawlScope []string
var crawlExclude []string
var crawlRespectRobots bool
var crawlUserAgent string
var crawlJSON bool
var crawlFollowRedirects bool
var crawlMaxRedirects int
var crawlHeaders []string

var crawlCmd = &cobra.Command{
	Use:   "crawl",
	Short: "Crawl/spider a website to discover links, forms, and endpoints",
	Long: `Crawl a website starting from a seed URL, following links and discovering
forms, scripts, comments, and other resources. Equivalent to Burp Suite Spider.

The crawler respects scope patterns, avoids duplicates, and can honour robots.txt.`,
	Example: `  # Basic crawl
  proteus crawl --url https://example.com --depth 3

  # Crawl with scope and exclusions
  proteus crawl --url https://example.com --scope "example\\.com" --exclude "logout|signout"

  # High-concurrency crawl with JSON output
  proteus crawl --url https://example.com --depth 5 --pages 500 --concurrency 10 --json

  # Crawl respecting robots.txt
  proteus crawl --url https://example.com --respect-robots --depth 3`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if crawlURL == "" {
			return fmt.Errorf("--url is required")
		}

		// Parse custom headers
		headers := make(map[string]string)
		for _, h := range crawlHeaders {
			parts := strings.SplitN(h, ":", 2)
			if len(parts) == 2 {
				headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
		}

		config := crawler.CrawlConfig{
			Seeds:            []string{crawlURL},
			MaxDepth:         crawlDepth,
			MaxPages:         crawlMaxPages,
			Concurrency:      crawlConcurrency,
			Timeout:          time.Duration(crawlTimeout) * time.Second,
			ScopePatterns:    crawlScope,
			ExcludePatterns:  crawlExclude,
			UserAgent:        crawlUserAgent,
			RespectRobotsTxt: crawlRespectRobots,
			FollowRedirects:  crawlFollowRedirects,
			MaxRedirects:     crawlMaxRedirects,
			Headers:          headers,
		}

		c := crawler.New(config)

		// Handle Ctrl+C gracefully
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt)
		go func() {
			<-sigCh
			fmt.Fprintln(cmd.ErrOrStderr(), "\nStopping crawl...")
			c.Stop()
			cancel()
		}()

		out := cmd.OutOrStdout()

		if !crawlJSON {
			fmt.Fprintf(out, "Starting crawl: %s (depth=%d, pages=%d, workers=%d)\n\n",
				crawlURL, crawlDepth, crawlMaxPages, crawlConcurrency)
		}

		// Counters for summary
		var totalLinks, totalForms, totalScripts, totalComments int

		var cb func(crawler.CrawlResult)
		if crawlJSON {
			enc := json.NewEncoder(out)
			cb = func(r crawler.CrawlResult) {
				enc.Encode(r)
			}
		} else {
			cb = func(r crawler.CrawlResult) {
				status := fmt.Sprintf("[%d]", r.StatusCode)
				if r.Error != "" {
					status = "[ERR]"
				}
				fmt.Fprintf(out, "  %s %s (depth=%d, links=%d, forms=%d)\n",
					status, r.URL, r.Depth, len(r.Links), len(r.Forms))
				totalLinks += len(r.Links)
				totalForms += len(r.Forms)
				totalScripts += len(r.Scripts)
				totalComments += len(r.Comments)
			}
		}

		start := time.Now()
		graph, err := c.StartWithCallback(ctx, cb)
		elapsed := time.Since(start)

		if err != nil && ctx.Err() == nil {
			return fmt.Errorf("crawl failed: %w", err)
		}

		if !crawlJSON && graph != nil {
			// Recount from graph for accuracy
			totalLinks = 0
			totalForms = 0
			totalScripts = 0
			totalComments = 0
			for _, n := range graph.Nodes {
				totalLinks += len(n.Links)
				totalForms += len(n.Forms)
				totalScripts += len(n.Scripts)
				totalComments += len(n.Comments)
			}

			fmt.Fprintf(out, "\n--- Crawl Summary ---\n")
			fmt.Fprintf(out, "Pages crawled: %d\n", len(graph.Nodes))
			fmt.Fprintf(out, "Links found:   %d\n", totalLinks)
			fmt.Fprintf(out, "Forms found:   %d\n", totalForms)
			fmt.Fprintf(out, "Scripts found: %d\n", totalScripts)
			fmt.Fprintf(out, "Comments:      %d\n", totalComments)
			fmt.Fprintf(out, "Duration:      %s\n", elapsed.Round(time.Millisecond))
		}

		return nil
	},
}

func init() {
	crawlCmd.Flags().StringVar(&crawlURL, "url", "", "Starting URL to crawl (required)")
	crawlCmd.Flags().IntVar(&crawlDepth, "depth", 3, "Maximum crawl depth (0 = unlimited)")
	crawlCmd.Flags().IntVar(&crawlMaxPages, "pages", 100, "Maximum pages to crawl")
	crawlCmd.Flags().IntVar(&crawlConcurrency, "concurrency", 5, "Number of parallel workers")
	crawlCmd.Flags().IntVar(&crawlTimeout, "timeout", 10, "Per-request timeout in seconds")
	crawlCmd.Flags().StringSliceVar(&crawlScope, "scope", nil, "Regex scope patterns (repeatable)")
	crawlCmd.Flags().StringSliceVar(&crawlExclude, "exclude", nil, "Regex exclude patterns (repeatable)")
	crawlCmd.Flags().BoolVar(&crawlRespectRobots, "respect-robots", false, "Honour robots.txt rules")
	crawlCmd.Flags().StringVar(&crawlUserAgent, "user-agent", "Proteus-Crawler/1.0", "Custom User-Agent string")
	crawlCmd.Flags().BoolVar(&crawlJSON, "json", false, "Output results as JSON lines")
	crawlCmd.Flags().BoolVar(&crawlFollowRedirects, "follow-redirects", true, "Follow HTTP redirects")
	crawlCmd.Flags().IntVar(&crawlMaxRedirects, "max-redirects", 10, "Maximum redirect hops")
	crawlCmd.Flags().StringSliceVar(&crawlHeaders, "header", nil, "Custom headers in 'Key: Value' format (repeatable)")
	rootCmd.AddCommand(crawlCmd)
}
