// Package pipeline implements a crawl -> scan -> report automation pipeline
// for CI/CD integration and one-shot security assessments.
package pipeline

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/scanner"
)

// Pipeline orchestrates a crawl -> scan -> report workflow.
type Pipeline struct {
	CrawlEnabled bool
	CrawlConfig  *crawler.CrawlConfig
	ScanProfile  string
	ReportFormat string
	ReportPath   string
	Auth         *scanner.AuthConfig
}

// PipelineResult holds the output of a completed pipeline run.
type PipelineResult struct {
	CrawledURLs []string
	Findings    []scanner.Finding
	Duration    time.Duration
}

// Run executes the pipeline: optionally crawl the seed URL to discover
// endpoints, scan all discovered URLs, and return aggregated findings.
func (p *Pipeline) Run(ctx context.Context, seedURL string) (*PipelineResult, error) {
	start := time.Now()
	result := &PipelineResult{}

	var targetURLs []string

	if p.CrawlEnabled && p.CrawlConfig != nil {
		cfg := *p.CrawlConfig
		cfg.Seeds = []string{seedURL}

		c := crawler.New(cfg)

		graph, err := c.StartWithCallback(ctx, func(r crawler.CrawlResult) {})
		if err != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("crawl failed: %w", err)
		}

		if graph != nil {
			for u := range graph.Nodes {
				result.CrawledURLs = append(result.CrawledURLs, u)
				targetURLs = append(targetURLs, u)
			}
		}

		// Always include the seed URL even if the crawler didn't visit it.
		seedFound := false
		for _, u := range targetURLs {
			if u == seedURL {
				seedFound = true
				break
			}
		}
		if !seedFound {
			targetURLs = append([]string{seedURL}, targetURLs...)
			result.CrawledURLs = append(result.CrawledURLs, seedURL)
		}
	} else {
		targetURLs = []string{seedURL}
	}

	// Deduplicate URLs by host+path (ignore query for scanning purposes
	// but keep query-carrying URLs for parameter-based checks).
	targetURLs = deduplicateURLs(targetURLs)

	// Scan each discovered URL.
	s := scanner.New(10, 10*time.Second)

	if p.Auth != nil {
		s.SetAuth(p.Auth)
	}

	for _, target := range targetURLs {
		if ctx.Err() != nil {
			break
		}

		var findings []scanner.Finding
		if p.ScanProfile != "" {
			var err error
			findings, err = s.ScanWithProfile(target, p.ScanProfile)
			if err != nil {
				// Profile error is fatal (misconfiguration).
				return nil, fmt.Errorf("scan %s: %w", target, err)
			}
		} else {
			findings = s.Scan(target)
		}

		result.Findings = append(result.Findings, findings...)
	}

	result.Duration = time.Since(start)
	return result, nil
}

// deduplicateURLs removes exact duplicate URLs while preserving order.
func deduplicateURLs(urls []string) []string {
	seen := make(map[string]bool, len(urls))
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		normalized := normalizeURL(u)
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, u)
		}
	}
	return out
}

// normalizeURL strips the fragment and lowercases scheme+host for dedup.
func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	return u.String()
}
