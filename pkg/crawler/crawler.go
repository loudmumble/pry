// Package crawler re-exports the internal crawler package for use by external modules (e.g., pry-gui).
package crawler

import (
	internal "github.com/loudmumble/pry/internal/crawler"
)

// Type aliases — these are identical to the internal types.
type (
	Crawler     = internal.Crawler
	CrawlConfig = internal.CrawlConfig
	CrawlResult = internal.CrawlResult
	CrawlGraph  = internal.CrawlGraph
	FormInfo    = internal.FormInfo
	FormField   = internal.FormField
	JSAnalyzer  = internal.JSAnalyzer
	JSFinding   = internal.JSFinding
)

// Constructors
var (
	New           = internal.New
	NewJSAnalyzer = internal.NewJSAnalyzer
)
