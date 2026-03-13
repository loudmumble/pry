// Package crawler re-exports the internal crawler package for use by external modules (e.g., proteus-gui).
package crawler

import (
	internal "github.com/loudmumble/proteus/internal/crawler"
)

// Type aliases — these are identical to the internal types.
type (
	Crawler     = internal.Crawler
	CrawlConfig = internal.CrawlConfig
	CrawlResult = internal.CrawlResult
	CrawlGraph  = internal.CrawlGraph
	FormInfo    = internal.FormInfo
	FormField   = internal.FormField
)

// Constructor
var New = internal.New
