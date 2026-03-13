// Package report re-exports the internal report package for use by external modules (e.g., proteus-gui).
package report

import (
	internal "github.com/loudmumble/proteus/internal/report"
)

// Type aliases — identical to the internal types.
type (
	ReportConfig  = internal.ReportConfig
	ReportData    = internal.ReportData
	ReportStats   = internal.ReportStats
	VulnTypeCount = internal.VulnTypeCount
)

// Functions.
var (
	GenerateHTML = internal.GenerateHTML
	GenerateJSON = internal.GenerateJSON
	GenerateCSV  = internal.GenerateCSV
	ComputeStats = internal.ComputeStats
)
