// Package report re-exports the internal report package for use by external modules (e.g., pry-gui).
package report

import (
	internal "github.com/loudmumble/pry/internal/report"
)

// Type aliases — identical to the internal types.
type (
	ReportConfig        = internal.ReportConfig
	ReportData          = internal.ReportData
	ReportStats         = internal.ReportStats
	VulnTypeCount       = internal.VulnTypeCount
	ComplianceEntry     = internal.ComplianceEntry
	ComplianceMatrixRow = internal.ComplianceMatrixRow
	Narrative           = internal.Narrative
)

// Functions.
var (
	GenerateHTML          = internal.GenerateHTML
	GenerateJSON          = internal.GenerateJSON
	GenerateCSV           = internal.GenerateCSV
	GeneratePDF           = internal.GeneratePDF
	ComputeStats          = internal.ComputeStats
	LookupCompliance      = internal.LookupCompliance
	BuildComplianceMatrix = internal.BuildComplianceMatrix
	GenerateNarrative     = internal.GenerateNarrative
)
