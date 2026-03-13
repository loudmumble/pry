// Package sequencer re-exports the internal sequencer package for use by external modules (e.g., proteus-gui).
package sequencer

import (
	internal "github.com/loudmumble/proteus/internal/sequencer"
)

// Type aliases — these are identical to the internal types.
type (
	AnalysisResult = internal.AnalysisResult
	CharPosition   = internal.CharPosition
	BitPosition    = internal.BitPosition
	FIPSResult     = internal.FIPSResult
	FIPSTestResult = internal.FIPSTestResult
	RunBounds      = internal.RunBounds
	Collector      = internal.Collector
)

// Constructor and analysis functions
var (
	NewCollector  = internal.NewCollector
	AnalyzeTokens = internal.AnalyzeTokens
)
