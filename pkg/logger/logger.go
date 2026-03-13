// Package logger re-exports the internal logger package for use by external modules (e.g., proteus-gui).
package logger

import (
	internal "github.com/loudmumble/proteus/internal/logger"
)

// Type aliases — identical to the internal types.
type (
	Logger    = internal.Logger
	LogEntry  = internal.LogEntry
	LogFilter = internal.LogFilter
)

// Constructor function.
var New = internal.New
