// Package scanner re-exports the internal scanner package for use by external modules (e.g., proteus-gui).
package scanner

import (
	internal "github.com/loudmumble/proteus/internal/scanner"
)

// Type aliases
type (
	Scanner  = internal.Scanner
	Finding  = internal.Finding
	Severity = internal.Severity
)

// Constructor
var New = internal.New
