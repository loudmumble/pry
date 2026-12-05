// Package macro re-exports the internal macro package for use by external modules (e.g., pry-gui).
package macro

import (
	internal "github.com/loudmumble/pry/internal/macro"
)

// Type aliases — these are identical to the internal types.
type (
	Macro            = internal.Macro
	MacroStep        = internal.MacroStep
	Extraction       = internal.Extraction
	Validation       = internal.Validation
	MacroResult      = internal.MacroResult
	StepResult       = internal.StepResult
	ValidationResult = internal.ValidationResult
	SessionHandler   = internal.SessionHandler
	SessionRule      = internal.SessionRule
	SessionTransport = internal.SessionTransport
)

// Constructor and factory functions
var (
	NewMacro            = internal.NewMacro
	NewSessionHandler   = internal.NewSessionHandler
	NewSessionTransport = internal.NewSessionTransport
	SaveMacro           = internal.SaveMacro
	LoadMacro           = internal.LoadMacro
	ValidateMacro       = internal.ValidateMacro
)
