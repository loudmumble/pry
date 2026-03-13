// Package macro re-exports the internal macro package for use by external modules (e.g., proteus-gui).
package macro

import (
	internal "github.com/loudmumble/proteus/internal/macro"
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
)

// Constructor and factory functions
var (
	NewMacro          = internal.NewMacro
	NewSessionHandler = internal.NewSessionHandler
	SaveMacro         = internal.SaveMacro
	LoadMacro         = internal.LoadMacro
	ValidateMacro     = internal.ValidateMacro
)
