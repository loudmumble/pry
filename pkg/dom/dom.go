// Package dom re-exports the internal dom package for use by external modules (e.g., proteus-gui).
package dom

import (
	internal "github.com/loudmumble/proteus/internal/dom"
)

// Type aliases — identical to the internal types.
type (
	Rule           = internal.Rule
	RuleType       = internal.RuleType
	Action         = internal.Action
	Position       = internal.Position
	Preset         = internal.Preset
	ApplyResult    = internal.ApplyResult
	Modification   = internal.Modification
	InjectionPoint = internal.InjectionPoint
)

// RuleType constants.
const (
	RuleInjectScript   = internal.RuleInjectScript
	RuleModifyForm     = internal.RuleModifyForm
	RuleReplaceElement = internal.RuleReplaceElement
	RuleInjectCSS      = internal.RuleInjectCSS
	RuleStripHeader    = internal.RuleStripHeader
)

// Action constants.
const (
	ActionInject        = internal.ActionInject
	ActionReplaceAction = internal.ActionReplaceAction
	ActionReplace       = internal.ActionReplace
	ActionRemove        = internal.ActionRemove
)

// Position constants.
const (
	PositionHead   = internal.PositionHead
	PositionStart  = internal.PositionStart
	PositionBody   = internal.PositionBody
	PositionAppend = internal.PositionAppend
)

// Functions.
var (
	GetPresets            = internal.GetPresets
	ExecuteRule           = internal.ExecuteRule
	ApplyRules            = internal.ApplyRules
	DetectInjectionPoints = internal.DetectInjectionPoints
	SaveRules             = internal.SaveRules
	LoadRules             = internal.LoadRules
)
