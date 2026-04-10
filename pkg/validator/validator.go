// Package validator re-exports the internal validator package for GUI access.
package validator

import internal "github.com/loudmumble/pry/internal/validator"

type (
	ValidatorType    = internal.ValidatorType
	ValidationResult = internal.ValidationResult
	Validator        = internal.Validator
	Registry         = internal.Registry
	RegistryOption   = internal.RegistryOption
)

const (
	ValidatorSQLi         = internal.ValidatorSQLi
	ValidatorXSS          = internal.ValidatorXSS
	ValidatorSSRF         = internal.ValidatorSSRF
	ValidatorLFI          = internal.ValidatorLFI
	ValidatorAuthzBypass  = internal.ValidatorAuthzBypass
	ValidatorPrivEsc      = internal.ValidatorPrivEsc
	ValidatorOpenRedirect = internal.ValidatorOpenRedirect
	ValidatorCachePoison  = internal.ValidatorCachePoison
	ValidatorRCE          = internal.ValidatorRCE
	ValidatorIDOR         = internal.ValidatorIDOR
)

var (
	NewRegistry     = internal.NewRegistry
	WithHTTPTimeout = internal.WithHTTPTimeout
)

// WithInteractsh is re-exported separately because it takes a concrete type.
var WithInteractsh = internal.WithInteractsh
