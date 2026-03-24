// Package toolchain re-exports internal/toolchain for use by the GUI module.
package toolchain

import (
	internal "github.com/loudmumble/pry/internal/toolchain"
)

type ToolchainConfig = internal.ToolchainConfig

var (
	DefaultConfig = internal.DefaultConfig

	// Burrow
	BurrowStatus              = internal.BurrowStatus
	BurrowCreateSOCKS         = internal.BurrowCreateSOCKS
	BurrowCreateRelay         = internal.BurrowCreateRelay
	BurrowListSessions        = internal.BurrowListSessions
	GenerateForwardProxyConfig = internal.GenerateForwardProxyConfig

	// Jedi-Mindtricks
	JediStatus      = internal.JediStatus
	JediRunProbe    = internal.JediRunProbe
	JediListProbes  = internal.JediListProbes
	JediATLASLookup = internal.JediATLASLookup

	// Secret-Handshake (TLS)
	TLSAssess    = internal.TLSAssess
	TLSStatus    = internal.TLSStatus
	TLSGetReport = internal.TLSGetReport
)
