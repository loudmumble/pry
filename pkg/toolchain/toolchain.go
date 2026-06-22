// Package toolchain re-exports internal/toolchain for use by the GUI module.
package toolchain

import (
	internal "github.com/loudmumble/pry/internal/toolchain"
)

type ToolchainConfig = internal.ToolchainConfig
type SidekickConfig = internal.SidekickConfig
type AthenaConfig = internal.AthenaConfig
type MarshaldConfig = internal.MarshaldConfig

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

	// Sidekick (knowledge base)
	SidekickPushFinding = internal.SidekickPushFinding
	SidekickPushHost    = internal.SidekickPushHost
	SidekickQueryVulns  = internal.SidekickQueryVulns

	// Athena (offensive wiki)
	AthenaSearch       = internal.AthenaSearch
	AthenaGetTechnique = internal.AthenaGetTechnique
	AthenaListSources  = internal.AthenaListSources
	AthenaGetStats     = internal.AthenaGetStats
	AthenaLoadPresets  = internal.AthenaLoadPresets
	AthenaHealth       = internal.AthenaHealth

	// Marshald (multi-agent orchestration)
	MarshaldRegisterAgent    = internal.MarshaldRegisterAgent
	MarshaldRegisterSentinel = internal.MarshaldRegisterSentinel
	MarshaldRegisterAthena   = internal.MarshaldRegisterAthena
	MarshaldRegisterAll      = internal.MarshaldRegisterAll
	MarshaldSubmitTask       = internal.MarshaldSubmitTask
	MarshaldListAgents       = internal.MarshaldListAgents
	MarshaldGetTaskStatus    = internal.MarshaldGetTaskStatus
)
