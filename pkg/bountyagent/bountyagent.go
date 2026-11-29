// Package bountyagent re-exports the internal bountyagent package for GUI access.
package bountyagent

import internal "github.com/loudmumble/pry/internal/bountyagent"

type (
	BountyAgent             = internal.BountyAgent
	Config                  = internal.Config
	ModelRoles              = internal.ModelRoles
	RoleConfig              = internal.RoleConfig
	HuntResult              = internal.HuntResult
	HuntStatus              = internal.HuntStatus
	Ledger                  = internal.Ledger
	LedgerEntry             = internal.LedgerEntry
	LedgerSummary           = internal.LedgerSummary
	HuntStep                = internal.HuntStep
	ValidatedFinding        = internal.ValidatedFinding
	CritiquedFinding        = internal.CritiquedFinding
	CritiqueResult          = internal.CritiqueResult
	StepCallback            = internal.StepCallback
	PhantomBridge           = internal.PhantomBridge
	ProviderEndpointsConfig = internal.ProviderEndpointsConfig
	ProviderEndpoint        = internal.ProviderEndpoint
	EngagementPreset        = internal.EngagementPreset
)

const (
	StatusIdle             = internal.StatusIdle
	StatusRecon            = internal.StatusRecon
	StatusHypothesis       = internal.StatusHypothesis
	StatusExplore          = internal.StatusExplore
	StatusScan             = internal.StatusScan
	StatusValidate         = internal.StatusValidate
	StatusCritique         = internal.StatusCritique
	StatusReport           = internal.StatusReport
	StatusDone             = internal.StatusDone
	StatusError            = internal.StatusError
	StatusStopped          = internal.StatusStopped
	StatusAwaitingApproval = internal.StatusAwaitingApproval
	LedgerAITool           = internal.LedgerAITool
)

var (
	New                   = internal.New
	DefaultConfig         = internal.DefaultConfig
	DefaultModelRoles     = internal.DefaultModelRoles
	LoadModelRoles        = internal.LoadModelRoles
	SaveModelRoles        = internal.SaveModelRoles
	LoadProviderEndpoints = internal.LoadProviderEndpoints
	SaveProviderEndpoints = internal.SaveProviderEndpoints
	DefaultPresets        = internal.DefaultPresets
	GetPreset             = internal.GetPreset
	InScope               = internal.InScope
	IsLegacyRoleModel     = internal.IsLegacyRoleModel
)

const OpenAICompatEndpoint = internal.OpenAICompatEndpoint
