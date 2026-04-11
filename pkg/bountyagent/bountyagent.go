// Package bountyagent re-exports the internal bountyagent package for GUI access.
package bountyagent

import internal "github.com/loudmumble/pry/internal/bountyagent"

type (
	BountyAgent      = internal.BountyAgent
	Config           = internal.Config
	ModelRoles       = internal.ModelRoles
	RoleConfig       = internal.RoleConfig
	HuntResult       = internal.HuntResult
	HuntStatus       = internal.HuntStatus
	HuntStep         = internal.HuntStep
	ValidatedFinding = internal.ValidatedFinding
	CritiquedFinding = internal.CritiquedFinding
	CritiqueResult   = internal.CritiqueResult
	StepCallback     = internal.StepCallback
	PhantomBridge    = internal.PhantomBridge
)

const (
	StatusIdle       = internal.StatusIdle
	StatusRecon      = internal.StatusRecon
	StatusHypothesis = internal.StatusHypothesis
	StatusExplore    = internal.StatusExplore
	StatusScan       = internal.StatusScan
	StatusValidate   = internal.StatusValidate
	StatusCritique   = internal.StatusCritique
	StatusReport     = internal.StatusReport
	StatusDone       = internal.StatusDone
	StatusError      = internal.StatusError
	StatusStopped    = internal.StatusStopped
)

var (
	New               = internal.New
	DefaultConfig     = internal.DefaultConfig
	DefaultModelRoles = internal.DefaultModelRoles
	LoadModelRoles    = internal.LoadModelRoles
	SaveModelRoles    = internal.SaveModelRoles
)
