// Package bounty re-exports the internal bounty package for GUI access.
package bounty

import internal "github.com/loudmumble/pry/internal/bounty"

type (
	Platform         = internal.Platform
	Program          = internal.Program
	Scope            = internal.Scope
	Asset            = internal.Asset
	Report           = internal.Report
	Attachment       = internal.Attachment
	SubmissionResult = internal.SubmissionResult
	ReportStatus     = internal.ReportStatus
	ReportSummary    = internal.ReportSummary
	ReportFilters    = internal.ReportFilters
	Reputation       = internal.Reputation
	Config           = internal.Config
	PlatformConfig   = internal.PlatformConfig
	Registry         = internal.Registry
)

var (
	NewRegistry          = internal.NewRegistry
	LoadConfig           = internal.LoadConfig
	SaveConfig           = internal.SaveConfig
	DefaultConfig        = internal.DefaultConfig
	NewHackerOneClient   = internal.NewHackerOneClient
	NewBugcrowdClient    = internal.NewBugcrowdClient
	NewHackenproofClient = internal.NewHackenproofClient
)
