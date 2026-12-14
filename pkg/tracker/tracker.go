// Package tracker re-exports the internal tracker package for use by external modules (e.g., pry-gui).
package tracker

import (
	internal "github.com/loudmumble/pry/internal/tracker"
)

// Type aliases — identical to the internal types.
type (
	Tracker          = internal.Tracker
	Issue            = internal.Issue
	IssueFilter      = internal.IssueFilter
	IssueStatus      = internal.IssueStatus
	AuditLogEntry    = internal.AuditLogEntry
	JiraConfig       = internal.JiraConfig
	GitLabConfig     = internal.GitLabConfig
	DefectDojoConfig = internal.DefectDojoConfig
	FaradayConfig    = internal.FaradayConfig
	PlexTracConfig   = internal.PlexTracConfig
)

// Status constants.
const (
	StatusNew           = internal.StatusNew
	StatusConfirmed     = internal.StatusConfirmed
	StatusFalsePositive = internal.StatusFalsePositive
	StatusFixed         = internal.StatusFixed
	StatusAccepted      = internal.StatusAccepted
	StatusRetest        = internal.StatusRetest
)

// Constructor function.
var OpenTracker = internal.OpenTracker

// ValidTransition checks if a status transition is allowed by the state machine.
var ValidTransition = internal.ValidTransition

// WithoutFalsePositives drops issues marked false positive.
var WithoutFalsePositives = internal.WithoutFalsePositives

// Export functions for Jira and GitLab issue creation.
var (
	ExportToJira   = internal.ExportToJira
	ExportToGitLab = internal.ExportToGitLab
)

// Export functions for DefectDojo, Faraday, and PlexTrac integrations.
var (
	ExportToDefectDojo = internal.ExportToDefectDojo
	ExportToFaraday    = internal.ExportToFaraday
	ExportToPlexTrac   = internal.ExportToPlexTrac
)
