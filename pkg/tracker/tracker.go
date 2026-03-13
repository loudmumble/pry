// Package tracker re-exports the internal tracker package for use by external modules (e.g., proteus-gui).
package tracker

import (
	internal "github.com/loudmumble/proteus/internal/tracker"
)

// Type aliases — identical to the internal types.
type (
	Tracker     = internal.Tracker
	Issue       = internal.Issue
	IssueFilter = internal.IssueFilter
	IssueStatus = internal.IssueStatus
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
