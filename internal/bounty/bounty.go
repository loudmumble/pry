// Package bounty integrates with bug bounty platforms (HackerOne, Bugcrowd,
// Hackenproof) for program management, report submission, and status tracking.
// All credentials come from ~/.pry/bounty.json or PRY_* environment variables.
package bounty

import (
	"context"
	"time"

	"github.com/loudmumble/pry/internal/validator"
)

// Platform is the interface all bug bounty platform clients must implement.
type Platform interface {
	Name() string

	// Program management
	ListPrograms(ctx context.Context) ([]Program, error)
	GetProgram(ctx context.Context, id string) (*Program, error)
	GetScope(ctx context.Context, programID string) (*Scope, error)

	// Report management
	SubmitReport(ctx context.Context, report *Report) (*SubmissionResult, error)
	GetReport(ctx context.Context, reportID string) (*ReportStatus, error)
	ListReports(ctx context.Context, filters ReportFilters) ([]ReportSummary, error)

	// Reputation
	GetReputation(ctx context.Context) (*Reputation, error)
}

// Program represents a bug bounty program on a platform.
type Program struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	PolicyURL   string    `json:"policy_url"`
	State       string    `json:"state"` // "open", "paused", "closed"
	MinBounty   float64   `json:"min_bounty,omitempty"`
	MaxBounty   float64   `json:"max_bounty,omitempty"`
	ManagedBy   string    `json:"managed_by,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Scope defines what assets are in-scope for a program.
type Scope struct {
	ProgramID  string      `json:"program_id"`
	Assets     []Asset     `json:"assets"`
	OutOfScope []string    `json:"out_of_scope,omitempty"`
	Rules      string      `json:"rules,omitempty"`
}

// Asset is a single in-scope asset (URL, domain, app, etc.).
type Asset struct {
	Type        string `json:"type"` // "url", "domain", "ios_app", "android_app", "source_code"
	Identifier  string `json:"identifier"`
	MaxSeverity string `json:"max_severity,omitempty"`
	Eligible    bool   `json:"eligible"`
}

// Report is a vulnerability report ready for submission.
type Report struct {
	ProgramID      string                     `json:"program_id"`
	Title          string                     `json:"title"`
	Severity       string                     `json:"severity"` // critical, high, medium, low
	VulnType       string                     `json:"vuln_type"` // CWE ID or platform category
	Description    string                     `json:"description"`
	StepsToReproduce []string                 `json:"steps_to_reproduce"`
	Impact         string                     `json:"impact"`
	PoC            string                     `json:"poc"`
	Attachments    []Attachment               `json:"attachments,omitempty"`
	ValidatorProof *validator.ValidationResult `json:"validator_proof,omitempty"`
}

// Attachment is a file attached to a report.
type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Data        []byte `json:"data"`
}

// SubmissionResult is returned after successfully submitting a report.
type SubmissionResult struct {
	ReportID string `json:"report_id"`
	URL      string `json:"url"`
	Status   string `json:"status"` // "new", "triaged", "duplicate"
	Platform string `json:"platform"`
}

// ReportStatus tracks the current state of a submitted report.
type ReportStatus struct {
	ReportID   string    `json:"report_id"`
	Status     string    `json:"status"`
	Severity   string    `json:"severity"`
	BountyPaid float64   `json:"bounty_paid,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ReportSummary is a brief view of a report for listing.
type ReportSummary struct {
	ReportID  string    `json:"report_id"`
	Title     string    `json:"title"`
	Status    string    `json:"status"`
	Severity  string    `json:"severity"`
	Platform  string    `json:"platform"`
	ProgramID string    `json:"program_id"`
	CreatedAt time.Time `json:"created_at"`
}

// ReportFilters control which reports to list.
type ReportFilters struct {
	ProgramID string `json:"program_id,omitempty"`
	Status    string `json:"status,omitempty"`
	Severity  string `json:"severity,omitempty"`
}

// Reputation holds platform reputation/stats.
type Reputation struct {
	Platform    string  `json:"platform"`
	Username    string  `json:"username"`
	Reputation  int     `json:"reputation"`
	Signal      float64 `json:"signal"`
	Impact      float64 `json:"impact"`
	TotalBounty float64 `json:"total_bounty"`
}
