// Package scanner implements an active web vulnerability scanner.
package scanner

// Severity represents the severity of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding represents a discovered vulnerability.
type Finding struct {
	CheckName   string   `json:"check_name"`
	Severity    Severity `json:"severity"`
	URL         string   `json:"url"`
	Parameter   string   `json:"parameter,omitempty"`
	Payload     string   `json:"payload,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Description string   `json:"description"`
}

// SeverityOrder returns a numeric order for sorting (lower = more severe).
func (s Severity) Order() int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	case SeverityInfo:
		return 4
	default:
		return 5
	}
}
