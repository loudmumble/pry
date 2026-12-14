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

// Confidence represents how certain the detection is.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// CVERef links a finding to a known CVE with PoC availability.
type CVERef struct {
	ID          string   `json:"id"`
	Description string   `json:"description,omitempty"`
	CVSS        string   `json:"cvss,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	PoCURLs     []string `json:"poc_urls,omitempty"`
}

// Finding represents a discovered vulnerability with full exploitation guidance.
type Finding struct {
	CheckName        string     `json:"check_name"`
	Severity         Severity   `json:"severity"`
	CVSS             float64    `json:"cvss,omitempty"`
	Confidence       Confidence `json:"confidence,omitempty"`
	URL              string     `json:"url"`
	Host             string     `json:"host,omitempty"`
	Path             string     `json:"path,omitempty"`
	Parameter        string     `json:"parameter,omitempty"`
	Payload          string     `json:"payload,omitempty"`
	Evidence         string     `json:"evidence,omitempty"`
	RawRequest       string     `json:"raw_request,omitempty"`
	RawResponse      string     `json:"raw_response,omitempty"`
	Description      string     `json:"description"`
	Remediation      string     `json:"remediation,omitempty"`
	PoC              string     `json:"poc,omitempty"`
	ExploitSteps     []string   `json:"exploit_steps,omitempty"`
	CVEs             []CVERef   `json:"cves,omitempty"`
	References       []string   `json:"references,omitempty"`
	Verified         bool       `json:"verified,omitempty"`
	VerificationNote string     `json:"verification_note,omitempty"`
	VerifiedAt       string     `json:"verified_at,omitempty"`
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
