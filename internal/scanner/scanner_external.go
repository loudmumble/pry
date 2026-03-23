package scanner

import (
	"context"
	"net/http"
)

// ExternalBridge is satisfied by toolbridge.Bridge, declared here to avoid
// an import cycle (toolbridge imports scanner for Finding).
type ExternalBridge interface {
	Name() string
	Binary() string
	IsInstalled() bool
	Run(ctx context.Context, target string, client *http.Client) []Finding
}

// RunExternalTools runs a set of external tool bridges against the target and
// returns the aggregated findings. Bridges that are not installed produce an
// informational finding describing how to install the tool; they never fail
// silently. Pass toolbridge.All() as bridges to run every built-in bridge.
func (s *Scanner) RunExternalTools(ctx context.Context, target string, bridges []ExternalBridge) []Finding {
	var findings []Finding
	for _, b := range bridges {
		results := b.Run(ctx, target, s.client)
		findings = append(findings, results...)
	}
	return findings
}
