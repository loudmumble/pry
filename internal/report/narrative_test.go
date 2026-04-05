package report

import (
	"context"
	"testing"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/tracker"
)

func TestGenerateNarrativeNilProvider(t *testing.T) {
	_, err := GenerateNarrative(nil, nil)
	if err == nil {
		t.Error("expected error with nil provider")
	}
}

func TestGenerateNarrativeEmptyFindings(t *testing.T) {
	// Use a mock provider that should never be called.
	n, err := GenerateNarrative([]tracker.Issue{}, &mockProvider{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n.ExecutiveSummary == "" {
		t.Error("expected non-empty executive summary for empty findings")
	}
}

func TestParseNarrativeResponse(t *testing.T) {
	raw := `---EXECUTIVE_SUMMARY---
The assessment found critical issues.
---ATTACK_NARRATIVE---
An attacker could chain XSS with CSRF.
---PRIORITIZED_FINDINGS---
1. Fix XSS first
2. Fix CSRF second`

	n := parseNarrativeResponse(raw)
	if n.ExecutiveSummary != "The assessment found critical issues." {
		t.Errorf("unexpected executive summary: %q", n.ExecutiveSummary)
	}
	if n.AttackNarrative != "An attacker could chain XSS with CSRF." {
		t.Errorf("unexpected attack narrative: %q", n.AttackNarrative)
	}
	if n.PrioritizedFindings == "" {
		t.Error("expected non-empty prioritized findings")
	}
}

func TestParseNarrativeResponseNoMarkers(t *testing.T) {
	raw := "Just a plain text response without markers."
	n := parseNarrativeResponse(raw)
	if n.ExecutiveSummary != raw {
		t.Errorf("expected fallback to executive summary, got %q", n.ExecutiveSummary)
	}
}

func TestBuildNarrativePrompt(t *testing.T) {
	issues := []tracker.Issue{
		{CheckName: "xss-reflected", Severity: "high", URL: "https://example.com/search", Parameter: "q", CVSS: 7.5, Description: "Reflected XSS found"},
		{CheckName: "info-disclosure", Severity: "info", URL: "https://example.com/api", Description: "Server version exposed"},
	}

	prompt := buildNarrativePrompt(issues)
	if prompt == "" {
		t.Error("expected non-empty prompt")
	}
	if len(prompt) < 50 {
		t.Error("prompt seems too short")
	}
}

// mockProvider is a minimal ai.Provider for tests that should return
// empty findings (provider should not be called).
type mockProvider struct{}

func (m *mockProvider) Name() string { return "mock" }
func (m *mockProvider) Chat(_ context.Context, _ []ai.Message, _ string, _ func(ai.StreamChunk)) error {
	return nil
}
func (m *mockProvider) ListModels(_ context.Context) ([]string, error) {
	return nil, nil
}
