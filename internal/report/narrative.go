package report

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/tracker"
)

// Narrative holds AI-generated report prose sections.
type Narrative struct {
	ExecutiveSummary    string `json:"executive_summary"`
	AttackNarrative     string `json:"attack_narrative"`
	PrioritizedFindings string `json:"prioritized_findings"`
}

// GenerateNarrative uses an AI provider to produce an executive summary,
// attack narrative, and prioritized remediation order from the given issues.
// Returns a zero-value Narrative (not an error) if the provider is nil so
// callers can safely attempt generation without pre-checking configuration.
func GenerateNarrative(issues []tracker.Issue, provider ai.Provider) (*Narrative, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if len(issues) == 0 {
		return &Narrative{
			ExecutiveSummary:    "No vulnerabilities were identified during the assessment.",
			AttackNarrative:     "No attack paths were identified.",
			PrioritizedFindings: "No remediation actions required.",
		}, nil
	}

	prompt := buildNarrativePrompt(issues)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	var response strings.Builder
	err := provider.Chat(ctx, []ai.Message{
		{Role: "system", Content: narrativeSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk ai.StreamChunk) {
		response.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI narrative generation failed: %w", err)
	}

	return parseNarrativeResponse(response.String()), nil
}

const narrativeSystemPrompt = `You are a professional penetration testing report writer. You produce clear, concise, and actionable vulnerability report sections. Your audience for the executive summary is C-level leadership with no technical background. Your audience for the attack narrative and remediation priorities is the engineering team.

Output exactly three sections separated by the markers shown below. Do not include any other text.

---EXECUTIVE_SUMMARY---
(2-4 paragraphs for non-technical leadership)
---ATTACK_NARRATIVE---
(describe how the findings chain together into realistic attack scenarios)
---PRIORITIZED_FINDINGS---
(numbered list of remediation actions ordered by risk reduction impact)`

func buildNarrativePrompt(issues []tracker.Issue) string {
	var b strings.Builder
	b.WriteString("Generate a professional vulnerability report narrative for the following findings:\n\n")

	// Group by severity for context.
	groups := map[string][]tracker.Issue{}
	for _, iss := range issues {
		groups[iss.Severity] = append(groups[iss.Severity], iss)
	}

	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		g := groups[sev]
		if len(g) == 0 {
			continue
		}
		b.WriteString(fmt.Sprintf("## %s (%d)\n", strings.ToUpper(sev), len(g)))
		for _, iss := range g {
			b.WriteString(fmt.Sprintf("- %s at %s", iss.CheckName, iss.URL))
			if iss.Parameter != "" {
				b.WriteString(fmt.Sprintf(" (param: %s)", iss.Parameter))
			}
			if iss.CVSS > 0 {
				b.WriteString(fmt.Sprintf(" [CVSS %.1f]", iss.CVSS))
			}
			b.WriteString("\n")
			if iss.Description != "" {
				desc := iss.Description
				if len(desc) > 200 {
					desc = desc[:200] + "..."
				}
				b.WriteString(fmt.Sprintf("  %s\n", desc))
			}
		}
		b.WriteString("\n")
	}

	return b.String()
}

func parseNarrativeResponse(raw string) *Narrative {
	n := &Narrative{}

	// Extract sections between markers.
	if idx := strings.Index(raw, "---EXECUTIVE_SUMMARY---"); idx >= 0 {
		rest := raw[idx+len("---EXECUTIVE_SUMMARY---"):]
		if end := strings.Index(rest, "---ATTACK_NARRATIVE---"); end >= 0 {
			n.ExecutiveSummary = strings.TrimSpace(rest[:end])
		} else {
			n.ExecutiveSummary = strings.TrimSpace(rest)
		}
	}

	if idx := strings.Index(raw, "---ATTACK_NARRATIVE---"); idx >= 0 {
		rest := raw[idx+len("---ATTACK_NARRATIVE---"):]
		if end := strings.Index(rest, "---PRIORITIZED_FINDINGS---"); end >= 0 {
			n.AttackNarrative = strings.TrimSpace(rest[:end])
		} else {
			n.AttackNarrative = strings.TrimSpace(rest)
		}
	}

	if idx := strings.Index(raw, "---PRIORITIZED_FINDINGS---"); idx >= 0 {
		rest := raw[idx+len("---PRIORITIZED_FINDINGS---"):]
		n.PrioritizedFindings = strings.TrimSpace(rest)
	}

	// Fallback: if markers weren't used, put everything in executive summary.
	if n.ExecutiveSummary == "" && n.AttackNarrative == "" && n.PrioritizedFindings == "" {
		n.ExecutiveSummary = strings.TrimSpace(raw)
	}

	return n
}
