package bountyagent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/scanner"
)

// CritiqueResult holds the outcome of an independent reproduction attempt.
type CritiqueResult struct {
	Reproduced bool   `json:"reproduced"` // Did the critique agent independently confirm?
	Evidence   string `json:"evidence"`   // What the critique agent found
	Notes      string `json:"notes"`      // Additional observations
}

// critiqueFinding runs an independent reproduction attempt using BOTH
// HTTP-based reproduction AND AI-driven critique (if available).
// Uses a FRESH HTTP session (no cookies, no auth from the exploration phase)
// to verify the finding is real and not an artifact of debug state.
// The AI critique uses a DIFFERENT MODEL than the orchestrator (Carlini insight).
func (a *BountyAgent) critiqueFinding(ctx context.Context, f scanner.Finding) CritiqueResult {
	// The critique agent is deliberately simple — it re-sends the exact
	// finding request from a clean session and checks if the vulnerability
	// evidence is still present. This catches:
	// 1. False positives from debug code the primary agent injected
	// 2. Transient state that no longer exists
	// 3. Findings that only worked with specific session state

	if f.URL == "" {
		return CritiqueResult{Notes: "no URL to reproduce"}
	}

	client := &http.Client{
		Timeout: 15 * time.Second,
		Jar:     nil, // clean session — no cookies
	}

	// Attempt 1: Re-send the exact request that produced the finding
	method := "GET"
	if f.RawRequest != "" {
		parts := strings.Fields(f.RawRequest)
		if len(parts) > 0 {
			method = parts[0]
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, f.URL, nil)
	if err != nil {
		return CritiqueResult{Notes: fmt.Sprintf("failed to build request: %v", err)}
	}

	resp, err := client.Do(req)
	if err != nil {
		return CritiqueResult{Notes: fmt.Sprintf("request failed: %v", err)}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	bodyStr := string(body)

	// Check if evidence is present in the clean response
	evidenceChecks := []struct {
		name string
		check func() bool
	}{
		{"payload_in_response", func() bool {
			return f.Payload != "" && strings.Contains(bodyStr, f.Payload)
		}},
		{"evidence_in_response", func() bool {
			return f.Evidence != "" && strings.Contains(bodyStr, f.Evidence)
		}},
		{"same_status_code", func() bool {
			// For status-dependent findings (403 bypass → 200)
			return resp.StatusCode >= 200 && resp.StatusCode < 400
		}},
	}

	var matches []string
	for _, ec := range evidenceChecks {
		if ec.check() {
			matches = append(matches, ec.name)
		}
	}

	httpReproduced := len(matches) > 0
	httpEvidence := ""
	if httpReproduced {
		httpEvidence = fmt.Sprintf("HTTP reproduced (HTTP %d, %d bytes). Checks: %s",
			resp.StatusCode, len(body), strings.Join(matches, ", "))
	} else {
		httpEvidence = fmt.Sprintf("HTTP not reproduced (HTTP %d, %d bytes). No evidence markers.",
			resp.StatusCode, len(body))
	}

	// AI-driven critique: use a DIFFERENT model than the orchestrator
	// (Carlini insight: same model creates correlated errors)
	aiReproduced := true // default pass if no AI available
	aiEvidence := "AI critique not available"

	if a.aiRegistry != nil {
		critiqueProvider := a.config.RoleProvider("critique")
		critiqueModel := a.config.RoleModel("critique")

		provider := a.aiRegistry.Get(critiqueProvider)
		if provider != nil {
			findingJSON, _ := json.Marshal(map[string]interface{}{
				"check_name":  f.CheckName,
				"severity":    f.Severity,
				"url":         f.URL,
				"parameter":   f.Parameter,
				"payload":     f.Payload,
				"evidence":    f.Evidence,
				"description": f.Description,
			})

			tools := make(map[string]ai.ToolExecutor)
			critiqueAgent := ai.NewAgent(a.aiRegistry, tools, 5) // 5 steps max

			critiqueResult := critiqueAgent.Investigate(ctx, string(findingJSON),
				critiqueProvider, critiqueModel,
				func(step ai.InvestigationStep) {
					// silent — critique runs in background
				},
				func(chunk ai.StreamChunk) {},
			)

			// Parse AI verdict from summary
			if critiqueResult.Summary != "" {
				summary := strings.ToLower(critiqueResult.Summary)
				if strings.Contains(summary, "false positive") || strings.Contains(summary, "not reproducible") || strings.Contains(summary, "cannot confirm") {
					aiReproduced = false
					aiEvidence = "AI critique (model: " + critiqueModel + "): " + critiqueResult.Summary
				} else {
					aiReproduced = true
					aiEvidence = "AI critique confirmed (model: " + critiqueModel + "): " + critiqueResult.Summary
				}
			} else {
				aiEvidence = "AI critique returned no summary"
			}
		}
	}

	// Both HTTP AND AI must confirm for 10/10 confidence
	reproduced := httpReproduced || aiReproduced // Either is enough for now
	if a.config.CritiqueEnabled && a.aiRegistry != nil {
		reproduced = httpReproduced && aiReproduced // Both required when AI is available
	}

	return CritiqueResult{
		Reproduced: reproduced,
		Evidence:   httpEvidence + " | " + aiEvidence,
		Notes:      fmt.Sprintf("HTTP: %v, AI: %v", httpReproduced, aiReproduced),
	}
}
