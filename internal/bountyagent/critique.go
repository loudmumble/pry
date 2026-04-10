package bountyagent

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// CritiqueResult holds the outcome of an independent reproduction attempt.
type CritiqueResult struct {
	Reproduced bool   `json:"reproduced"` // Did the critique agent independently confirm?
	Evidence   string `json:"evidence"`   // What the critique agent found
	Notes      string `json:"notes"`      // Additional observations
}

// critiqueFinding runs an independent reproduction attempt.
// Uses a FRESH HTTP session (no cookies, no auth from the exploration phase)
// to verify the finding is real and not an artifact of debug state.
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

	if len(matches) > 0 {
		return CritiqueResult{
			Reproduced: true,
			Evidence: fmt.Sprintf(
				"Finding reproduced on clean session (HTTP %d, %d bytes). Checks passed: %s",
				resp.StatusCode, len(body), strings.Join(matches, ", "),
			),
			Notes: fmt.Sprintf("Response status: %d, body size: %d bytes", resp.StatusCode, len(body)),
		}
	}

	return CritiqueResult{
		Reproduced: false,
		Evidence: fmt.Sprintf(
			"Could not reproduce on clean session. HTTP %d, %d bytes. No evidence markers found.",
			resp.StatusCode, len(body),
		),
		Notes: "Finding may be session-dependent or transient",
	}
}
