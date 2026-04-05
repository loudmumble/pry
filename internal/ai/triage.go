package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/loudmumble/pry/internal/scanner"
)

// TriageContext provides the application context surrounding a scanner finding
// so the AI can assess real-world severity and false-positive likelihood.
type TriageContext struct {
	Finding       scanner.Finding `json:"finding"`
	TechStack     []string        `json:"tech_stack"`      // detected from headers: "Django", "Express.js", etc.
	AuthMechanism string          `json:"auth_mechanism"`   // "Bearer", "Cookie session", "Basic", etc.
	RelatedURLs   []string        `json:"related_urls"`     // other endpoints on same host from history
}

// TriageResult is the AI's assessment of a finding's true severity.
type TriageResult struct {
	AdjustedSeverity string  `json:"adjusted_severity"`
	Confidence       float64 `json:"confidence"` // 0.0-1.0
	IsFalsePositive  bool    `json:"is_false_positive"`
	Reasoning        string  `json:"reasoning"`
}

// TriageFinding asks the AI provider to analyze a scanner finding in the context
// of the target application and return an adjusted severity assessment.
func TriageFinding(ctx context.Context, provider Provider, tc TriageContext) (*TriageResult, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if tc.Finding.CheckName == "" {
		return nil, fmt.Errorf("finding check_name is required")
	}

	prompt := buildTriagePrompt(tc)

	var responseText strings.Builder
	err := provider.Chat(ctx, []Message{
		{Role: "system", Content: triageSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk StreamChunk) {
		responseText.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI provider error: %w", err)
	}

	return parseTriageResult(responseText.String()), nil
}

const triageSystemPrompt = `You are a senior penetration tester performing triage on automated scanner findings. Given a finding and its application context, determine:
1. Whether this is a true positive or false positive
2. The real severity given the application context (critical, high, medium, low, info)
3. Your confidence level (0.0 to 1.0)
4. Your reasoning

Respond ONLY with a JSON object in this exact format, no markdown fences, no extra text:
{"adjusted_severity":"medium","confidence":0.85,"is_false_positive":false,"reasoning":"Explanation here"}`

func buildTriagePrompt(tc TriageContext) string {
	var sb strings.Builder

	sb.WriteString("Triage the following scanner finding:\n\n")
	fmt.Fprintf(&sb, "Check: %s\n", tc.Finding.CheckName)
	fmt.Fprintf(&sb, "Original Severity: %s\n", tc.Finding.Severity)
	fmt.Fprintf(&sb, "URL: %s\n", tc.Finding.URL)

	if tc.Finding.Parameter != "" {
		fmt.Fprintf(&sb, "Parameter: %s\n", tc.Finding.Parameter)
	}
	if tc.Finding.Payload != "" {
		fmt.Fprintf(&sb, "Payload: %s\n", tc.Finding.Payload)
	}
	if tc.Finding.Evidence != "" {
		fmt.Fprintf(&sb, "Evidence: %s\n", tc.Finding.Evidence)
	}
	if tc.Finding.Description != "" {
		fmt.Fprintf(&sb, "Description: %s\n", tc.Finding.Description)
	}
	if tc.Finding.CVSS > 0 {
		fmt.Fprintf(&sb, "CVSS: %.1f\n", tc.Finding.CVSS)
	}

	sb.WriteString("\nApplication Context:\n")

	if len(tc.TechStack) > 0 {
		fmt.Fprintf(&sb, "Tech Stack: %s\n", strings.Join(tc.TechStack, ", "))
	} else {
		sb.WriteString("Tech Stack: unknown\n")
	}

	if tc.AuthMechanism != "" {
		fmt.Fprintf(&sb, "Auth Mechanism: %s\n", tc.AuthMechanism)
	} else {
		sb.WriteString("Auth Mechanism: unknown\n")
	}

	if len(tc.RelatedURLs) > 0 {
		limit := len(tc.RelatedURLs)
		if limit > 20 {
			limit = 20
		}
		fmt.Fprintf(&sb, "Related endpoints on same host (%d total):\n", len(tc.RelatedURLs))
		for _, u := range tc.RelatedURLs[:limit] {
			fmt.Fprintf(&sb, "  - %s\n", u)
		}
	}

	sb.WriteString("\nIs this a true positive? What is the real severity given the application context? Why?")

	return sb.String()
}

// parseTriageResult extracts a TriageResult from the AI response.
// It tries JSON parsing first, then falls back to extracting fields from text.
func parseTriageResult(response string) *TriageResult {
	response = strings.TrimSpace(response)

	// Strip markdown code fences if present.
	response = stripCodeFences(response)

	// Try direct JSON parse.
	var result TriageResult
	if err := json.Unmarshal([]byte(response), &result); err == nil && result.AdjustedSeverity != "" {
		result.Confidence = clampConfidence(result.Confidence)
		return &result
	}

	// Try to find JSON object embedded in text.
	if start := strings.Index(response, "{"); start >= 0 {
		if end := strings.LastIndex(response, "}"); end > start {
			candidate := response[start : end+1]
			if err := json.Unmarshal([]byte(candidate), &result); err == nil && result.AdjustedSeverity != "" {
				result.Confidence = clampConfidence(result.Confidence)
				return &result
			}
		}
	}

	// Fallback: return a conservative result with the raw response as reasoning.
	return &TriageResult{
		AdjustedSeverity: "medium",
		Confidence:       0.3,
		IsFalsePositive:  false,
		Reasoning:        response,
	}
}

// stripCodeFences removes markdown ```json ... ``` wrapping from a string.
func stripCodeFences(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		}
		if strings.HasSuffix(s, "```") {
			s = s[:len(s)-3]
		}
		s = strings.TrimSpace(s)
	}
	return s
}

// clampConfidence ensures confidence is between 0.0 and 1.0.
func clampConfidence(c float64) float64 {
	if c < 0 {
		return 0
	}
	if c > 1 {
		return 1
	}
	return c
}
