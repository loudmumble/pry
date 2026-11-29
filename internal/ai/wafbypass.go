package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// WAFBypassContext provides the context for generating WAF bypass payloads.
type WAFBypassContext struct {
	TargetURL      string `json:"target_url"`
	BlockedPayload string `json:"blocked_payload"`
	WAFProduct     string `json:"waf_product"`    // "Cloudflare", "ModSecurity", "AWS WAF", etc.
	BlockResponse  string `json:"block_response"` // the WAF's block page content (first 500 chars)
	VulnType       string `json:"vuln_type"`      // "xss", "sqli", etc.
}

// WAFBypass contains WAF-specific bypass payloads and the technique explanation.
type WAFBypass struct {
	Payloads  []string `json:"payloads"`
	Technique string   `json:"technique"` // explanation of bypass approach
}

// GenerateWAFBypasses asks the AI provider to generate payloads that bypass
// a specific WAF product for a given vulnerability type.
func GenerateWAFBypasses(ctx context.Context, provider Provider, wc WAFBypassContext) (*WAFBypass, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if wc.VulnType == "" {
		return nil, fmt.Errorf("vuln_type is required")
	}

	prompt := buildWAFBypassPrompt(wc)

	var responseText strings.Builder
	err := provider.Chat(ctx, []Message{
		{Role: "system", Content: wafBypassSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk StreamChunk) {
		responseText.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI provider error: %w", err)
	}

	return parseWAFBypass(responseText.String()), nil
}

const wafBypassSystemPrompt = `You are a WAF bypass specialist for authorized penetration testing. Given a blocked payload, WAF product, and vulnerability type, generate alternative payloads that evade the WAF while still exploiting the vulnerability.

Respond ONLY with a JSON object in this exact format, no markdown fences, no extra text:
{"payloads":["payload1","payload2","payload3"],"technique":"Explanation of the bypass technique used"}`

func buildWAFBypassPrompt(wc WAFBypassContext) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "Generate WAF bypass payloads for %s testing:\n\n", wc.VulnType)
	fmt.Fprintf(&sb, "Target URL: %s\n", wc.TargetURL)
	fmt.Fprintf(&sb, "Vulnerability type: %s\n", wc.VulnType)

	if wc.BlockedPayload != "" {
		fmt.Fprintf(&sb, "Blocked payload: %s\n", wc.BlockedPayload)
	}

	if wc.WAFProduct != "" {
		fmt.Fprintf(&sb, "WAF product: %s\n", wc.WAFProduct)
	} else {
		sb.WriteString("WAF product: unknown (use generic evasion techniques)\n")
	}

	if wc.BlockResponse != "" {
		resp := wc.BlockResponse
		if len(resp) > 500 {
			resp = resp[:500]
		}
		fmt.Fprintf(&sb, "WAF block response (first %d chars):\n%s\n", len(resp), resp)
	}

	sb.WriteString("\nRequirements:\n")
	sb.WriteString("- Generate 5-10 bypass payloads that evade the WAF\n")
	sb.WriteString("- Use encoding, case variation, alternative syntax, and obfuscation\n")
	sb.WriteString("- Each payload must still trigger the target vulnerability\n")
	sb.WriteString("- Explain the bypass technique used\n")

	return sb.String()
}

// parseWAFBypass extracts a WAFBypass from the AI response.
func parseWAFBypass(response string) *WAFBypass {
	response = strings.TrimSpace(response)
	response = stripCodeFences(response)

	// Try direct JSON parse.
	var result WAFBypass
	if err := json.Unmarshal([]byte(response), &result); err == nil && len(result.Payloads) > 0 {
		return &result
	}

	// Try to find JSON object embedded in text.
	if start := strings.Index(response, "{"); start >= 0 {
		if end := strings.LastIndex(response, "}"); end > start {
			candidate := response[start : end+1]
			if err := json.Unmarshal([]byte(candidate), &result); err == nil && len(result.Payloads) > 0 {
				return &result
			}
		}
	}

	// Fallback: treat lines as payloads (same approach as parsePayloads).
	payloads := parsePayloads(response)
	technique := ""
	if len(payloads) == 0 {
		// Nothing parseable -- return the raw response as technique note.
		technique = response
	}

	return &WAFBypass{
		Payloads:  payloads,
		Technique: technique,
	}
}
