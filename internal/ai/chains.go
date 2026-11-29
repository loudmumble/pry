package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/loudmumble/pry/internal/scanner"
)

// ChainContext provides the set of findings and host topology for attack chain discovery.
type ChainContext struct {
	Findings []scanner.Finding   `json:"findings"`
	HostMap  map[string][]string `json:"host_map"` // host -> endpoints
}

// AttackChain describes a multi-step attack path combining multiple findings.
type AttackChain struct {
	Name         string   `json:"name"`
	Steps        []string `json:"steps"`
	Impact       string   `json:"impact"`
	CombinedCVSS float64  `json:"combined_cvss"`
	Findings     []string `json:"finding_ids"` // which findings are used
}

// DiscoverChains asks the AI provider to identify multi-step attack chains
// from a set of scanner findings grouped by host.
func DiscoverChains(ctx context.Context, provider Provider, cc ChainContext) ([]AttackChain, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if len(cc.Findings) == 0 {
		return nil, fmt.Errorf("at least one finding is required")
	}

	prompt := buildChainsPrompt(cc)

	var responseText strings.Builder
	err := provider.Chat(ctx, []Message{
		{Role: "system", Content: chainsSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk StreamChunk) {
		responseText.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI provider error: %w", err)
	}

	return parseChains(responseText.String()), nil
}

const chainsSystemPrompt = `You are a senior penetration tester analyzing scanner findings to identify multi-step attack chains. An attack chain combines two or more individual vulnerabilities into a more impactful exploit path.

Examples of attack chains:
- SSRF + cloud metadata endpoint = AWS credential theft
- XSS + CSRF token leak = account takeover
- SQL injection + file write = remote code execution
- Open redirect + OAuth flow = token theft
- IDOR + privilege escalation = admin access

Respond ONLY with a JSON array of chain objects, no markdown fences, no extra text:
[{"name":"Chain name","steps":["Step 1","Step 2"],"impact":"What an attacker achieves","combined_cvss":9.1,"finding_ids":["finding-0","finding-1"]}]

If no meaningful chains exist, respond with an empty array: []`

func buildChainsPrompt(cc ChainContext) string {
	var sb strings.Builder

	sb.WriteString("Analyze these findings for multi-step attack chains:\n\n")

	for i, f := range cc.Findings {
		fmt.Fprintf(&sb, "finding-%d:\n", i)
		fmt.Fprintf(&sb, "  Check: %s\n", f.CheckName)
		fmt.Fprintf(&sb, "  Severity: %s\n", f.Severity)
		fmt.Fprintf(&sb, "  URL: %s\n", f.URL)
		if f.Parameter != "" {
			fmt.Fprintf(&sb, "  Parameter: %s\n", f.Parameter)
		}
		if f.Description != "" {
			fmt.Fprintf(&sb, "  Description: %s\n", f.Description)
		}
		sb.WriteString("\n")
	}

	if len(cc.HostMap) > 0 {
		sb.WriteString("Host topology:\n")
		for host, endpoints := range cc.HostMap {
			fmt.Fprintf(&sb, "  %s:\n", host)
			limit := len(endpoints)
			if limit > 20 {
				limit = 20
			}
			for _, ep := range endpoints[:limit] {
				fmt.Fprintf(&sb, "    - %s\n", ep)
			}
		}
		sb.WriteString("\n")
	}

	sb.WriteString("Identify all possible multi-step attack chains. For each chain, reference findings by their finding-N ID.")

	return sb.String()
}

// parseChains extracts attack chains from the AI response.
func parseChains(response string) []AttackChain {
	response = strings.TrimSpace(response)
	response = stripCodeFences(response)

	// Try direct JSON array parse.
	var chains []AttackChain
	if err := json.Unmarshal([]byte(response), &chains); err == nil {
		return chains
	}

	// Try to find JSON array embedded in text.
	if start := strings.Index(response, "["); start >= 0 {
		if end := strings.LastIndex(response, "]"); end > start {
			candidate := response[start : end+1]
			if err := json.Unmarshal([]byte(candidate), &chains); err == nil {
				return chains
			}
		}
	}

	// Fallback: return empty slice.
	return nil
}
