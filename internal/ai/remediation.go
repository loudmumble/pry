package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/loudmumble/pry/internal/scanner"
)

// RemediationContext provides the finding and detected technology stack
// for generating framework-specific remediation code.
type RemediationContext struct {
	Finding           scanner.Finding `json:"finding"`
	DetectedFramework string          `json:"detected_framework"` // "Django", "Express.js", "Spring Boot", "Laravel", etc.
	DetectedLanguage  string          `json:"detected_language"`  // "Python", "JavaScript", "Java", "PHP", etc.
}

// RemediationCode contains a framework-specific code fix and explanation.
type RemediationCode struct {
	Language    string `json:"language"`
	Framework   string `json:"framework"`
	Code        string `json:"code"`
	Explanation string `json:"explanation"`
}

// GenerateRemediation asks the AI provider to produce a framework-specific
// code fix for a given scanner finding.
func GenerateRemediation(ctx context.Context, provider Provider, rc RemediationContext) (*RemediationCode, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if rc.Finding.CheckName == "" {
		return nil, fmt.Errorf("finding check_name is required")
	}

	prompt := buildRemediationPrompt(rc)

	var responseText strings.Builder
	err := provider.Chat(ctx, []Message{
		{Role: "system", Content: remediationSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk StreamChunk) {
		responseText.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI provider error: %w", err)
	}

	return parseRemediationCode(responseText.String(), rc), nil
}

const remediationSystemPrompt = `You are a senior application security engineer generating remediation code for vulnerabilities found during penetration testing. Generate production-ready fix code specific to the detected framework and language.

Respond ONLY with a JSON object in this exact format, no markdown fences, no extra text:
{"language":"Python","framework":"Django","code":"# remediation code here","explanation":"Why this fix works"}`

func buildRemediationPrompt(rc RemediationContext) string {
	var sb strings.Builder

	sb.WriteString("Generate a remediation code fix for this vulnerability:\n\n")
	fmt.Fprintf(&sb, "Vulnerability: %s\n", rc.Finding.CheckName)
	fmt.Fprintf(&sb, "Severity: %s\n", rc.Finding.Severity)
	fmt.Fprintf(&sb, "URL: %s\n", rc.Finding.URL)

	if rc.Finding.Parameter != "" {
		fmt.Fprintf(&sb, "Vulnerable Parameter: %s\n", rc.Finding.Parameter)
	}
	if rc.Finding.Payload != "" {
		fmt.Fprintf(&sb, "Payload Used: %s\n", rc.Finding.Payload)
	}
	if rc.Finding.Evidence != "" {
		fmt.Fprintf(&sb, "Evidence: %s\n", rc.Finding.Evidence)
	}
	if rc.Finding.Description != "" {
		fmt.Fprintf(&sb, "Description: %s\n", rc.Finding.Description)
	}
	if rc.Finding.Remediation != "" {
		fmt.Fprintf(&sb, "Scanner Remediation Hint: %s\n", rc.Finding.Remediation)
	}

	sb.WriteString("\nTarget Technology:\n")

	if rc.DetectedLanguage != "" {
		fmt.Fprintf(&sb, "Language: %s\n", rc.DetectedLanguage)
	} else {
		sb.WriteString("Language: unknown (provide a general-purpose fix)\n")
	}
	if rc.DetectedFramework != "" {
		fmt.Fprintf(&sb, "Framework: %s\n", rc.DetectedFramework)
	} else {
		sb.WriteString("Framework: unknown\n")
	}

	sb.WriteString("\nProvide production-ready code that fixes this vulnerability. The code should be a drop-in replacement or addition, not a full application rewrite.")

	return sb.String()
}

// parseRemediationCode extracts a RemediationCode from the AI response.
func parseRemediationCode(response string, rc RemediationContext) *RemediationCode {
	response = strings.TrimSpace(response)
	response = stripCodeFences(response)

	// Try direct JSON parse.
	var result RemediationCode
	if err := json.Unmarshal([]byte(response), &result); err == nil && result.Code != "" {
		return &result
	}

	// Try to find JSON object embedded in text.
	if start := strings.Index(response, "{"); start >= 0 {
		if end := strings.LastIndex(response, "}"); end > start {
			candidate := response[start : end+1]
			if err := json.Unmarshal([]byte(candidate), &result); err == nil && result.Code != "" {
				return &result
			}
		}
	}

	// Fallback: extract code block from response and wrap it.
	code := extractCodeBlock(response)
	lang := rc.DetectedLanguage
	if lang == "" {
		lang = "unknown"
	}
	framework := rc.DetectedFramework
	if framework == "" {
		framework = "unknown"
	}

	return &RemediationCode{
		Language:    lang,
		Framework:   framework,
		Code:        code,
		Explanation: response,
	}
}

// extractCodeBlock finds the first fenced code block in the response.
// If none found, returns the full response as-is.
func extractCodeBlock(s string) string {
	start := strings.Index(s, "```")
	if start < 0 {
		return s
	}
	// Skip the opening fence line.
	bodyStart := strings.Index(s[start:], "\n")
	if bodyStart < 0 {
		return s
	}
	bodyStart += start + 1

	end := strings.Index(s[bodyStart:], "```")
	if end < 0 {
		return s[bodyStart:]
	}

	return strings.TrimSpace(s[bodyStart : bodyStart+end])
}
