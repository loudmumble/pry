package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/loudmumble/pry/internal/scanner"
)

type POCReport struct {
	CurlCommand       string   `json:"curl_command"`
	Steps             []string `json:"steps"`
	Impact            string   `json:"impact"`
	Remediation       string   `json:"remediation"`
	CritiqueVerified  bool     `json:"critique_verified"`
}

type POCContext struct {
	Finding     scanner.Finding `json:"finding"`
	Validation  string          `json:"validation"`
	Evidence    string          `json:"evidence"`
}

func GeneratePOC(ctx context.Context, provider Provider, pocCtx POCContext) (*POCReport, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if pocCtx.Finding.URL == "" {
		return nil, fmt.Errorf("finding URL is required")
	}

	prompt := buildPOCPrompt(pocCtx)

	var responseText strings.Builder
	err := provider.Chat(ctx, []Message{
		{Role: "system", Content: pocSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk StreamChunk) {
		responseText.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI provider error: %w", err)
	}

	return parsePOCResponse(responseText.String()), nil
}

const pocSystemPrompt = `You are a penetration tester generating proof-of-concept (PoC) documentation for security vulnerabilities found during bug bounty hunting. Generate a professional, reproducible PoC report.

Respond ONLY with a JSON object in this exact format, no markdown fences, no extra text:
{"curl_command":"curl ...","steps":["step1","step2",...],"impact":"detailed impact assessment","remediation":"specific fix recommendation"}`

func buildPOCPrompt(pocCtx POCContext) string {
	var sb strings.Builder

	sb.WriteString("Generate a proof-of-concept report for this vulnerability:\n\n")
	fmt.Fprintf(&sb, "Vulnerability: %s\n", pocCtx.Finding.CheckName)
	fmt.Fprintf(&sb, "Severity: %s\n", pocCtx.Finding.Severity)
	fmt.Fprintf(&sb, "URL: %s\n", pocCtx.Finding.URL)

	if pocCtx.Finding.Parameter != "" {
		fmt.Fprintf(&sb, "Parameter: %s\n", pocCtx.Finding.Parameter)
	}
	if pocCtx.Finding.Payload != "" {
		fmt.Fprintf(&sb, "Payload: %s\n", pocCtx.Finding.Payload)
	}
	if pocCtx.Finding.Evidence != "" {
		fmt.Fprintf(&sb, "Evidence: %s\n", pocCtx.Finding.Evidence)
	}
	if pocCtx.Validation != "" {
		fmt.Fprintf(&sb, "Validation: %s\n", pocCtx.Validation)
	}
	if pocCtx.Evidence != "" {
		fmt.Fprintf(&sb, "Additional Evidence: %s\n", pocCtx.Evidence)
	}

	sb.WriteString("\nRequirements:\n")
	sb.WriteString("1. curl_command: A single curl command that reproduces the vulnerability\n")
	sb.WriteString("2. steps: Array of 3-5 step-by-step instructions for manual reproduction\n")
	sb.WriteString("3. impact: What can an attacker achieve? (data access, privilege escalation, etc.)\n")
	sb.WriteString("4. remediation: Specific code/config fix recommendation\n")

	return sb.String()
}

func parsePOCResponse(response string) *POCReport {
	response = strings.TrimSpace(response)

	if strings.HasPrefix(response, "```json") {
		response = strings.TrimPrefix(response, "```json")
		response = strings.TrimSuffix(response, "```")
		response = strings.TrimSpace(response)
	}

	if strings.HasPrefix(response, "```") {
		response = strings.TrimPrefix(response, "```")
		response = strings.TrimSuffix(response, "```")
		response = strings.TrimSpace(response)
	}

	var report POCReport
	if err := json.Unmarshal([]byte(response), &report); err != nil {
		return &POCReport{
			CurlCommand: "Failed to parse AI response",
			Steps:       []string{"Manual reproduction required"},
			Impact:      "Unable to assess from AI response",
			Remediation: "Review vulnerability manually",
		}
	}

	return &report
}
