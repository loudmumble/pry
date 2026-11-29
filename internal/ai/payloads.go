package ai

import (
	"context"
	"fmt"
	"strings"
)

// PayloadContext provides information about the target for generating
// context-aware security testing payloads.
type PayloadContext struct {
	TargetURL   string `json:"target_url"`
	Parameter   string `json:"parameter"`
	VulnType    string `json:"vuln_type"`    // "xss", "sqli", "cmdi", "ssrf", "ssti", "path_traversal", etc.
	WAFDetected string `json:"waf_detected"` // "cloudflare", "akamai", "modsecurity", etc. (empty if none)
	Reflection  string `json:"reflection"`   // How input is reflected: "html", "attribute", "js", "json", "header", etc.
}

// GeneratePayloads asks the AI provider to generate targeted security payloads
// based on the given context. Returns up to 10 payloads as a string slice.
func GeneratePayloads(ctx context.Context, provider Provider, pctx PayloadContext) ([]string, error) {
	if provider == nil {
		return nil, fmt.Errorf("no AI provider configured")
	}
	if pctx.VulnType == "" {
		return nil, fmt.Errorf("vuln_type is required")
	}

	prompt := buildPayloadPrompt(pctx)

	var responseText strings.Builder
	err := provider.Chat(ctx, []Message{
		{Role: "system", Content: payloadSystemPrompt},
		{Role: "user", Content: prompt},
	}, "", func(chunk StreamChunk) {
		responseText.WriteString(chunk.Content)
	})
	if err != nil {
		return nil, fmt.Errorf("AI provider error: %w", err)
	}

	return parsePayloads(responseText.String()), nil
}

const payloadSystemPrompt = `You are a web application security payload generator for authorized penetration testing. When given a vulnerability context, generate exactly 10 targeted payloads. Output ONLY the payloads, one per line, with no numbering, no explanations, no markdown formatting. Each line should be a raw payload ready to inject.`

func buildPayloadPrompt(pctx PayloadContext) string {
	var sb strings.Builder

	fmt.Fprintf(&sb, "Generate 10 %s payloads for the following context:\n\n", pctx.VulnType)
	fmt.Fprintf(&sb, "Target URL: %s\n", pctx.TargetURL)
	fmt.Fprintf(&sb, "Parameter: %s\n", pctx.Parameter)
	fmt.Fprintf(&sb, "Vulnerability type: %s\n", pctx.VulnType)

	if pctx.WAFDetected != "" {
		fmt.Fprintf(&sb, "WAF detected: %s (payloads MUST bypass this WAF)\n", pctx.WAFDetected)
	}

	if pctx.Reflection != "" {
		fmt.Fprintf(&sb, "Input reflection context: %s\n", pctx.Reflection)
	}

	sb.WriteString("\nRequirements:\n")

	switch strings.ToLower(pctx.VulnType) {
	case "xss":
		sb.WriteString("- Mix of event handler-based, tag-based, and encoding-bypass payloads\n")
		sb.WriteString("- Include polyglot payloads that work in multiple contexts\n")
		if pctx.WAFDetected != "" {
			sb.WriteString("- Use case variation, encoding, and obfuscation to evade the WAF\n")
		}
	case "sqli":
		sb.WriteString("- Include UNION-based, boolean blind, time-based blind, and error-based payloads\n")
		sb.WriteString("- Target common databases: MySQL, PostgreSQL, MSSQL, SQLite\n")
		if pctx.WAFDetected != "" {
			sb.WriteString("- Use comments, case variation, and alternative syntax to evade the WAF\n")
		}
	case "cmdi":
		sb.WriteString("- Include command chaining (;, |, ||, &&), command substitution ($(), ``)\n")
		sb.WriteString("- Mix Linux and Windows payloads\n")
		sb.WriteString("- Include time-based blind variants (sleep, ping -c)\n")
	case "ssrf":
		sb.WriteString("- Include localhost bypasses (127.0.0.1, 0, [::1], 0x7f000001)\n")
		sb.WriteString("- Include URL scheme variants (file://, gopher://, dict://)\n")
		sb.WriteString("- Include DNS rebinding and redirect-based payloads\n")
	case "ssti":
		sb.WriteString("- Target common template engines: Jinja2, Twig, Freemarker, Velocity, Mako\n")
		sb.WriteString("- Include detection payloads ({{7*7}}, ${7*7}) and RCE payloads\n")
	case "path_traversal":
		sb.WriteString("- Include ../ sequences with various encodings (URL, double-URL, UTF-8)\n")
		sb.WriteString("- Target /etc/passwd (Linux) and C:\\Windows\\win.ini (Windows)\n")
		sb.WriteString("- Include null byte and truncation techniques\n")
	default:
		fmt.Fprintf(&sb, "- Generate payloads appropriate for %s vulnerability testing\n", pctx.VulnType)
		sb.WriteString("- Include both detection and exploitation payloads\n")
	}

	sb.WriteString("\nOutput exactly 10 payloads, one per line, raw and ready to inject.")

	return sb.String()
}

// parsePayloads extracts individual payloads from the AI response.
// It splits on newlines, strips numbering prefixes, and filters empty lines.
func parsePayloads(response string) []string {
	lines := strings.Split(response, "\n")
	payloads := make([]string, 0, 10)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Strip common numbering prefixes like "1. ", "1) ", "- ", "* "
		if len(line) > 2 {
			for i, c := range line {
				if c == '.' || c == ')' {
					if i > 0 && i < 4 {
						candidate := strings.TrimSpace(line[i+1:])
						if candidate != "" {
							line = candidate
						}
					}
					break
				}
				if c < '0' || c > '9' {
					break
				}
			}
		}
		if strings.HasPrefix(line, "- ") {
			line = line[2:]
		}
		if strings.HasPrefix(line, "* ") {
			line = line[2:]
		}

		// Strip markdown code backticks wrapping the payload.
		if strings.HasPrefix(line, "`") && strings.HasSuffix(line, "`") {
			line = strings.Trim(line, "`")
		}

		if line != "" {
			payloads = append(payloads, line)
		}

		if len(payloads) >= 10 {
			break
		}
	}

	return payloads
}
