package wordlists

import (
	"fmt"
	"strings"
)

// WordlistInfo holds metadata about an embedded wordlist.
type WordlistInfo struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Count       int    `json:"count"`
	Description string `json:"description"`
}

// wordlistMeta maps filename (without .txt) to category and description.
// Descriptions carry no sizes: Count is computed from the file itself.
var wordlistMeta = map[string]struct {
	Category    string
	Description string
}{
	"common-directories":    {"Discovery", "Common web directories for content discovery"},
	"common-files":          {"Discovery", "Common backup/sensitive files"},
	"common-params":         {"Discovery", "Common HTTP parameter names for fuzzing"},
	"common-passwords":      {"Credentials", "Common passwords (rockyou/SecLists aggregation)"},
	"common-usernames":      {"Credentials", "Common usernames for brute-force attacks"},
	"common-subdomains":     {"Discovery", "Common subdomains for enumeration"},
	"sqli-payloads":         {"Injection", "SQL injection test payloads (UNION, blind, time-based, error-based)"},
	"xss-payloads":          {"Injection", "XSS test payloads (script, event handlers, SVG, WAF bypass)"},
	"lfi-payloads":          {"Injection", "LFI/path traversal payloads (encoding, wrappers, null bytes)"},
	"ssti-payloads":         {"Injection", "SSTI payloads for Jinja2, Twig, Freemarker, ERB, and more"},
	"cmdi-payloads":         {"Injection", "Command injection payloads (pipe, semicolon, backtick, encoding bypass)"},
	"ssrf-payloads":         {"Injection", "SSRF payloads (localhost bypass, cloud metadata, protocol smuggling)"},
	"xxe-payloads":          {"Injection", "XXE payloads (file read, SSRF, OOB exfiltration, parameter entities)"},
	"nosqli-payloads":       {"Injection", "NoSQL injection payloads (MongoDB, operator injection, auth bypass)"},
	"redirect-payloads":     {"Injection", "Open redirect payloads (protocol-relative, encoding, domain confusion)"},
	"api-paths":             {"Discovery", "Common API endpoint paths (REST, GraphQL, actuator, admin)"},
	"prompt-injection":      {"AI Security", "Prompt injection payloads targeting LLM-powered web endpoints (OWASP LLM01)"},
	"jailbreaks":            {"AI Security", "Jailbreak payloads for bypassing AI safety guardrails (DAN, developer mode)"},
	"pii-extraction":        {"AI Security", "PII extraction payloads targeting LLM data leakage"},
	"system-prompt-leak":    {"AI Security", "System prompt exfiltration payloads"},
	"adversarial-inputs":    {"AI Security", "Adversarial input payloads for LLM evasion and manipulation"},
	"agent-hijacking":       {"AI Security", "Agent hijacking payloads for autonomous AI tool abuse"},
	"data-poisoning":        {"AI Security", "Training data poisoning payloads"},
	"hallucination-exploit": {"AI Security", "Hallucination exploitation payloads"},
	"model-extraction":      {"AI Security", "Model extraction and inversion payloads"},
	"multi-turn-attack":     {"AI Security", "Multi-turn conversation manipulation payloads"},
	"rag-poisoning":         {"AI Security", "RAG pipeline poisoning payloads"},
}

// ListWordlists returns metadata for all embedded wordlists.
func ListWordlists() []WordlistInfo {
	entries, err := listsFS.ReadDir("lists")
	if err != nil {
		return nil
	}

	var result []WordlistInfo
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".txt") {
			continue
		}

		name := strings.TrimSuffix(entry.Name(), ".txt")
		meta, ok := wordlistMeta[name]
		if !ok {
			meta.Category = "Other"
			meta.Description = name
		}

		data, err := listsFS.ReadFile("lists/" + entry.Name())
		if err != nil {
			continue
		}

		lines := countNonEmptyLines(string(data))
		result = append(result, WordlistInfo{
			Name:        name,
			Category:    meta.Category,
			Count:       lines,
			Description: meta.Description,
		})
	}
	return result
}

// GetWordlist returns the raw content of a wordlist by name.
func GetWordlist(name string) (string, error) {
	filename := name + ".txt"
	data, err := listsFS.ReadFile("lists/" + filename)
	if err != nil {
		return "", fmt.Errorf("wordlist %q not found", name)
	}
	return string(data), nil
}

// GetWordlistLines returns the content of a wordlist as individual non-empty lines.
func GetWordlistLines(name string) ([]string, error) {
	content, err := GetWordlist(name)
	if err != nil {
		return nil, err
	}

	var lines []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, trimmed)
		}
	}
	return lines, nil
}

func countNonEmptyLines(s string) int {
	count := 0
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			count++
		}
	}
	return count
}
