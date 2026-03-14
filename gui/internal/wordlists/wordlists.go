package wordlists

import (
	"fmt"
	"path/filepath"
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
var wordlistMeta = map[string]struct {
	Category    string
	Description string
}{
	"common-directories": {"Discovery", "Top 500 common web directories for content discovery"},
	"common-files":       {"Discovery", "Top 300 common backup/sensitive files"},
	"common-params":      {"Discovery", "Top 300 common HTTP parameter names for fuzzing"},
	"common-passwords":   {"Credentials", "Top 500 common passwords (rockyou/SecLists aggregation)"},
	"common-usernames":   {"Credentials", "Top 200 common usernames for brute-force attacks"},
	"common-subdomains":  {"Discovery", "Top 300 common subdomains for enumeration"},
	"sqli-payloads":      {"Injection", "150+ SQL injection test payloads (UNION, blind, time-based, error-based)"},
	"xss-payloads":       {"Injection", "150+ XSS test payloads (script, event handlers, SVG, WAF bypass)"},
	"lfi-payloads":       {"Injection", "100+ LFI/path traversal payloads (encoding, wrappers, null bytes)"},
	"ssti-payloads":      {"Injection", "80+ SSTI payloads for Jinja2, Twig, Freemarker, ERB, and more"},
	"api-paths":          {"Discovery", "200+ common API endpoint paths (REST, GraphQL, actuator, admin)"},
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

		data, err := listsFS.ReadFile(filepath.Join("lists", entry.Name()))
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
	data, err := listsFS.ReadFile(filepath.Join("lists", filename))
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
