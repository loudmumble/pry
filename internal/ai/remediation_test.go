package ai

import (
	"testing"

	"github.com/loudmumble/pry/internal/scanner"
)

func TestParseRemediationCode_ValidJSON(t *testing.T) {
	response := `{"language":"Python","framework":"Django","code":"from django.db import connection\ncursor = connection.cursor()\ncursor.execute('SELECT * FROM users WHERE id = %s', [user_id])","explanation":"Use parameterized queries to prevent SQL injection"}`
	rc := RemediationContext{
		Finding: scanner.Finding{CheckName: "SQL Injection"},
	}
	result := parseRemediationCode(response, rc)
	if result.Language != "Python" {
		t.Errorf("expected language 'Python', got %q", result.Language)
	}
	if result.Framework != "Django" {
		t.Errorf("expected framework 'Django', got %q", result.Framework)
	}
	if result.Code == "" {
		t.Error("expected non-empty code")
	}
	if result.Explanation == "" {
		t.Error("expected non-empty explanation")
	}
}

func TestParseRemediationCode_MarkdownFenced(t *testing.T) {
	response := "```json\n{\"language\":\"JavaScript\",\"framework\":\"Express.js\",\"code\":\"app.use(helmet())\",\"explanation\":\"Use helmet middleware\"}\n```"
	rc := RemediationContext{
		Finding: scanner.Finding{CheckName: "Missing Headers"},
	}
	result := parseRemediationCode(response, rc)
	if result.Language != "JavaScript" {
		t.Errorf("expected language 'JavaScript', got %q", result.Language)
	}
}

func TestParseRemediationCode_EmbeddedJSON(t *testing.T) {
	response := "Here's the fix:\n{\"language\":\"Java\",\"framework\":\"Spring Boot\",\"code\":\"@Query(nativeQuery=true, value=\\\"SELECT * FROM users WHERE id = :id\\\")\\nUser findById(@Param(\\\"id\\\") Long id);\",\"explanation\":\"Use named parameters\"}\nHope this helps."
	rc := RemediationContext{
		Finding: scanner.Finding{CheckName: "SQL Injection"},
	}
	result := parseRemediationCode(response, rc)
	if result.Language != "Java" {
		t.Errorf("expected language 'Java', got %q", result.Language)
	}
}

func TestParseRemediationCode_FallbackCodeBlock(t *testing.T) {
	response := "Use parameterized queries:\n```python\ncursor.execute('SELECT * FROM users WHERE id = %s', [user_id])\n```\nThis prevents SQL injection."
	rc := RemediationContext{
		Finding:           scanner.Finding{CheckName: "SQL Injection"},
		DetectedLanguage:  "Python",
		DetectedFramework: "Django",
	}
	result := parseRemediationCode(response, rc)
	if result.Language != "Python" {
		t.Errorf("expected language 'Python', got %q", result.Language)
	}
	if result.Framework != "Django" {
		t.Errorf("expected framework 'Django', got %q", result.Framework)
	}
	if result.Code == "" {
		t.Error("expected non-empty code from fallback")
	}
}

func TestParseRemediationCode_FallbackNoCode(t *testing.T) {
	response := "You should use prepared statements instead of string concatenation."
	rc := RemediationContext{
		Finding: scanner.Finding{CheckName: "SQL Injection"},
	}
	result := parseRemediationCode(response, rc)
	if result.Language != "unknown" {
		t.Errorf("expected language 'unknown', got %q", result.Language)
	}
	if result.Code != response {
		t.Errorf("expected raw response as code fallback")
	}
}

func TestBuildRemediationPrompt_Full(t *testing.T) {
	rc := RemediationContext{
		Finding: scanner.Finding{
			CheckName:   "SQL Injection",
			Severity:    scanner.SeverityHigh,
			URL:         "https://example.com/api/users",
			Parameter:   "id",
			Payload:     "' OR 1=1 --",
			Evidence:    "MySQL error in response",
			Description: "SQL injection via user ID",
			Remediation: "Use parameterized queries",
		},
		DetectedFramework: "Django",
		DetectedLanguage:  "Python",
	}

	prompt := buildRemediationPrompt(rc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
	if len(prompt) < 50 {
		t.Errorf("prompt too short: %d chars", len(prompt))
	}
}

func TestBuildRemediationPrompt_Minimal(t *testing.T) {
	rc := RemediationContext{
		Finding: scanner.Finding{
			CheckName: "XSS",
			Severity:  scanner.SeverityMedium,
			URL:       "https://example.com",
		},
	}

	prompt := buildRemediationPrompt(rc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
}

func TestExtractCodeBlock(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "fenced block",
			input:    "text\n```python\nprint('hello')\n```\nmore text",
			expected: "print('hello')",
		},
		{
			name:     "no fences",
			input:    "just plain text",
			expected: "just plain text",
		},
		{
			name:     "empty fenced block",
			input:    "```\n```",
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractCodeBlock(tt.input)
			if got != tt.expected {
				t.Errorf("extractCodeBlock() = %q, want %q", got, tt.expected)
			}
		})
	}
}
