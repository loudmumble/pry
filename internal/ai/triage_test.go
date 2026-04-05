package ai

import (
	"testing"

	"github.com/loudmumble/pry/internal/scanner"
)

func TestParseTriageResult_ValidJSON(t *testing.T) {
	response := `{"adjusted_severity":"high","confidence":0.92,"is_false_positive":false,"reasoning":"SQL injection confirmed via error-based evidence"}`
	result := parseTriageResult(response)
	if result.AdjustedSeverity != "high" {
		t.Errorf("expected severity 'high', got %q", result.AdjustedSeverity)
	}
	if result.Confidence != 0.92 {
		t.Errorf("expected confidence 0.92, got %f", result.Confidence)
	}
	if result.IsFalsePositive {
		t.Error("expected is_false_positive=false")
	}
	if result.Reasoning != "SQL injection confirmed via error-based evidence" {
		t.Errorf("unexpected reasoning: %q", result.Reasoning)
	}
}

func TestParseTriageResult_MarkdownFenced(t *testing.T) {
	response := "```json\n{\"adjusted_severity\":\"low\",\"confidence\":0.75,\"is_false_positive\":true,\"reasoning\":\"Header disclosure only\"}\n```"
	result := parseTriageResult(response)
	if result.AdjustedSeverity != "low" {
		t.Errorf("expected severity 'low', got %q", result.AdjustedSeverity)
	}
	if !result.IsFalsePositive {
		t.Error("expected is_false_positive=true")
	}
}

func TestParseTriageResult_EmbeddedJSON(t *testing.T) {
	response := "Here is my analysis:\n{\"adjusted_severity\":\"critical\",\"confidence\":0.98,\"is_false_positive\":false,\"reasoning\":\"RCE confirmed\"}\nEnd of response."
	result := parseTriageResult(response)
	if result.AdjustedSeverity != "critical" {
		t.Errorf("expected severity 'critical', got %q", result.AdjustedSeverity)
	}
}

func TestParseTriageResult_Fallback(t *testing.T) {
	response := "This is a true positive. The severity should be medium because the application uses parameterized queries elsewhere."
	result := parseTriageResult(response)
	if result.AdjustedSeverity != "medium" {
		t.Errorf("expected fallback severity 'medium', got %q", result.AdjustedSeverity)
	}
	if result.Confidence != 0.3 {
		t.Errorf("expected fallback confidence 0.3, got %f", result.Confidence)
	}
	if result.Reasoning != response {
		t.Errorf("expected raw response as reasoning")
	}
}

func TestParseTriageResult_ClampConfidence(t *testing.T) {
	response := `{"adjusted_severity":"high","confidence":1.5,"is_false_positive":false,"reasoning":"test"}`
	result := parseTriageResult(response)
	if result.Confidence != 1.0 {
		t.Errorf("expected clamped confidence 1.0, got %f", result.Confidence)
	}

	response2 := `{"adjusted_severity":"high","confidence":-0.5,"is_false_positive":false,"reasoning":"test"}`
	result2 := parseTriageResult(response2)
	if result2.Confidence != 0 {
		t.Errorf("expected clamped confidence 0.0, got %f", result2.Confidence)
	}
}

func TestBuildTriagePrompt_Full(t *testing.T) {
	tc := TriageContext{
		Finding: scanner.Finding{
			CheckName:   "SQL Injection",
			Severity:    scanner.SeverityHigh,
			URL:         "https://example.com/api/users",
			Parameter:   "id",
			Payload:     "' OR 1=1 --",
			Evidence:    "MySQL error in response",
			Description: "SQL injection via user ID parameter",
			CVSS:        7.5,
		},
		TechStack:     []string{"Django", "PostgreSQL"},
		AuthMechanism: "Bearer",
		RelatedURLs:   []string{"https://example.com/api/admin", "https://example.com/api/login"},
	}

	prompt := buildTriagePrompt(tc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
	if len(prompt) < 50 {
		t.Errorf("prompt too short: %d chars", len(prompt))
	}
}

func TestBuildTriagePrompt_Minimal(t *testing.T) {
	tc := TriageContext{
		Finding: scanner.Finding{
			CheckName: "X-Frame-Options Missing",
			Severity:  scanner.SeverityLow,
			URL:       "https://example.com",
		},
	}

	prompt := buildTriagePrompt(tc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
}

func TestStripCodeFences(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"```json\n{\"key\":\"val\"}\n```", "{\"key\":\"val\"}"},
		{"```\nhello\n```", "hello"},
		{"no fences here", "no fences here"},
		{"{\"raw\":\"json\"}", "{\"raw\":\"json\"}"},
	}

	for _, tt := range tests {
		got := stripCodeFences(tt.input)
		if got != tt.expected {
			t.Errorf("stripCodeFences(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestClampConfidence(t *testing.T) {
	tests := []struct {
		input    float64
		expected float64
	}{
		{0.5, 0.5},
		{0.0, 0.0},
		{1.0, 1.0},
		{-1.0, 0.0},
		{2.0, 1.0},
	}

	for _, tt := range tests {
		got := clampConfidence(tt.input)
		if got != tt.expected {
			t.Errorf("clampConfidence(%f) = %f, want %f", tt.input, got, tt.expected)
		}
	}
}
