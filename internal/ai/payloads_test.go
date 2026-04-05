package ai

import (
	"testing"
)

func TestParsePayloads_Plain(t *testing.T) {
	response := "<script>alert(1)</script>\n<img onerror=alert(1) src=x>\n<svg onload=alert(1)>"
	payloads := parsePayloads(response)
	if len(payloads) != 3 {
		t.Fatalf("expected 3 payloads, got %d: %v", len(payloads), payloads)
	}
	if payloads[0] != "<script>alert(1)</script>" {
		t.Errorf("payload[0]=%q", payloads[0])
	}
}

func TestParsePayloads_Numbered(t *testing.T) {
	response := "1. payload_one\n2. payload_two\n3. payload_three"
	payloads := parsePayloads(response)
	if len(payloads) != 3 {
		t.Fatalf("expected 3 payloads, got %d: %v", len(payloads), payloads)
	}
	if payloads[0] != "payload_one" {
		t.Errorf("expected 'payload_one', got %q", payloads[0])
	}
	if payloads[1] != "payload_two" {
		t.Errorf("expected 'payload_two', got %q", payloads[1])
	}
}

func TestParsePayloads_Dashed(t *testing.T) {
	response := "- first\n- second"
	payloads := parsePayloads(response)
	if len(payloads) != 2 {
		t.Fatalf("expected 2 payloads, got %d: %v", len(payloads), payloads)
	}
	if payloads[0] != "first" {
		t.Errorf("expected 'first', got %q", payloads[0])
	}
}

func TestParsePayloads_Backticks(t *testing.T) {
	response := "`<script>alert(1)</script>`\n`' OR 1=1 --`"
	payloads := parsePayloads(response)
	if len(payloads) != 2 {
		t.Fatalf("expected 2 payloads, got %d: %v", len(payloads), payloads)
	}
	if payloads[0] != "<script>alert(1)</script>" {
		t.Errorf("payload[0]=%q", payloads[0])
	}
	if payloads[1] != "' OR 1=1 --" {
		t.Errorf("payload[1]=%q", payloads[1])
	}
}

func TestParsePayloads_Empty(t *testing.T) {
	payloads := parsePayloads("")
	if len(payloads) != 0 {
		t.Errorf("expected 0 payloads for empty input, got %d", len(payloads))
	}
}

func TestParsePayloads_MaxTen(t *testing.T) {
	response := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl"
	payloads := parsePayloads(response)
	if len(payloads) != 10 {
		t.Errorf("expected max 10 payloads, got %d", len(payloads))
	}
}

func TestParsePayloads_SkipsBlankLines(t *testing.T) {
	response := "first\n\n\nsecond\n\nthird"
	payloads := parsePayloads(response)
	if len(payloads) != 3 {
		t.Fatalf("expected 3 payloads (skipping blanks), got %d: %v", len(payloads), payloads)
	}
}

func TestBuildPayloadPrompt_XSS(t *testing.T) {
	pctx := PayloadContext{
		TargetURL:  "https://example.com/search",
		Parameter:  "q",
		VulnType:   "xss",
		Reflection: "html",
	}
	prompt := buildPayloadPrompt(pctx)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
	if len(prompt) < 50 {
		t.Errorf("prompt seems too short: %d chars", len(prompt))
	}
}

func TestBuildPayloadPrompt_SQLi_WithWAF(t *testing.T) {
	pctx := PayloadContext{
		TargetURL:   "https://example.com/login",
		Parameter:   "username",
		VulnType:    "sqli",
		WAFDetected: "cloudflare",
	}
	prompt := buildPayloadPrompt(pctx)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
}

func TestBuildPayloadPrompt_Generic(t *testing.T) {
	pctx := PayloadContext{
		TargetURL: "https://example.com",
		Parameter: "file",
		VulnType:  "xxe",
	}
	prompt := buildPayloadPrompt(pctx)
	if prompt == "" {
		t.Fatal("expected non-empty prompt for generic vuln type")
	}
}
