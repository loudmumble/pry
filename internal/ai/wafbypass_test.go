package ai

import (
	"testing"
)

func TestParseWAFBypass_ValidJSON(t *testing.T) {
	response := `{"payloads":["<svg/onload=alert(1)>","<img src=x onerror=alert(1)>","<body onload=alert(1)>"],"technique":"Using event handlers without script tags to bypass tag-based WAF rules"}`
	result := parseWAFBypass(response)
	if len(result.Payloads) != 3 {
		t.Fatalf("expected 3 payloads, got %d", len(result.Payloads))
	}
	if result.Technique == "" {
		t.Error("expected non-empty technique")
	}
}

func TestParseWAFBypass_MarkdownFenced(t *testing.T) {
	response := "```json\n{\"payloads\":[\"' OR '1'='1\",\"' UNION SELECT NULL--\"],\"technique\":\"Using string comparison instead of numeric\"}\n```"
	result := parseWAFBypass(response)
	if len(result.Payloads) != 2 {
		t.Fatalf("expected 2 payloads, got %d", len(result.Payloads))
	}
}

func TestParseWAFBypass_EmbeddedJSON(t *testing.T) {
	response := "Here are your bypasses:\n{\"payloads\":[\"<ScRiPt>alert(1)</ScRiPt>\"],\"technique\":\"Case variation\"}\nGood luck!"
	result := parseWAFBypass(response)
	if len(result.Payloads) != 1 {
		t.Fatalf("expected 1 payload, got %d", len(result.Payloads))
	}
	if result.Payloads[0] != "<ScRiPt>alert(1)</ScRiPt>" {
		t.Errorf("unexpected payload: %q", result.Payloads[0])
	}
}

func TestParseWAFBypass_FallbackToLines(t *testing.T) {
	response := "<svg/onload=alert(1)>\n<img src=x onerror=alert(1)>\n<body onload=alert(1)>"
	result := parseWAFBypass(response)
	if len(result.Payloads) != 3 {
		t.Fatalf("expected 3 payloads from line fallback, got %d", len(result.Payloads))
	}
	if result.Technique != "" {
		t.Errorf("expected empty technique for line fallback, got %q", result.Technique)
	}
}

func TestParseWAFBypass_FallbackEmpty(t *testing.T) {
	response := ""
	result := parseWAFBypass(response)
	if len(result.Payloads) != 0 {
		t.Errorf("expected 0 payloads for empty response, got %d", len(result.Payloads))
	}
}

func TestBuildWAFBypassPrompt_Full(t *testing.T) {
	wc := WAFBypassContext{
		TargetURL:      "https://example.com/search",
		BlockedPayload: "<script>alert(1)</script>",
		WAFProduct:     "Cloudflare",
		BlockResponse:  "Attention Required! | Cloudflare",
		VulnType:       "xss",
	}

	prompt := buildWAFBypassPrompt(wc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
	if len(prompt) < 50 {
		t.Errorf("prompt too short: %d chars", len(prompt))
	}
}

func TestBuildWAFBypassPrompt_Minimal(t *testing.T) {
	wc := WAFBypassContext{
		TargetURL: "https://example.com",
		VulnType:  "sqli",
	}

	prompt := buildWAFBypassPrompt(wc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
}

func TestBuildWAFBypassPrompt_LongBlockResponse(t *testing.T) {
	longResp := ""
	for i := 0; i < 200; i++ {
		longResp += "BLOCKED "
	}
	wc := WAFBypassContext{
		TargetURL:     "https://example.com",
		VulnType:      "xss",
		BlockResponse: longResp,
	}

	prompt := buildWAFBypassPrompt(wc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
}
