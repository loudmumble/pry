package ai

import (
	"testing"

	"github.com/loudmumble/pry/internal/scanner"
)

func TestParseChains_ValidJSON(t *testing.T) {
	response := `[{"name":"SSRF to Cloud Takeover","steps":["Exploit SSRF on /api/proxy","Access AWS metadata at 169.254.169.254","Extract IAM credentials"],"impact":"Full AWS account compromise","combined_cvss":9.8,"finding_ids":["finding-0","finding-1"]}]`
	chains := parseChains(response)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
	if chains[0].Name != "SSRF to Cloud Takeover" {
		t.Errorf("unexpected chain name: %q", chains[0].Name)
	}
	if len(chains[0].Steps) != 3 {
		t.Errorf("expected 3 steps, got %d", len(chains[0].Steps))
	}
	if chains[0].CombinedCVSS != 9.8 {
		t.Errorf("expected CVSS 9.8, got %f", chains[0].CombinedCVSS)
	}
}

func TestParseChains_MarkdownFenced(t *testing.T) {
	response := "```json\n[{\"name\":\"XSS to Account Takeover\",\"steps\":[\"Inject XSS\",\"Steal session token\"],\"impact\":\"Account takeover\",\"combined_cvss\":8.5,\"finding_ids\":[\"finding-0\"]}]\n```"
	chains := parseChains(response)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
}

func TestParseChains_EmbeddedArray(t *testing.T) {
	response := "Here are the chains I found:\n[{\"name\":\"Test\",\"steps\":[\"A\"],\"impact\":\"B\",\"combined_cvss\":5.0,\"finding_ids\":[\"finding-0\"]}]\nThat's all."
	chains := parseChains(response)
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
}

func TestParseChains_EmptyArray(t *testing.T) {
	response := "[]"
	chains := parseChains(response)
	if len(chains) != 0 {
		t.Errorf("expected 0 chains for empty array, got %d", len(chains))
	}
}

func TestParseChains_MultipleChains(t *testing.T) {
	response := `[{"name":"Chain A","steps":["Step 1"],"impact":"Impact A","combined_cvss":7.0,"finding_ids":["finding-0"]},{"name":"Chain B","steps":["Step 1","Step 2"],"impact":"Impact B","combined_cvss":9.0,"finding_ids":["finding-1","finding-2"]}]`
	chains := parseChains(response)
	if len(chains) != 2 {
		t.Fatalf("expected 2 chains, got %d", len(chains))
	}
}

func TestParseChains_Fallback(t *testing.T) {
	response := "No meaningful attack chains found in these findings."
	chains := parseChains(response)
	if chains != nil {
		t.Errorf("expected nil chains for unparseable response, got %d", len(chains))
	}
}

func TestBuildChainsPrompt(t *testing.T) {
	cc := ChainContext{
		Findings: []scanner.Finding{
			{
				CheckName:   "SSRF",
				Severity:    scanner.SeverityHigh,
				URL:         "https://example.com/api/proxy",
				Description: "Server-side request forgery",
			},
			{
				CheckName:   "Reflected XSS",
				Severity:    scanner.SeverityMedium,
				URL:         "https://example.com/search",
				Parameter:   "q",
				Description: "Reflected cross-site scripting",
			},
		},
		HostMap: map[string][]string{
			"example.com": {"/api/proxy", "/search", "/login", "/admin"},
		},
	}

	prompt := buildChainsPrompt(cc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
	if len(prompt) < 50 {
		t.Errorf("prompt too short: %d chars", len(prompt))
	}
}

func TestBuildChainsPrompt_Minimal(t *testing.T) {
	cc := ChainContext{
		Findings: []scanner.Finding{
			{
				CheckName: "Info Disclosure",
				Severity:  scanner.SeverityInfo,
				URL:       "https://example.com",
			},
		},
	}

	prompt := buildChainsPrompt(cc)
	if prompt == "" {
		t.Fatal("expected non-empty prompt")
	}
}
