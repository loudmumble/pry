package toolbridge

import (
	"strings"
	"testing"

	"github.com/loudmumble/pry/internal/scanner"
)

func TestNewNucleiBridge(t *testing.T) {
	b := NewNucleiBridge()
	if b.Name() != "nuclei" {
		t.Errorf("expected name nuclei, got %s", b.Name())
	}
	if b.Binary() != "nuclei" {
		t.Errorf("expected binary nuclei, got %s", b.Binary())
	}
}

func TestNucleiBridgeCustomBinary(t *testing.T) {
	b := &NucleiBridge{BinaryPath: "/usr/local/bin/nuclei"}
	if b.Binary() != "/usr/local/bin/nuclei" {
		t.Errorf("expected custom binary path, got %s", b.Binary())
	}
}

func TestParseNucleiOutput(t *testing.T) {
	jsonl := `{"template-id":"cve-2021-44228","info":{"name":"Log4Shell","severity":"critical","description":"Apache Log4j2 RCE","tags":["cve","rce","log4j"],"reference":["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]},"matched-at":"http://target.com/api","type":"http","host":"http://target.com","matcher-name":"log4j-header"}
{"template-id":"cve-2023-1234","info":{"name":"Example Vuln","severity":"high","tags":["cve"]},"matched-at":"http://target.com/login?next=/home","type":"http"}
`
	findings := parseNucleiOutput(jsonl, "http://target.com")

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	// First finding: Log4Shell
	f := findings[0]
	if f.CheckName != "nuclei-cve-2021-44228" {
		t.Errorf("expected CheckName nuclei-cve-2021-44228, got %s", f.CheckName)
	}
	if f.Severity != scanner.SeverityCritical {
		t.Errorf("expected critical severity, got %s", f.Severity)
	}
	if f.CVSS != 9.8 {
		t.Errorf("expected CVSS 9.8, got %f", f.CVSS)
	}
	if f.Confidence != scanner.ConfidenceHigh {
		t.Errorf("expected high confidence, got %s", f.Confidence)
	}
	if f.URL != "http://target.com/api" {
		t.Errorf("expected URL http://target.com/api, got %s", f.URL)
	}
	if !strings.Contains(f.Description, "Apache Log4j2 RCE") {
		t.Errorf("description should contain full description, got %s", f.Description)
	}
	if !strings.Contains(f.Description, "rce") {
		t.Errorf("description should contain tags, got %s", f.Description)
	}
	if !strings.Contains(f.Evidence, "template: cve-2021-44228") {
		t.Errorf("evidence should contain template ID, got %s", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "matcher: log4j-header") {
		t.Errorf("evidence should contain matcher name, got %s", f.Evidence)
	}
	if len(f.References) != 1 || f.References[0] != "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" {
		t.Errorf("unexpected references: %v", f.References)
	}

	// Second finding: query string in matched-at
	f2 := findings[1]
	if f2.URL != "http://target.com/login?next=/home" {
		t.Errorf("expected URL with query, got %s", f2.URL)
	}
	if f2.Severity != scanner.SeverityHigh {
		t.Errorf("expected high severity, got %s", f2.Severity)
	}
}

func TestParseNucleiOutputEmpty(t *testing.T) {
	findings := parseNucleiOutput("", "http://target.com")
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for empty output, got %d", len(findings))
	}
}

func TestParseNucleiOutputInvalidJSON(t *testing.T) {
	out := `some banner text
{invalid json line}
[INFO] scanning complete
`
	findings := parseNucleiOutput(out, "http://target.com")
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for invalid JSON, got %d", len(findings))
	}
}

func TestParseNucleiOutputMixedValid(t *testing.T) {
	out := `[INF] nuclei starting...
{"template-id":"tech-detect","info":{"name":"Nginx Detected","severity":"info"},"matched-at":"http://target.com","type":"http"}
[INF] scan complete
`
	findings := parseNucleiOutput(out, "http://target.com")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != scanner.SeverityInfo {
		t.Errorf("expected info severity, got %s", findings[0].Severity)
	}
	// When description is empty, falls back to info.name
	if !strings.Contains(findings[0].Description, "Nginx Detected") {
		t.Errorf("expected description from info.name, got %s", findings[0].Description)
	}
}

func TestParseNucleiOutputExtractedResults(t *testing.T) {
	out := `{"template-id":"version-detect","info":{"name":"Version","severity":"info"},"matched-at":"http://target.com","type":"http","extracted-results":["Apache/2.4.51","OpenSSL/1.1.1"]}`
	findings := parseNucleiOutput(out, "http://target.com")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if !strings.Contains(findings[0].Evidence, "extracted: Apache/2.4.51, OpenSSL/1.1.1") {
		t.Errorf("evidence should contain extracted results, got %s", findings[0].Evidence)
	}
}

func TestParseNucleiOutputUnknownSeverity(t *testing.T) {
	out := `{"template-id":"custom","info":{"name":"Custom Check","severity":"unknown"},"matched-at":"http://target.com","type":"http"}`
	findings := parseNucleiOutput(out, "http://target.com")
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Severity != scanner.SeverityInfo {
		t.Errorf("unknown severity should default to info, got %s", findings[0].Severity)
	}
}

func TestNucleiSeverityMapping(t *testing.T) {
	tests := []struct {
		input    string
		expected scanner.Severity
		cvss     float64
	}{
		{"critical", scanner.SeverityCritical, 9.8},
		{"high", scanner.SeverityHigh, 7.5},
		{"medium", scanner.SeverityMedium, 5.0},
		{"low", scanner.SeverityLow, 3.0},
		{"info", scanner.SeverityInfo, 0.0},
	}

	for _, tt := range tests {
		sev := nucleiSeverityMap[tt.input]
		if sev != tt.expected {
			t.Errorf("severity %q: expected %q, got %q", tt.input, tt.expected, sev)
		}
		cvss := nucleiSeverityCVSS[tt.input]
		if cvss != tt.cvss {
			t.Errorf("cvss %q: expected %f, got %f", tt.input, tt.cvss, cvss)
		}
	}
}
