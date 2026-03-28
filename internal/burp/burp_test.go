package burp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseBurpXML(t *testing.T) {
	xml := `<?xml version="1.0"?>
<issues burpVersion="2023.1">
  <issue>
    <serialNumber>1234</serialNumber>
    <type>5243392</type>
    <name>Cross-site scripting (reflected)</name>
    <host ip="192.168.1.1">https://example.com</host>
    <path>/search</path>
    <location>/search [q parameter]</location>
    <severity>High</severity>
    <confidence>Certain</confidence>
    <issueDetail>Reflected XSS in search parameter</issueDetail>
    <remediationDetail>Sanitize input</remediationDetail>
  </issue>
  <issue>
    <serialNumber>1235</serialNumber>
    <name>SQL injection</name>
    <host>https://example.com</host>
    <severity>High</severity>
    <confidence>Firm</confidence>
    <issueDetail>SQL injection vulnerability</issueDetail>
  </issue>
</issues>`

	findings, err := ParseBurpXML([]byte(xml))
	if err != nil {
		t.Fatalf("ParseBurpXML failed: %v", err)
	}
	if len(findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Name != "Cross-site scripting (reflected)" {
		t.Errorf("expected XSS name, got %s", findings[0].Name)
	}
	if findings[0].Severity != "high" {
		t.Errorf("expected high severity, got %s", findings[0].Severity)
	}
	if findings[0].Source != "burp-xml" {
		t.Errorf("expected source burp-xml, got %s", findings[0].Source)
	}
	if findings[0].Host != "https://example.com" {
		t.Errorf("expected host, got %s", findings[0].Host)
	}
}

func TestParseBurpXMLInvalid(t *testing.T) {
	_, err := ParseBurpXML([]byte("not xml"))
	if err == nil {
		t.Error("expected error for invalid XML")
	}
}

func TestParseZAPXML(t *testing.T) {
	xml := `<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://example.com" host="example.com">
    <alerts>
      <alertitem>
        <pluginid>10021</pluginid>
        <name>X-Content-Type-Options Header Missing</name>
        <riskdesc>Low (Medium)</riskdesc>
        <confidence>Medium</confidence>
        <desc>The header is missing</desc>
        <solution>Add the header</solution>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>`

	findings, err := ParseZAPXML([]byte(xml))
	if err != nil {
		t.Fatalf("ParseZAPXML failed: %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Source != "zap-xml" {
		t.Errorf("expected source zap-xml, got %s", findings[0].Source)
	}
	if findings[0].Severity != "low" {
		t.Errorf("expected low severity, got %s", findings[0].Severity)
	}
}

func TestParseZAPXMLInvalid(t *testing.T) {
	_, err := ParseZAPXML([]byte("not xml"))
	if err == nil {
		t.Error("expected error for invalid XML")
	}
}

func TestParseZAPJSON(t *testing.T) {
	j := `{"site":[{"@host":"example.com","alerts":[{"pluginid":"10021","name":"Missing Header","riskdesc":"Low","confidence":"Medium","desc":"desc","solution":"fix"}]}]}`
	findings, err := ParseZAPJSON([]byte(j))
	if err != nil {
		t.Fatalf("ParseZAPJSON failed: %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Source != "zap-json" {
		t.Errorf("expected source zap-json, got %s", findings[0].Source)
	}
}

func TestParseZAPJSONInvalid(t *testing.T) {
	_, err := ParseZAPJSON([]byte("not json"))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestParseSARIF(t *testing.T) {
	sarif := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"TestTool"}},
			"results":[
				{"ruleId":"RULE-001","level":"error","message":{"text":"Critical issue"}},
				{"ruleId":"RULE-002","level":"warning","message":{"text":"Medium issue"}}
			]
		}]
	}`
	findings, err := ParseSARIF([]byte(sarif))
	if err != nil {
		t.Fatalf("ParseSARIF failed: %v", err)
	}
	if len(findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Severity != "high" {
		t.Errorf("expected high (from error), got %s", findings[0].Severity)
	}
	if findings[1].Severity != "medium" {
		t.Errorf("expected medium (from warning), got %s", findings[1].Severity)
	}
}

func TestParseSARIFInvalid(t *testing.T) {
	_, err := ParseSARIF([]byte("not json"))
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestExportFindingsJSON(t *testing.T) {
	findings := []Finding{
		{ID: "1", Name: "XSS", Severity: "high"},
	}
	data, err := ExportFindingsJSON(findings)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []Finding
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed) != 1 {
		t.Errorf("expected 1 finding, got %d", len(parsed))
	}
}

func TestExportFindingsCSV(t *testing.T) {
	findings := []Finding{
		{ID: "1", Name: "XSS", Host: "example.com", Severity: "high", Source: "test"},
	}
	csv := ExportFindingsCSV(findings)
	lines := strings.Split(strings.TrimSpace(csv), "\n")
	if len(lines) != 2 {
		t.Errorf("expected 2 lines (header+data), got %d", len(lines))
	}
	if !strings.Contains(lines[0], "id,name") {
		t.Error("expected CSV header")
	}
}

func TestExportFindingsCSVSpecialChars(t *testing.T) {
	findings := []Finding{
		{ID: "1", Name: "Test, with comma", Description: "Has \"quotes\""},
	}
	csv := ExportFindingsCSV(findings)
	if !strings.Contains(csv, `"Test, with comma"`) {
		t.Error("expected quoted field with comma")
	}
}

func TestExportFindingsSARIF(t *testing.T) {
	findings := []Finding{
		{Name: "XSS", Severity: "high", Description: "XSS found"},
		{Name: "Info Leak", Severity: "info", Description: "Info leak"},
	}
	data, err := ExportFindingsSARIF(findings)
	if err != nil {
		t.Fatal(err)
	}
	var report SARIFReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Version != "2.1.0" {
		t.Errorf("expected version 2.1.0, got %s", report.Version)
	}
	if len(report.Runs) != 1 {
		t.Errorf("expected 1 run, got %d", len(report.Runs))
	}
	if len(report.Runs[0].Results) != 2 {
		t.Errorf("expected 2 results, got %d", len(report.Runs[0].Results))
	}
}

func TestNormalizeSeverity(t *testing.T) {
	tests := map[string]string{
		"High":          "high",
		"MEDIUM":        "medium",
		"low":           "low",
		"Information":   "info",
		"informational": "info",
		"Critical":      "critical",
		"error":         "high",
		"warning":       "medium",
		"note":          "low",
		"unknown":       "unknown",
	}
	for input, expected := range tests {
		result := normalizeSeverity(input)
		if result != expected {
			t.Errorf("normalizeSeverity(%q) = %q, expected %q", input, result, expected)
		}
	}
}

func TestExportFindingsCSVSpecialCharsEncoding(t *testing.T) {
	findings := []Finding{
		{ID: "1", Name: `has"quote`, Host: "has,comma", Path: "/", Severity: "high", Confidence: "certain", Description: "line\rone\r\ntwo", Source: "test"},
	}
	csv := ExportFindingsCSV(findings)
	if !strings.Contains(csv, `"has""quote"`) {
		t.Error("quotes should be doubled inside quoted field")
	}
	if !strings.Contains(csv, `"has,comma"`) {
		t.Error("commas should trigger quoting")
	}
}

func TestParseBurpSitemap(t *testing.T) {
	xml := `<?xml version="1.0"?>
<items>
  <item>
    <url>https://example.com/api</url>
    <method>GET</method>
    <status>200</status>
    <length>1234</length>
    <mimetype>text/html</mimetype>
  </item>
</items>`

	items, err := ParseBurpSitemap([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Errorf("expected 1 item, got %d", len(items))
	}
	if items[0].URL != "https://example.com/api" {
		t.Errorf("expected URL, got %s", items[0].URL)
	}
}

func TestParseBurpSitemapInvalid(t *testing.T) {
	_, err := ParseBurpSitemap([]byte("not xml"))
	if err == nil {
		t.Error("expected error")
	}
}
