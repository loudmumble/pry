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

// --- 6.13: SARIF import with locations, rule metadata, properties ---

func TestParseSARIFLocations(t *testing.T) {
	sarif := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"TestTool","rules":[]}},
			"results":[{
				"ruleId":"XSS-001",
				"level":"error",
				"message":{"text":"XSS found"},
				"locations":[{
					"physicalLocation":{
						"artifactLocation":{"uri":"https://example.com/search?q=test"}
					}
				}]
			}]
		}]
	}`
	findings, err := ParseSARIF([]byte(sarif))
	if err != nil {
		t.Fatalf("ParseSARIF failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Host != "https://example.com" {
		t.Errorf("expected host https://example.com, got %q", f.Host)
	}
	if f.Path != "/search?q=test" {
		t.Errorf("expected path /search?q=test, got %q", f.Path)
	}
}

func TestParseSARIFRuleDescriptionFallback(t *testing.T) {
	sarif := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"TestTool","rules":[
				{"id":"RULE-A","shortDescription":{"text":"Short desc for A"}},
				{"id":"RULE-B","shortDescription":{"text":""},"fullDescription":{"text":"Full desc for B"}}
			]}},
			"results":[
				{"ruleId":"RULE-A","level":"warning","message":{"text":""}},
				{"ruleId":"RULE-B","level":"note","message":{"text":""}}
			]
		}]
	}`
	findings, err := ParseSARIF([]byte(sarif))
	if err != nil {
		t.Fatalf("ParseSARIF failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].Description != "Short desc for A" {
		t.Errorf("expected shortDescription fallback, got %q", findings[0].Description)
	}
	if findings[1].Description != "Full desc for B" {
		t.Errorf("expected fullDescription fallback, got %q", findings[1].Description)
	}
}

func TestParseSARIFProperties(t *testing.T) {
	sarif := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"TestTool","rules":[
				{"id":"R1","shortDescription":{"text":"Rule"},"properties":{"remediation":"Apply patch"}}
			]}},
			"results":[
				{"ruleId":"R1","level":"error","message":{"text":"Issue found"},"properties":{"remediation":"Upgrade now"}},
				{"ruleId":"R1","level":"warning","message":{"text":"Another issue"}}
			]
		}]
	}`
	findings, err := ParseSARIF([]byte(sarif))
	if err != nil {
		t.Fatalf("ParseSARIF failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	// First result has its own properties.remediation
	if findings[0].Remediation != "Upgrade now" {
		t.Errorf("expected result-level remediation, got %q", findings[0].Remediation)
	}
	// Second result falls back to rule-level properties.remediation
	if findings[1].Remediation != "Apply patch" {
		t.Errorf("expected rule-level remediation fallback, got %q", findings[1].Remediation)
	}
}

func TestParseSARIFNonURLLocation(t *testing.T) {
	sarif := `{
		"version":"2.1.0",
		"runs":[{
			"tool":{"driver":{"name":"T","rules":[]}},
			"results":[{
				"ruleId":"R","level":"note","message":{"text":"info"},
				"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/main.go"}}}]
			}]
		}]
	}`
	findings, err := ParseSARIF([]byte(sarif))
	if err != nil {
		t.Fatal(err)
	}
	if findings[0].Host != "" {
		t.Errorf("expected empty host for file path URI, got %q", findings[0].Host)
	}
	if findings[0].Path != "src/main.go" {
		t.Errorf("expected file path in Path field, got %q", findings[0].Path)
	}
}

// --- 6.14: Burp XML export ---

func TestExportFindingsBurpXML(t *testing.T) {
	findings := []Finding{
		{ID: "001", Name: "XSS", Host: "https://example.com", Path: "/search", Severity: "high", Confidence: "Certain", Description: "Reflected XSS", Remediation: "Sanitize input"},
		{ID: "002", Name: "SQLi", Host: "https://example.com", Path: "/login", Severity: "critical", Confidence: "Firm", Description: "SQL injection"},
	}
	data, err := ExportFindingsBurpXML(findings)
	if err != nil {
		t.Fatalf("ExportFindingsBurpXML failed: %v", err)
	}
	xml := string(data)
	if !strings.Contains(xml, "<?xml version=") {
		t.Error("expected XML declaration")
	}
	if !strings.Contains(xml, "<issues>") {
		t.Error("expected <issues> root element")
	}
	if !strings.Contains(xml, "<serialNumber>1</serialNumber>") {
		t.Error("expected serialNumber 1")
	}
	if !strings.Contains(xml, "<name>XSS</name>") {
		t.Error("expected XSS issue name")
	}
	if !strings.Contains(xml, "<severity>High</severity>") {
		t.Error("expected title-cased severity High")
	}
	if !strings.Contains(xml, "<severity>Critical</severity>") {
		t.Error("expected title-cased severity Critical")
	}
	if !strings.Contains(xml, "<host>https://example.com</host>") {
		t.Error("expected host element")
	}
	if !strings.Contains(xml, "<remediationBackground>Sanitize input</remediationBackground>") {
		t.Error("expected remediation background")
	}
}

func TestExportFindingsBurpXMLEmpty(t *testing.T) {
	data, err := ExportFindingsBurpXML(nil)
	if err != nil {
		t.Fatalf("ExportFindingsBurpXML failed on empty: %v", err)
	}
	if !strings.Contains(string(data), "<issues>") {
		t.Error("expected <issues> even for empty findings")
	}
}

func TestExportFindingsBurpXMLRoundTrip(t *testing.T) {
	original := []Finding{
		{ID: "99", Name: "CSRF", Host: "https://test.com", Path: "/api", Severity: "medium", Confidence: "Tentative", Description: "Missing CSRF token"},
	}
	data, err := ExportFindingsBurpXML(original)
	if err != nil {
		t.Fatal(err)
	}
	// Parse the exported XML back
	parsed, err := ParseBurpXML(data)
	if err != nil {
		t.Fatalf("round-trip parse failed: %v", err)
	}
	if len(parsed) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(parsed))
	}
	if parsed[0].Name != "CSRF" {
		t.Errorf("expected name CSRF, got %q", parsed[0].Name)
	}
	if parsed[0].Host != "https://test.com" {
		t.Errorf("expected host, got %q", parsed[0].Host)
	}
	if parsed[0].Path != "/api" {
		t.Errorf("expected path /api, got %q", parsed[0].Path)
	}
}

// --- 6.15: Burp import — preserve request/response ---

func TestParseBurpXMLRequestResponse(t *testing.T) {
	xml := `<?xml version="1.0"?>
<issues burpVersion="2023.1">
  <issue>
    <serialNumber>5678</serialNumber>
    <name>Open redirect</name>
    <host>https://example.com</host>
    <path>/redirect</path>
    <severity>Medium</severity>
    <confidence>Firm</confidence>
    <issueDetail>Open redirect via url param</issueDetail>
    <requestresponse>
      <request>GET /redirect?url=http://evil.com HTTP/1.1&#xA;Host: example.com</request>
      <response>HTTP/1.1 302 Found&#xA;Location: http://evil.com</response>
    </requestresponse>
  </issue>
</issues>`

	findings, err := ParseBurpXML([]byte(xml))
	if err != nil {
		t.Fatalf("ParseBurpXML failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].RawRequest == "" {
		t.Error("expected RawRequest to be populated")
	}
	if !strings.Contains(findings[0].RawRequest, "GET /redirect") {
		t.Errorf("expected request content, got %q", findings[0].RawRequest)
	}
	if findings[0].RawResponse == "" {
		t.Error("expected RawResponse to be populated")
	}
	if !strings.Contains(findings[0].RawResponse, "302 Found") {
		t.Errorf("expected response content, got %q", findings[0].RawResponse)
	}
}

func TestParseBurpXMLNoRequestResponse(t *testing.T) {
	xml := `<?xml version="1.0"?>
<issues><issue>
  <serialNumber>1</serialNumber>
  <name>Test</name>
  <host>https://example.com</host>
  <severity>Low</severity>
  <issueDetail>Detail</issueDetail>
</issue></issues>`
	findings, err := ParseBurpXML([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	if findings[0].RawRequest != "" {
		t.Error("expected empty RawRequest when no requestresponse element")
	}
	if findings[0].RawResponse != "" {
		t.Error("expected empty RawResponse when no requestresponse element")
	}
}

// --- 6.16: ZAP import — preserve URI ---

func TestParseZAPXMLWithURI(t *testing.T) {
	xml := `<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://example.com" host="example.com">
    <alerts>
      <alertitem>
        <pluginid>40012</pluginid>
        <name>XSS Reflected</name>
        <riskdesc>High (Medium)</riskdesc>
        <confidence>Medium</confidence>
        <desc>Reflected XSS</desc>
        <solution>Encode output</solution>
        <uri>https://example.com/search?q=test</uri>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>`

	findings, err := ParseZAPXML([]byte(xml))
	if err != nil {
		t.Fatalf("ParseZAPXML failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Path != "/search?q=test" {
		t.Errorf("expected path /search?q=test, got %q", findings[0].Path)
	}
	if findings[0].Host != "example.com" {
		t.Errorf("expected host example.com, got %q", findings[0].Host)
	}
}

func TestParseZAPXMLURIFillsEmptyHost(t *testing.T) {
	xml := `<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://example.com" host="">
    <alerts>
      <alertitem>
        <pluginid>10001</pluginid>
        <name>Missing Header</name>
        <riskdesc>Low</riskdesc>
        <confidence>High</confidence>
        <desc>Header missing</desc>
        <solution>Add header</solution>
        <uri>https://target.example.com/api/v1</uri>
      </alertitem>
    </alerts>
  </site>
</OWASPZAPReport>`

	findings, err := ParseZAPXML([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	if findings[0].Host != "target.example.com" {
		t.Errorf("expected host from URI, got %q", findings[0].Host)
	}
	if findings[0].Path != "/api/v1" {
		t.Errorf("expected path /api/v1, got %q", findings[0].Path)
	}
}

func TestParseZAPXMLNoURI(t *testing.T) {
	xml := `<?xml version="1.0"?>
<OWASPZAPReport>
  <site name="https://example.com" host="example.com">
    <alerts>
      <alertitem>
        <pluginid>10021</pluginid>
        <name>Missing Header</name>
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
		t.Fatal(err)
	}
	if findings[0].Path != "" {
		t.Errorf("expected empty path when no URI, got %q", findings[0].Path)
	}
	if findings[0].Host != "example.com" {
		t.Errorf("expected site host, got %q", findings[0].Host)
	}
}
