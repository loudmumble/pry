// Package burp implements Burp Suite XML/JSON import/export functionality.
package burp

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"
)

// Issue represents a Burp Suite issue from XML export.
type Issue struct {
	XMLName               xml.Name          `xml:"issue" json:"-"`
	SerialNumber          string            `xml:"serialNumber" json:"serial_number"`
	Type                  string            `xml:"type" json:"type"`
	Name                  string            `xml:"name" json:"name"`
	Host                  Host              `xml:"host" json:"host"`
	Path                  string            `xml:"path" json:"path"`
	Location              string            `xml:"location" json:"location"`
	Severity              string            `xml:"severity" json:"severity"`
	Confidence            string            `xml:"confidence" json:"confidence"`
	IssueDetail           string            `xml:"issueDetail" json:"issue_detail"`
	IssueBackground       string            `xml:"issueBackground" json:"issue_background,omitempty"`
	RemediationDetail     string            `xml:"remediationDetail" json:"remediation_detail,omitempty"`
	RemediationBackground string            `xml:"remediationBackground" json:"remediation_background,omitempty"`
	RequestResponse       []RequestResponse `xml:"requestresponse" json:"request_response,omitempty"`
}

// Host represents a target host in Burp data.
type Host struct {
	XMLName xml.Name `xml:"host" json:"-"`
	IP      string   `xml:"ip,attr" json:"ip"`
	Value   string   `xml:",chardata" json:"value"`
}

// RequestResponse holds raw HTTP request/response data.
type RequestResponse struct {
	XMLName  xml.Name `xml:"requestresponse" json:"-"`
	Request  CDATA    `xml:"request" json:"request"`
	Response CDATA    `xml:"response" json:"response"`
}

// CDATA wraps a CDATA-encoded XML value.
type CDATA struct {
	Base64 bool   `xml:"base64,attr" json:"base64"`
	Value  string `xml:",chardata" json:"value"`
}

// Text returns the element's content, decoding it when Burp stored it as
// base64 (base64="true", the default for request and response bodies).
// Content that does not decode is returned as is.
func (c CDATA) Text() string {
	if !c.Base64 {
		return c.Value
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Value))
	if err != nil {
		return c.Value
	}
	return string(decoded)
}

// Issues is the root element of a Burp XML export.
type Issues struct {
	XMLName xml.Name `xml:"issues"`
	Version string   `xml:"burpVersion,attr"`
	Issues  []Issue  `xml:"issue"`
}

// SitemapItem represents a Burp sitemap entry.
type SitemapItem struct {
	XMLName  xml.Name `xml:"item"`
	URL      string   `xml:"url"`
	Method   string   `xml:"method"`
	Status   string   `xml:"status"`
	Length   string   `xml:"length"`
	MimeType string   `xml:"mimetype"`
}

// SitemapItems is the root element of a Burp sitemap XML.
type SitemapItems struct {
	XMLName xml.Name      `xml:"items"`
	Items   []SitemapItem `xml:"item"`
}

// ImportResult holds the result of an import operation.
type ImportResult struct {
	Source   string `json:"source"`
	Imported int    `json:"imported"`
	Errors   int    `json:"errors"`
}

// Finding is a normalized vulnerability finding.
type Finding struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Description string `json:"description"`
	Remediation string `json:"remediation,omitempty"`
	Source      string `json:"source"`
	RawRequest  string `json:"raw_request,omitempty"`
	RawResponse string `json:"raw_response,omitempty"`
}

// ParseBurpXML parses Burp Suite XML export content.
// Preserves request/response data from RequestResponse elements (6.15).
func ParseBurpXML(data []byte) ([]Finding, error) {
	var issues Issues
	if err := xml.Unmarshal(data, &issues); err != nil {
		// Try parsing as individual issues
		var singleIssue Issue
		if err2 := xml.Unmarshal(data, &singleIssue); err2 == nil {
			issues.Issues = []Issue{singleIssue}
		} else {
			return nil, fmt.Errorf("failed to parse Burp XML: %w", err)
		}
	}

	findings := make([]Finding, 0, len(issues.Issues))
	for _, issue := range issues.Issues {
		host := issue.Host.Value
		if host == "" {
			host = "unknown"
		}
		f := Finding{
			ID:          issue.SerialNumber,
			Name:        issue.Name,
			Host:        host,
			Path:        issue.Path,
			Severity:    normalizeSeverity(issue.Severity),
			Confidence:  issue.Confidence,
			Description: issue.IssueDetail,
			Remediation: issue.RemediationDetail,
			Source:      "burp-xml",
		}
		// Preserve first request/response pair if present
		if len(issue.RequestResponse) > 0 {
			f.RawRequest = issue.RequestResponse[0].Request.Text()
			f.RawResponse = issue.RequestResponse[0].Response.Text()
		}
		findings = append(findings, f)
	}

	return findings, nil
}

// ParseBurpSitemap parses a Burp sitemap XML export.
func ParseBurpSitemap(data []byte) ([]SitemapItem, error) {
	var items SitemapItems
	if err := xml.Unmarshal(data, &items); err != nil {
		return nil, fmt.Errorf("failed to parse sitemap XML: %w", err)
	}
	return items.Items, nil
}

// ZAPAlert represents a ZAP finding in XML format.
type ZAPAlert struct {
	XMLName    xml.Name `xml:"alertitem"`
	PluginID   string   `xml:"pluginid"`
	AlertRef   string   `xml:"alertRef"`
	Alert      string   `xml:"alert"`
	Name       string   `xml:"name"`
	RiskDesc   string   `xml:"riskdesc"`
	Confidence string   `xml:"confidence"`
	Desc       string   `xml:"desc"`
	Solution   string   `xml:"solution"`
	URI        string   `xml:"uri"`
}

// ZAPReport is the root element of a ZAP XML report.
type ZAPReport struct {
	XMLName xml.Name `xml:"OWASPZAPReport"`
	Sites   []struct {
		Name   string `xml:"name,attr"`
		Host   string `xml:"host,attr"`
		Alerts struct {
			Items []ZAPAlert `xml:"alertitem"`
		} `xml:"alerts"`
	} `xml:"site"`
}

// ParseZAPXML parses a ZAP XML report.
// Maps alert.URI to Finding.Host and Finding.Path (6.16).
func ParseZAPXML(data []byte) ([]Finding, error) {
	var report ZAPReport
	if err := xml.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to parse ZAP XML: %w", err)
	}

	var findings []Finding
	for _, site := range report.Sites {
		for _, alert := range site.Alerts.Items {
			sev := "info"
			if alert.RiskDesc != "" {
				parts := strings.Fields(alert.RiskDesc)
				if len(parts) > 0 {
					sev = normalizeSeverity(parts[0])
				}
			}
			host := site.Host
			path := ""
			// Extract host and path from alert URI if available
			if alert.URI != "" {
				if u, err := url.Parse(alert.URI); err == nil {
					path = u.Path
					if u.RawQuery != "" {
						path += "?" + u.RawQuery
					}
					if host == "" {
						host = u.Host
					}
				}
			}
			findings = append(findings, Finding{
				ID:          "ZAP-" + alert.PluginID,
				Name:        alert.Name,
				Host:        host,
				Path:        path,
				Severity:    sev,
				Confidence:  alert.Confidence,
				Description: alert.Desc,
				Remediation: alert.Solution,
				Source:      "zap-xml",
			})
		}
	}
	return findings, nil
}

// ZAPJSONSite represents a ZAP JSON site entry.
type ZAPJSONSite struct {
	Host   string         `json:"@host"`
	Name   string         `json:"@name"`
	Alerts []ZAPJSONAlert `json:"alerts"`
}

// ZAPJSONAlert is a ZAP finding in JSON format.
type ZAPJSONAlert struct {
	PluginID   string `json:"pluginid"`
	Alert      string `json:"alert"`
	Name       string `json:"name"`
	RiskDesc   string `json:"riskdesc"`
	Confidence string `json:"confidence"`
	Desc       string `json:"desc"`
	Solution   string `json:"solution"`
}

// ZAPJSONReport is the root of a ZAP JSON report.
type ZAPJSONReport struct {
	Site []ZAPJSONSite `json:"site"`
}

// ParseZAPJSON parses a ZAP JSON report.
func ParseZAPJSON(data []byte) ([]Finding, error) {
	var report ZAPJSONReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to parse ZAP JSON: %w", err)
	}

	var findings []Finding
	for _, site := range report.Site {
		for _, alert := range site.Alerts {
			sev := "info"
			if alert.RiskDesc != "" {
				parts := strings.Fields(alert.RiskDesc)
				if len(parts) > 0 {
					sev = normalizeSeverity(parts[0])
				}
			}
			findings = append(findings, Finding{
				ID:          "ZAP-" + alert.PluginID,
				Name:        alert.Name,
				Host:        site.Host,
				Severity:    sev,
				Confidence:  alert.Confidence,
				Description: alert.Desc,
				Remediation: alert.Solution,
				Source:      "zap-json",
			})
		}
	}
	return findings, nil
}

// SARIFRule represents a SARIF rule with metadata.
type SARIFRule struct {
	ID               string `json:"id"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	FullDescription struct {
		Text string `json:"text"`
	} `json:"fullDescription,omitempty"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

// SARIFRun represents a SARIF run element.
type SARIFRun struct {
	Tool struct {
		Driver struct {
			Name           string      `json:"name"`
			InformationURI string      `json:"informationUri,omitempty"`
			Rules          []SARIFRule `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFLocation represents a SARIF location element.
type SARIFLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

// SARIFResult is a SARIF result entry.
type SARIFResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations  []SARIFLocation        `json:"locations,omitempty"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

// SARIFReport is the root of a SARIF file.
type SARIFReport struct {
	Schema  string     `json:"$schema,omitempty"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// ParseSARIF parses a SARIF report.
// Extracts locations, rule metadata (shortDescription/fullDescription),
// and properties for remediation/references (6.13).
func ParseSARIF(data []byte) ([]Finding, error) {
	var report SARIFReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to parse SARIF: %w", err)
	}

	var findings []Finding
	for _, run := range report.Runs {
		// Build rule index for description/properties lookup
		ruleMap := make(map[string]SARIFRule, len(run.Tool.Driver.Rules))
		for _, rule := range run.Tool.Driver.Rules {
			ruleMap[rule.ID] = rule
		}

		for _, result := range run.Results {
			sev := normalizeSeverity(result.Level)
			if s, ok := result.Properties["severity"].(string); ok && s != "" {
				sev = normalizeSeverity(s)
			}
			description := result.Message.Text

			// Fall back to rule shortDescription or fullDescription if message is empty
			if description == "" {
				if rule, ok := ruleMap[result.RuleID]; ok {
					description = rule.ShortDescription.Text
					if description == "" {
						description = rule.FullDescription.Text
					}
				}
			}

			f := Finding{
				ID:          result.RuleID,
				Name:        result.RuleID,
				Severity:    sev,
				Description: description,
				Source:      "sarif",
			}

			// Extract host and path from first location URI
			if len(result.Locations) > 0 {
				uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
				if uri != "" {
					if u, err := url.Parse(uri); err == nil && u.Host != "" {
						f.Host = u.Scheme + "://" + u.Host
						f.Path = u.Path
						if u.RawQuery != "" {
							f.Path += "?" + u.RawQuery
						}
					} else {
						// Non-URL URI (e.g. file path) -- store as path
						f.Path = uri
					}
				}
			}

			// Extract remediation from result properties or rule properties
			if result.Properties != nil {
				if rem, ok := result.Properties["remediation"]; ok {
					if s, ok := rem.(string); ok {
						f.Remediation = s
					}
				}
			}
			if f.Remediation == "" {
				if rule, ok := ruleMap[result.RuleID]; ok && rule.Properties != nil {
					if rem, ok := rule.Properties["remediation"]; ok {
						if s, ok := rem.(string); ok {
							f.Remediation = s
						}
					}
				}
			}

			findings = append(findings, f)
		}
	}
	return findings, nil
}

// ExportFindingsJSON exports findings as JSON bytes.
func ExportFindingsJSON(findings []Finding) ([]byte, error) {
	return json.MarshalIndent(findings, "", "  ")
}

func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// ExportFindingsCSV exports findings as CSV string.
func ExportFindingsCSV(findings []Finding) string {
	var buf strings.Builder
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "name", "host", "path", "severity", "confidence", "description", "source"})
	for _, f := range findings {
		w.Write([]string{
			csvSafeCell(f.ID), csvSafeCell(f.Name), csvSafeCell(f.Host), csvSafeCell(f.Path),
			csvSafeCell(f.Severity), csvSafeCell(f.Confidence), csvSafeCell(f.Description), csvSafeCell(f.Source),
		})
	}
	w.Flush()
	return buf.String()
}

// ExportFindingsSARIF exports findings as SARIF JSON bytes.
func ExportFindingsSARIF(findings []Finding) ([]byte, error) {
	results := make([]SARIFResult, 0, len(findings))
	for _, f := range findings {
		level := "warning"
		switch f.Severity {
		case "high", "critical":
			level = "error"
		case "low", "info":
			level = "note"
		}
		r := SARIFResult{
			RuleID: f.Name,
			Level:  level,
			Message: struct {
				Text string `json:"text"`
			}{Text: f.Description},
			// SARIF has three levels for five severities; keep the exact one
			// so an import gives back what was exported.
			Properties: map[string]interface{}{"severity": f.Severity},
		}
		if f.Remediation != "" {
			r.Properties["remediation"] = f.Remediation
		}
		// Build location from finding URL (host + path)
		uri := f.Host
		if f.Path != "" {
			uri += f.Path
		}
		if uri != "" {
			var loc SARIFLocation
			loc.PhysicalLocation.ArtifactLocation.URI = uri
			r.Locations = []SARIFLocation{loc}
		}
		results = append(results, r)
	}
	report := SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{{
			Results: results,
		}},
	}
	report.Runs[0].Tool.Driver.Name = "pry"
	report.Runs[0].Tool.Driver.InformationURI = "https://github.com/loudmumble/pry"
	return json.MarshalIndent(report, "", "  ")
}

// ExportFindingsBurpXML exports findings as Burp-compatible XML (6.14).
func ExportFindingsBurpXML(findings []Finding) ([]byte, error) {
	type xmlIssue struct {
		XMLName               xml.Name `xml:"issue"`
		SerialNumber          int      `xml:"serialNumber"`
		Type                  string   `xml:"type"`
		Name                  string   `xml:"name"`
		Host                  string   `xml:"host"`
		Path                  string   `xml:"path"`
		Severity              string   `xml:"severity"`
		Confidence            string   `xml:"confidence"`
		IssueBackground       string   `xml:"issueBackground"`
		RemediationBackground string   `xml:"remediationBackground"`
	}
	type xmlIssues struct {
		XMLName xml.Name   `xml:"issues"`
		Issues  []xmlIssue `xml:"issue"`
	}

	out := xmlIssues{}
	for i, f := range findings {
		severity := titleCase(f.Severity)
		out.Issues = append(out.Issues, xmlIssue{
			SerialNumber:          i + 1,
			Type:                  f.ID,
			Name:                  f.Name,
			Host:                  f.Host,
			Path:                  f.Path,
			Severity:              severity,
			Confidence:            f.Confidence,
			IssueBackground:       f.Description,
			RemediationBackground: f.Remediation,
		})
	}

	data, err := xml.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to marshal Burp XML: %w", err)
	}
	return append([]byte(xml.Header), data...), nil
}

// titleCase uppercases the first byte of s (ASCII-safe replacement for
// the deprecated strings.Title).
func titleCase(s string) string {
	if s == "" {
		return s
	}
	if s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-32) + s[1:]
	}
	return s
}

func normalizeSeverity(s string) string {
	lower := strings.ToLower(strings.TrimSpace(s))
	switch {
	case lower == "high" || lower == "error":
		return "high"
	case lower == "medium" || lower == "warning":
		return "medium"
	case lower == "low" || lower == "note":
		return "low"
	case lower == "information" || lower == "informational" || lower == "info":
		return "info"
	case lower == "critical":
		return "critical"
	default:
		return lower
	}
}
