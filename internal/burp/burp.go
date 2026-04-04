// Package burp implements Burp Suite XML/JSON import/export functionality.
package burp

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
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
}

// ParseBurpXML parses Burp Suite XML export content.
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
		findings = append(findings, Finding{
			ID:          issue.SerialNumber,
			Name:        issue.Name,
			Host:        host,
			Path:        issue.Path,
			Severity:    normalizeSeverity(issue.Severity),
			Confidence:  issue.Confidence,
			Description: issue.IssueDetail,
			Remediation: issue.RemediationDetail,
			Source:      "burp-xml",
		})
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
			findings = append(findings, Finding{
				ID:          "ZAP-" + alert.PluginID,
				Name:        alert.Name,
				Host:        site.Host,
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

// SARIFRun represents a SARIF run element.
type SARIFRun struct {
	Tool struct {
		Driver struct {
			Name           string `json:"name"`
			InformationURI string `json:"informationUri,omitempty"`
			Rules          []struct {
				ID               string `json:"id"`
				ShortDescription struct {
					Text string `json:"text"`
				} `json:"shortDescription"`
			} `json:"rules"`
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
	Locations []SARIFLocation `json:"locations,omitempty"`
}

// SARIFReport is the root of a SARIF file.
type SARIFReport struct {
	Schema  string     `json:"$schema,omitempty"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// ParseSARIF parses a SARIF report.
func ParseSARIF(data []byte) ([]Finding, error) {
	var report SARIFReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("failed to parse SARIF: %w", err)
	}

	var findings []Finding
	for _, run := range report.Runs {
		for _, result := range run.Results {
			sev := normalizeSeverity(result.Level)
			findings = append(findings, Finding{
				ID:          result.RuleID,
				Name:        result.RuleID,
				Severity:    sev,
				Description: result.Message.Text,
				Source:      "sarif",
			})
		}
	}
	return findings, nil
}

// ExportFindingsJSON exports findings as JSON bytes.
func ExportFindingsJSON(findings []Finding) ([]byte, error) {
	return json.MarshalIndent(findings, "", "  ")
}

// ExportFindingsCSV exports findings as CSV string.
func ExportFindingsCSV(findings []Finding) string {
	var buf strings.Builder
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "name", "host", "path", "severity", "confidence", "description", "source"})
	for _, f := range findings {
		w.Write([]string{f.ID, f.Name, f.Host, f.Path, f.Severity, f.Confidence, f.Description, f.Source})
	}
	w.Flush()
	return buf.String()
}

// ExportFindingsSARIF exports findings as SARIF JSON bytes.
func ExportFindingsSARIF(findings []Finding) ([]byte, error) {
	results := make([]SARIFResult, 0, len(findings))
	for _, f := range findings {
		level := "warning"
		if f.Severity == "high" || f.Severity == "critical" {
			level = "error"
		} else if f.Severity == "info" {
			level = "note"
		}
		r := SARIFResult{
			RuleID: f.Name,
			Level:  level,
			Message: struct {
				Text string `json:"text"`
			}{Text: f.Description},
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
	report.Runs[0].Tool.Driver.InformationURI = "https://gitlab.com/loudmumble/pry"
	return json.MarshalIndent(report, "", "  ")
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

