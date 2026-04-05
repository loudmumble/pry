package tracker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/burp"
)

// DefectDojoConfig holds credentials and targeting information for DefectDojo export.
type DefectDojoConfig struct {
	BaseURL      string `json:"base_url"`
	APIKey       string `json:"api_key"`
	ProductID    int    `json:"product_id"`
	EngagementID int    `json:"engagement_id"`
	TestType     string `json:"test_type"` // default "Pry Scan"
}

// FaradayConfig holds credentials and targeting information for Faraday export.
type FaradayConfig struct {
	BaseURL   string `json:"base_url"`
	APIKey    string `json:"api_key"`
	Workspace string `json:"workspace"`
}

// PlexTracConfig holds credentials and targeting information for PlexTrac export.
type PlexTracConfig struct {
	BaseURL  string `json:"base_url"`
	APIKey   string `json:"api_key"`
	ClientID int    `json:"client_id"`
	ReportID int    `json:"report_id"`
}

// issuesToBurpFindings converts tracker Issues to burp Findings for SARIF generation.
func issuesToBurpFindings(issues []Issue) []burp.Finding {
	findings := make([]burp.Finding, 0, len(issues))
	for _, iss := range issues {
		host := iss.URL
		path := ""
		if u, err := url.Parse(iss.URL); err == nil && u.Host != "" {
			host = u.Scheme + "://" + u.Host
			path = u.Path
			if u.RawQuery != "" {
				path += "?" + u.RawQuery
			}
		}
		findings = append(findings, burp.Finding{
			ID:          iss.ID,
			Name:        iss.CheckName,
			Host:        host,
			Path:        path,
			Severity:    strings.ToLower(iss.Severity),
			Confidence:  strings.ToLower(iss.Confidence),
			Description: iss.Description,
			Remediation: iss.Remediation,
			Source:      "pry",
		})
	}
	return findings
}

// ExportToDefectDojo exports issues to DefectDojo via its SARIF import endpoint.
// It converts issues to SARIF using the existing burp.ExportFindingsSARIF, then
// POSTs the SARIF file as a multipart form to /api/v2/import-scan/.
// Returns the number of imported findings.
func ExportToDefectDojo(issues []Issue, config DefectDojoConfig) (int, error) {
	if config.BaseURL == "" || config.APIKey == "" || config.EngagementID == 0 {
		return 0, fmt.Errorf("defectdojo config: base_url, api_key, and engagement_id are all required")
	}
	config.BaseURL = strings.TrimRight(config.BaseURL, "/")

	if config.TestType == "" {
		config.TestType = "Pry Scan"
	}

	// Convert issues to burp findings, then generate SARIF
	bf := issuesToBurpFindings(issues)
	sarifData, err := burp.ExportFindingsSARIF(bf)
	if err != nil {
		return 0, fmt.Errorf("generate SARIF: %w", err)
	}

	// Build multipart form
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	if err := writer.WriteField("scan_type", "SARIF"); err != nil {
		return 0, fmt.Errorf("write scan_type field: %w", err)
	}
	if err := writer.WriteField("engagement", fmt.Sprintf("%d", config.EngagementID)); err != nil {
		return 0, fmt.Errorf("write engagement field: %w", err)
	}
	if config.ProductID > 0 {
		if err := writer.WriteField("product_id", fmt.Sprintf("%d", config.ProductID)); err != nil {
			return 0, fmt.Errorf("write product_id field: %w", err)
		}
	}
	if err := writer.WriteField("test_type", config.TestType); err != nil {
		return 0, fmt.Errorf("write test_type field: %w", err)
	}

	part, err := writer.CreateFormFile("file", "pry-scan.sarif")
	if err != nil {
		return 0, fmt.Errorf("create form file: %w", err)
	}
	if _, err := part.Write(sarifData); err != nil {
		return 0, fmt.Errorf("write sarif data: %w", err)
	}
	if err := writer.Close(); err != nil {
		return 0, fmt.Errorf("close multipart writer: %w", err)
	}

	req, err := http.NewRequest("POST", config.BaseURL+"/api/v2/import-scan/", &body)
	if err != nil {
		return 0, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Token "+config.APIKey)

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("defectdojo request: %w", err)
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("defectdojo returned %d: %s", resp.StatusCode, string(respBody))
	}

	// DefectDojo returns a test object with a test_id and finding count
	var result struct {
		TestID       int `json:"test"`
		FindingCount int `json:"finding_count"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		// If we can't parse the count, assume all issues were imported
		return len(issues), nil
	}
	if result.FindingCount > 0 {
		return result.FindingCount, nil
	}
	return len(issues), nil
}

// faradayVuln represents the JSON body for creating a vulnerability in Faraday.
type faradayVuln struct {
	Name        string `json:"name"`
	Description string `json:"desc"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Data        string `json:"data,omitempty"`
	Resolution  string `json:"resolution,omitempty"`
}

// severityToFaraday maps pry severity names to Faraday severity values.
var severityToFaraday = map[string]string{
	"critical": "critical",
	"high":     "high",
	"medium":   "med",
	"low":      "low",
	"info":     "info",
}

// ExportToFaraday exports issues to Faraday via its REST API.
// POSTs each issue to /api/v3/ws/{workspace}/vulns.
// Returns the number of successfully created vulnerabilities.
func ExportToFaraday(issues []Issue, config FaradayConfig) (int, error) {
	if config.BaseURL == "" || config.APIKey == "" || config.Workspace == "" {
		return 0, fmt.Errorf("faraday config: base_url, api_key, and workspace are all required")
	}
	config.BaseURL = strings.TrimRight(config.BaseURL, "/")

	client := &http.Client{Timeout: 30 * time.Second}
	imported := 0

	apiURL := fmt.Sprintf("%s/api/v3/ws/%s/vulns", config.BaseURL, config.Workspace)

	for _, issue := range issues {
		sev := severityToFaraday[strings.ToLower(issue.Severity)]
		if sev == "" {
			sev = "med"
		}

		var dataParts []string
		if issue.Evidence != "" {
			dataParts = append(dataParts, "Evidence: "+issue.Evidence)
		}
		if issue.Payload != "" {
			dataParts = append(dataParts, "Payload: "+issue.Payload)
		}
		if issue.Parameter != "" {
			dataParts = append(dataParts, "Parameter: "+issue.Parameter)
		}

		vuln := faradayVuln{
			Name:        fmt.Sprintf("[Pry] %s — %s", issue.CheckName, issue.URL),
			Description: issue.Description,
			Severity:    sev,
			Type:        "Vulnerability",
			Data:        strings.Join(dataParts, "\n"),
			Resolution:  issue.Remediation,
		}

		payload, err := json.Marshal(vuln)
		if err != nil {
			return imported, fmt.Errorf("marshal faraday vuln %s: %w", issue.ID, err)
		}

		req, err := http.NewRequest("POST", apiURL, bytes.NewReader(payload))
		if err != nil {
			return imported, fmt.Errorf("create faraday request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Token "+config.APIKey)

		resp, err := client.Do(req)
		if err != nil {
			return imported, fmt.Errorf("faraday request for %s: %w", issue.ID, err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return imported, fmt.Errorf("faraday returned %d for issue %s: %s", resp.StatusCode, issue.ID, string(respBody))
		}

		imported++
	}

	return imported, nil
}

// plexTracFlaw represents the JSON body for creating a flaw in PlexTrac.
type plexTracFlaw struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"recommendations,omitempty"`
	Status      string `json:"status"`
}

// severityToPlexTrac maps pry severity names to PlexTrac severity values.
var severityToPlexTrac = map[string]string{
	"critical": "Critical",
	"high":     "High",
	"medium":   "Medium",
	"low":      "Low",
	"info":     "Informational",
}

// ExportToPlexTrac exports issues to PlexTrac via its REST API.
// POSTs each issue to /api/v2/clients/{clientId}/reports/{reportId}/flaws.
// Returns the number of successfully created flaws.
func ExportToPlexTrac(issues []Issue, config PlexTracConfig) (int, error) {
	if config.BaseURL == "" || config.APIKey == "" || config.ClientID == 0 || config.ReportID == 0 {
		return 0, fmt.Errorf("plextrac config: base_url, api_key, client_id, and report_id are all required")
	}
	config.BaseURL = strings.TrimRight(config.BaseURL, "/")

	client := &http.Client{Timeout: 30 * time.Second}
	imported := 0

	apiURL := fmt.Sprintf("%s/api/v2/clients/%d/reports/%d/flaws", config.BaseURL, config.ClientID, config.ReportID)

	for _, issue := range issues {
		sev := severityToPlexTrac[strings.ToLower(issue.Severity)]
		if sev == "" {
			sev = "Medium"
		}

		var evidence string
		if issue.Evidence != "" {
			evidence = issue.Evidence
		}
		if issue.Payload != "" {
			if evidence != "" {
				evidence += "\n"
			}
			evidence += "Payload: " + issue.Payload
		}

		flaw := plexTracFlaw{
			Title:       fmt.Sprintf("[Pry] %s — %s", issue.CheckName, issue.URL),
			Severity:    sev,
			Description: issue.Description,
			Evidence:    evidence,
			Remediation: issue.Remediation,
			Status:      "Open",
		}

		payload, err := json.Marshal(flaw)
		if err != nil {
			return imported, fmt.Errorf("marshal plextrac flaw %s: %w", issue.ID, err)
		}

		req, err := http.NewRequest("POST", apiURL, bytes.NewReader(payload))
		if err != nil {
			return imported, fmt.Errorf("create plextrac request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+config.APIKey)

		resp, err := client.Do(req)
		if err != nil {
			return imported, fmt.Errorf("plextrac request for %s: %w", issue.ID, err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return imported, fmt.Errorf("plextrac returned %d for issue %s: %s", resp.StatusCode, issue.ID, string(respBody))
		}

		imported++
	}

	return imported, nil
}
