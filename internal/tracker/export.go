package tracker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// JiraConfig holds credentials and targeting information for Jira export.
type JiraConfig struct {
	BaseURL  string `json:"base_url"`  // e.g. "https://mycompany.atlassian.net"
	Project  string `json:"project"`   // Jira project key, e.g. "SEC"
	Token    string `json:"token"`     // API token
	Username string `json:"username"`  // email or username for basic auth
}

// GitLabConfig holds credentials and targeting information for GitLab export.
type GitLabConfig struct {
	BaseURL   string `json:"base_url"`    // e.g. "https://gitlab.com"
	ProjectID int    `json:"project_id"`  // numeric GitLab project ID
	Token     string `json:"token"`       // personal access token
}

// severityToJiraPriority maps pry severity names to Jira priority names.
var severityToJiraPriority = map[string]string{
	"critical": "Highest",
	"high":     "High",
	"medium":   "Medium",
	"low":      "Low",
	"info":     "Lowest",
}

// severityToGitLabLabel maps pry severity names to GitLab label strings.
var severityToGitLabLabel = map[string]string{
	"critical": "severity::critical",
	"high":     "severity::high",
	"medium":   "severity::medium",
	"low":      "severity::low",
	"info":     "severity::info",
}

// ExportToJira creates Jira issues for the given tracker issues using the
// Jira REST API v2. Returns a slice of created issue URLs (one per input
// issue) or an error if any creation fails.
func ExportToJira(issues []Issue, config JiraConfig) ([]string, error) {
	if config.BaseURL == "" || config.Project == "" || config.Token == "" || config.Username == "" {
		return nil, fmt.Errorf("jira config: base_url, project, token, and username are all required")
	}
	config.BaseURL = strings.TrimRight(config.BaseURL, "/")

	client := &http.Client{Timeout: 30 * time.Second}
	var urls []string

	for _, issue := range issues {
		priority := severityToJiraPriority[strings.ToLower(issue.Severity)]
		if priority == "" {
			priority = "Medium"
		}

		description := buildJiraDescription(issue)

		body := map[string]interface{}{
			"fields": map[string]interface{}{
				"project":     map[string]string{"key": config.Project},
				"summary":     fmt.Sprintf("[Pry] %s — %s", issue.CheckName, issue.URL),
				"description": description,
				"issuetype":   map[string]string{"name": "Bug"},
				"priority":    map[string]string{"name": priority},
			},
		}

		payload, err := json.Marshal(body)
		if err != nil {
			return urls, fmt.Errorf("marshal jira issue %s: %w", issue.ID, err)
		}

		req, err := http.NewRequest("POST", config.BaseURL+"/rest/api/2/issue", bytes.NewReader(payload))
		if err != nil {
			return urls, fmt.Errorf("create jira request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth(config.Username, config.Token)

		resp, err := client.Do(req)
		if err != nil {
			return urls, fmt.Errorf("jira request for %s: %w", issue.ID, err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return urls, fmt.Errorf("jira returned %d for issue %s: %s", resp.StatusCode, issue.ID, string(respBody))
		}

		var result struct {
			Key  string `json:"key"`
			Self string `json:"self"`
		}
		if err := json.Unmarshal(respBody, &result); err != nil {
			return urls, fmt.Errorf("parse jira response: %w", err)
		}

		issueURL := fmt.Sprintf("%s/browse/%s", config.BaseURL, result.Key)
		urls = append(urls, issueURL)
	}

	return urls, nil
}

// buildJiraDescription formats the issue details as a Jira description string.
func buildJiraDescription(issue Issue) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "h3. %s\n\n", issue.CheckName)
	fmt.Fprintf(&sb, "*Severity:* %s\n", issue.Severity)
	fmt.Fprintf(&sb, "*URL:* %s\n", issue.URL)
	if issue.Parameter != "" {
		fmt.Fprintf(&sb, "*Parameter:* %s\n", issue.Parameter)
	}
	if issue.Description != "" {
		fmt.Fprintf(&sb, "\n{panel:title=Description}\n%s\n{panel}\n", issue.Description)
	}
	if issue.Evidence != "" {
		fmt.Fprintf(&sb, "\n{panel:title=Evidence}\n{code}%s{code}\n{panel}\n", issue.Evidence)
	}
	if issue.Payload != "" {
		fmt.Fprintf(&sb, "\n*Payload:* {{%s}}\n", issue.Payload)
	}
	if issue.Remediation != "" {
		fmt.Fprintf(&sb, "\n{panel:title=Remediation}\n%s\n{panel}\n", issue.Remediation)
	}
	if issue.CVEs != "" {
		fmt.Fprintf(&sb, "\n*CVEs:* %s\n", issue.CVEs)
	}
	sb.WriteString("\n_Exported from Pry_")
	return sb.String()
}

// ExportToGitLab creates GitLab issues for the given tracker issues using the
// GitLab REST API v4. Returns a slice of created issue URLs or an error.
func ExportToGitLab(issues []Issue, config GitLabConfig) ([]string, error) {
	if config.BaseURL == "" || config.ProjectID == 0 || config.Token == "" {
		return nil, fmt.Errorf("gitlab config: base_url, project_id, and token are all required")
	}
	config.BaseURL = strings.TrimRight(config.BaseURL, "/")

	client := &http.Client{Timeout: 30 * time.Second}
	var urls []string

	for _, issue := range issues {
		label := severityToGitLabLabel[strings.ToLower(issue.Severity)]
		if label == "" {
			label = "severity::medium"
		}

		description := buildGitLabDescription(issue)
		title := fmt.Sprintf("[Pry] %s — %s", issue.CheckName, issue.URL)
		// GitLab title max is 255 chars
		if len(title) > 255 {
			title = title[:252] + "..."
		}

		body := map[string]interface{}{
			"title":       title,
			"description": description,
			"labels":      label,
		}

		payload, err := json.Marshal(body)
		if err != nil {
			return urls, fmt.Errorf("marshal gitlab issue %s: %w", issue.ID, err)
		}

		apiURL := fmt.Sprintf("%s/api/v4/projects/%d/issues", config.BaseURL, config.ProjectID)
		req, err := http.NewRequest("POST", apiURL, bytes.NewReader(payload))
		if err != nil {
			return urls, fmt.Errorf("create gitlab request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("PRIVATE-TOKEN", config.Token)

		resp, err := client.Do(req)
		if err != nil {
			return urls, fmt.Errorf("gitlab request for %s: %w", issue.ID, err)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return urls, fmt.Errorf("gitlab returned %d for issue %s: %s", resp.StatusCode, issue.ID, string(respBody))
		}

		var result struct {
			WebURL string `json:"web_url"`
		}
		if err := json.Unmarshal(respBody, &result); err != nil {
			return urls, fmt.Errorf("parse gitlab response: %w", err)
		}

		urls = append(urls, result.WebURL)
	}

	return urls, nil
}

// buildGitLabDescription formats the issue details as a GitLab Markdown description.
func buildGitLabDescription(issue Issue) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "### %s\n\n", issue.CheckName)
	fmt.Fprintf(&sb, "**Severity:** %s\n", issue.Severity)
	fmt.Fprintf(&sb, "**URL:** %s\n", issue.URL)
	if issue.Parameter != "" {
		fmt.Fprintf(&sb, "**Parameter:** %s\n", issue.Parameter)
	}
	if issue.Description != "" {
		fmt.Fprintf(&sb, "\n#### Description\n\n%s\n", issue.Description)
	}
	if issue.Evidence != "" {
		fmt.Fprintf(&sb, "\n#### Evidence\n\n```\n%s\n```\n", issue.Evidence)
	}
	if issue.Payload != "" {
		fmt.Fprintf(&sb, "\n**Payload:** `%s`\n", issue.Payload)
	}
	if issue.Remediation != "" {
		fmt.Fprintf(&sb, "\n#### Remediation\n\n%s\n", issue.Remediation)
	}
	if issue.CVEs != "" {
		fmt.Fprintf(&sb, "\n**CVEs:** %s\n", issue.CVEs)
	}
	sb.WriteString("\n---\n_Exported from Pry_")
	return sb.String()
}
