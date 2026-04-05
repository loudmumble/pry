package tracker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExportToJiraMissingConfig(t *testing.T) {
	_, err := ExportToJira(nil, JiraConfig{})
	if err == nil {
		t.Error("expected error for empty config")
	}
}

func TestExportToJira(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if !strings.HasSuffix(r.URL.Path, "/rest/api/2/issue") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected application/json content-type")
		}

		var body map[string]interface{}
		json.NewDecoder(r.Body).Decode(&body)
		fields := body["fields"].(map[string]interface{})
		if fields["summary"] == nil {
			t.Error("missing summary field")
		}

		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{
			"key":  "SEC-123",
			"self": server.URL + "/rest/api/2/issue/SEC-123",
		})
	}))
	defer server.Close()

	issues := []Issue{
		{
			ID:          "test-1",
			CheckName:   "XSS Reflected",
			Severity:    "high",
			URL:         "https://example.com/search?q=test",
			Description: "Reflected XSS found",
		},
	}

	urls, err := ExportToJira(issues, JiraConfig{
		BaseURL:  server.URL,
		Project:  "SEC",
		Token:    "test-token",
		Username: "user@test.com",
	})
	if err != nil {
		t.Fatalf("ExportToJira: %v", err)
	}
	if len(urls) != 1 {
		t.Fatalf("expected 1 URL, got %d", len(urls))
	}
	if !strings.Contains(urls[0], "SEC-123") {
		t.Errorf("URL %q doesn't contain issue key", urls[0])
	}
}

func TestExportToGitLabMissingConfig(t *testing.T) {
	_, err := ExportToGitLab(nil, GitLabConfig{})
	if err == nil {
		t.Error("expected error for empty config")
	}
}

func TestExportToGitLab(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if !strings.Contains(r.URL.Path, "/api/v4/projects/42/issues") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("PRIVATE-TOKEN") != "glpat-test" {
			t.Errorf("missing or wrong PRIVATE-TOKEN header")
		}

		var body map[string]interface{}
		json.NewDecoder(r.Body).Decode(&body)
		if body["title"] == nil {
			t.Error("missing title field")
		}
		if body["labels"] == nil {
			t.Error("missing labels field")
		}

		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{
			"web_url": server.URL + "/group/project/-/issues/1",
		})
	}))
	defer server.Close()

	issues := []Issue{
		{
			ID:          "test-2",
			CheckName:   "SQL Injection",
			Severity:    "critical",
			URL:         "https://example.com/api/users",
			Parameter:   "id",
			Description: "SQL injection via id parameter",
		},
	}

	urls, err := ExportToGitLab(issues, GitLabConfig{
		BaseURL:   server.URL,
		ProjectID: 42,
		Token:     "glpat-test",
	})
	if err != nil {
		t.Fatalf("ExportToGitLab: %v", err)
	}
	if len(urls) != 1 {
		t.Fatalf("expected 1 URL, got %d", len(urls))
	}
	if !strings.Contains(urls[0], "issues/1") {
		t.Errorf("URL %q doesn't contain issue path", urls[0])
	}
}

func TestSeverityMapping(t *testing.T) {
	for sev, prio := range severityToJiraPriority {
		if prio == "" {
			t.Errorf("empty Jira priority for severity %q", sev)
		}
	}
	for sev, label := range severityToGitLabLabel {
		if label == "" {
			t.Errorf("empty GitLab label for severity %q", sev)
		}
	}
}

func TestBuildJiraDescription(t *testing.T) {
	issue := Issue{
		CheckName:   "Test Check",
		Severity:    "high",
		URL:         "https://example.com",
		Parameter:   "q",
		Description: "Found a thing",
		Evidence:    "HTTP/1.1 200 OK",
		Payload:     "<script>alert(1)</script>",
		Remediation: "Encode output",
		CVEs:        "CVE-2024-1234",
	}
	desc := buildJiraDescription(issue)
	if !strings.Contains(desc, "Test Check") {
		t.Error("description missing check name")
	}
	if !strings.Contains(desc, "Exported from Pry") {
		t.Error("description missing footer")
	}
}

func TestBuildGitLabDescription(t *testing.T) {
	issue := Issue{
		CheckName:   "Test Check",
		Severity:    "medium",
		URL:         "https://example.com",
		Description: "Found a thing",
	}
	desc := buildGitLabDescription(issue)
	if !strings.Contains(desc, "### Test Check") {
		t.Error("description missing markdown heading")
	}
	if !strings.Contains(desc, "Exported from Pry") {
		t.Error("description missing footer")
	}
}

func TestExportToJiraServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		w.Write([]byte(`{"error":"internal"}`))
	}))
	defer server.Close()

	issues := []Issue{{ID: "test-3", CheckName: "Test", Severity: "low", URL: "https://example.com"}}
	_, err := ExportToJira(issues, JiraConfig{
		BaseURL:  server.URL,
		Project:  "SEC",
		Token:    "t",
		Username: "u",
	})
	if err == nil {
		t.Error("expected error for 500 response")
	}
}

func TestExportToGitLabServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"message":"forbidden"}`))
	}))
	defer server.Close()

	issues := []Issue{{ID: "test-4", CheckName: "Test", Severity: "info", URL: "https://example.com"}}
	_, err := ExportToGitLab(issues, GitLabConfig{
		BaseURL:   server.URL,
		ProjectID: 1,
		Token:     "t",
	})
	if err == nil {
		t.Error("expected error for 403 response")
	}
}
