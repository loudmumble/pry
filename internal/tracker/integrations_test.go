package tracker

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// --- DefectDojo tests ---

func TestExportToDefectDojoMissingConfig(t *testing.T) {
	_, err := ExportToDefectDojo(nil, DefectDojoConfig{})
	if err == nil {
		t.Error("expected error for empty config")
	}
	if !strings.Contains(err.Error(), "base_url") {
		t.Errorf("error should mention required fields, got: %v", err)
	}
}

func TestExportToDefectDojo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if !strings.HasSuffix(r.URL.Path, "/api/v2/import-scan/") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if !strings.Contains(r.Header.Get("Content-Type"), "multipart/form-data") {
			t.Errorf("expected multipart/form-data content-type, got %s", r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Authorization") != "Token test-api-key" {
			t.Errorf("expected Token auth header, got %s", r.Header.Get("Authorization"))
		}

		// Parse multipart to verify fields
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			t.Fatalf("parse multipart: %v", err)
		}
		if r.FormValue("scan_type") != "SARIF" {
			t.Errorf("expected scan_type=SARIF, got %s", r.FormValue("scan_type"))
		}
		if r.FormValue("engagement") != "5" {
			t.Errorf("expected engagement=5, got %s", r.FormValue("engagement"))
		}
		if r.FormValue("test_type") != "Pry Scan" {
			t.Errorf("expected test_type='Pry Scan', got %s", r.FormValue("test_type"))
		}

		// Verify SARIF file is present
		file, _, err := r.FormFile("file")
		if err != nil {
			t.Fatalf("missing file field: %v", err)
		}
		defer file.Close()
		data, _ := io.ReadAll(file)
		if !strings.Contains(string(data), "sarif") {
			t.Error("uploaded file does not look like SARIF")
		}

		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"test":          42,
			"finding_count": 2,
		})
	}))
	defer server.Close()

	issues := []Issue{
		{
			ID:          "test-dd-1",
			CheckName:   "XSS Reflected",
			Severity:    "high",
			URL:         "https://example.com/search?q=test",
			Description: "Reflected XSS found",
		},
		{
			ID:          "test-dd-2",
			CheckName:   "SQL Injection",
			Severity:    "critical",
			URL:         "https://example.com/api/users?id=1",
			Parameter:   "id",
			Description: "SQL injection via id parameter",
		},
	}

	count, err := ExportToDefectDojo(issues, DefectDojoConfig{
		BaseURL:      server.URL,
		APIKey:       "test-api-key",
		EngagementID: 5,
	})
	if err != nil {
		t.Fatalf("ExportToDefectDojo: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 findings imported, got %d", count)
	}
}

func TestExportToDefectDojoServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		w.Write([]byte(`{"error":"internal server error"}`))
	}))
	defer server.Close()

	issues := []Issue{{ID: "test-dd-err", CheckName: "Test", Severity: "low", URL: "https://example.com"}}
	_, err := ExportToDefectDojo(issues, DefectDojoConfig{
		BaseURL:      server.URL,
		APIKey:       "key",
		EngagementID: 1,
	})
	if err == nil {
		t.Error("expected error for 500 response")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error should contain status code, got: %v", err)
	}
}

func TestExportToDefectDojoCustomTestType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseMultipartForm(10 << 20) //nolint:errcheck
		if r.FormValue("test_type") != "Custom Scan Type" {
			t.Errorf("expected custom test_type, got %s", r.FormValue("test_type"))
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]interface{}{"test": 1, "finding_count": 1})
	}))
	defer server.Close()

	issues := []Issue{{ID: "test-dd-ct", CheckName: "Test", Severity: "info", URL: "https://example.com"}}
	_, err := ExportToDefectDojo(issues, DefectDojoConfig{
		BaseURL:      server.URL,
		APIKey:       "key",
		EngagementID: 1,
		TestType:     "Custom Scan Type",
	})
	if err != nil {
		t.Fatalf("ExportToDefectDojo: %v", err)
	}
}

// --- Faraday tests ---

func TestExportToFaradayMissingConfig(t *testing.T) {
	_, err := ExportToFaraday(nil, FaradayConfig{})
	if err == nil {
		t.Error("expected error for empty config")
	}
}

func TestExportToFaraday(t *testing.T) {
	callCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if !strings.Contains(r.URL.Path, "/api/v3/ws/myworkspace/vulns") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected application/json, got %s", r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Authorization") != "Token faraday-key" {
			t.Errorf("wrong auth header: %s", r.Header.Get("Authorization"))
		}

		var body faradayVuln
		json.NewDecoder(r.Body).Decode(&body)
		if body.Name == "" {
			t.Error("missing name field")
		}
		if body.Severity == "" {
			t.Error("missing severity field")
		}
		if body.Type != "Vulnerability" {
			t.Errorf("expected type=Vulnerability, got %s", body.Type)
		}

		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]interface{}{"id": callCount})
	}))
	defer server.Close()

	issues := []Issue{
		{
			ID:          "test-f-1",
			CheckName:   "XSS Reflected",
			Severity:    "high",
			URL:         "https://example.com/search",
			Parameter:   "q",
			Evidence:    "alert(1) in response",
			Payload:     "<script>alert(1)</script>",
			Description: "Reflected XSS found",
			Remediation: "Encode output",
		},
		{
			ID:          "test-f-2",
			CheckName:   "Open Redirect",
			Severity:    "medium",
			URL:         "https://example.com/redirect",
			Description: "Open redirect found",
		},
	}

	count, err := ExportToFaraday(issues, FaradayConfig{
		BaseURL:   server.URL,
		APIKey:    "faraday-key",
		Workspace: "myworkspace",
	})
	if err != nil {
		t.Fatalf("ExportToFaraday: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 imported, got %d", count)
	}
	if callCount != 2 {
		t.Errorf("expected 2 API calls, got %d", callCount)
	}
}

func TestExportToFaradayServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"message":"forbidden"}`))
	}))
	defer server.Close()

	issues := []Issue{{ID: "test-f-err", CheckName: "Test", Severity: "info", URL: "https://example.com"}}
	_, err := ExportToFaraday(issues, FaradayConfig{
		BaseURL:   server.URL,
		APIKey:    "key",
		Workspace: "ws",
	})
	if err == nil {
		t.Error("expected error for 403 response")
	}
}

func TestExportToFaradaySeverityMapping(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"critical", "critical"},
		{"high", "high"},
		{"medium", "med"},
		{"low", "low"},
		{"info", "info"},
		{"unknown", "med"}, // fallback
	}

	for _, tt := range tests {
		got := severityToFaraday[tt.input]
		if got == "" && tt.expected != "med" {
			t.Errorf("severity %q: expected %q, got empty", tt.input, tt.expected)
		} else if got != "" && got != tt.expected {
			t.Errorf("severity %q: expected %q, got %q", tt.input, tt.expected, got)
		}
	}
}

// --- PlexTrac tests ---

func TestExportToPlexTracMissingConfig(t *testing.T) {
	_, err := ExportToPlexTrac(nil, PlexTracConfig{})
	if err == nil {
		t.Error("expected error for empty config")
	}
}

func TestExportToPlexTrac(t *testing.T) {
	callCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		if r.Method != "POST" {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if !strings.Contains(r.URL.Path, "/api/v2/clients/10/reports/20/flaws") {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer pt-key" {
			t.Errorf("wrong auth header: %s", r.Header.Get("Authorization"))
		}

		var body plexTracFlaw
		json.NewDecoder(r.Body).Decode(&body)
		if body.Title == "" {
			t.Error("missing title field")
		}
		if body.Severity == "" {
			t.Error("missing severity field")
		}
		if body.Status != "Open" {
			t.Errorf("expected status=Open, got %s", body.Status)
		}

		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]interface{}{"id": callCount})
	}))
	defer server.Close()

	issues := []Issue{
		{
			ID:          "test-pt-1",
			CheckName:   "SQL Injection",
			Severity:    "critical",
			URL:         "https://example.com/api/users",
			Parameter:   "id",
			Evidence:    "SQL error in response",
			Payload:     "' OR 1=1--",
			Description: "SQL injection via id parameter",
			Remediation: "Use parameterised queries",
		},
	}

	count, err := ExportToPlexTrac(issues, PlexTracConfig{
		BaseURL:  server.URL,
		APIKey:   "pt-key",
		ClientID: 10,
		ReportID: 20,
	})
	if err != nil {
		t.Fatalf("ExportToPlexTrac: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 imported, got %d", count)
	}
}

func TestExportToPlexTracServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer server.Close()

	issues := []Issue{{ID: "test-pt-err", CheckName: "Test", Severity: "high", URL: "https://example.com"}}
	_, err := ExportToPlexTrac(issues, PlexTracConfig{
		BaseURL:  server.URL,
		APIKey:   "bad-key",
		ClientID: 1,
		ReportID: 1,
	})
	if err == nil {
		t.Error("expected error for 401 response")
	}
}

func TestExportToPlexTracSeverityMapping(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"critical", "Critical"},
		{"high", "High"},
		{"medium", "Medium"},
		{"low", "Low"},
		{"info", "Informational"},
	}

	for _, tt := range tests {
		got := severityToPlexTrac[tt.input]
		if got != tt.expected {
			t.Errorf("severity %q: expected %q, got %q", tt.input, tt.expected, got)
		}
	}
}

// --- issuesToBurpFindings tests ---

func TestIssuesToBurpFindings(t *testing.T) {
	issues := []Issue{
		{
			ID:          "test-conv-1",
			CheckName:   "XSS",
			Severity:    "High",
			Confidence:  "Firm",
			URL:         "https://example.com/search?q=test",
			Description: "XSS found",
			Remediation: "Encode output",
		},
	}

	findings := issuesToBurpFindings(issues)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	f := findings[0]
	if f.ID != "test-conv-1" {
		t.Errorf("expected ID test-conv-1, got %s", f.ID)
	}
	if f.Name != "XSS" {
		t.Errorf("expected Name XSS, got %s", f.Name)
	}
	if f.Host != "https://example.com" {
		t.Errorf("expected host https://example.com, got %s", f.Host)
	}
	if f.Path != "/search?q=test" {
		t.Errorf("expected path /search?q=test, got %s", f.Path)
	}
	if f.Source != "pry" {
		t.Errorf("expected source pry, got %s", f.Source)
	}
}
