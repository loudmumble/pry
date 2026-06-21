package macro

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// TestSessionHandlingE2E exercises the full session-handling flow against a live
// auth server: a protected request returns 401, the handler runs the login macro
// to obtain a session cookie, then retries and succeeds.
func TestSessionHandlingE2E(t *testing.T) {
	var loginCount int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			atomic.AddInt32(&loginCount, 1)
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "valid", Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("logged in"))
			return
		}
		// Protected resource: require a valid session cookie.
		if c, err := r.Cookie("sid"); err != nil || c.Value != "valid" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("secret data"))
	}))
	defer srv.Close()

	loginMacro := &Macro{
		ID:    "login",
		Name:  "Login",
		Steps: []MacroStep{{Method: "GET", URL: srv.URL + "/login", Timeout: 10 * time.Second}},
	}

	sh := NewSessionHandler()
	sh.SetMacros([]*Macro{loginMacro})
	sh.SetRules([]SessionRule{{Scope: ".*", MacroID: "login", RunWhen: "on_invalid_session"}})
	sh.SetRetryOn401(true)

	// First, prove the resource is genuinely protected (no session → 401).
	bare, _ := http.NewRequest("GET", srv.URL+"/protected", nil)
	if resp, err := http.DefaultClient.Do(bare); err != nil {
		t.Fatalf("bare request: %v", err)
	} else {
		t.Logf("bare (no session) -> %d", resp.StatusCode)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without session, got %d", resp.StatusCode)
		}
		resp.Body.Close()
	}

	// Now go through the session handler: 401 → run login macro → retry → 200.
	attempts := 0
	req, _ := http.NewRequest("GET", srv.URL+"/protected", nil)
	resp, err := sh.HandleRequestWithRetry(req, func(r *http.Request) (*http.Response, error) {
		attempts++
		return http.DefaultClient.Do(r)
	})
	if err != nil {
		t.Fatalf("HandleRequestWithRetry: %v", err)
	}
	defer resp.Body.Close()

	t.Logf("through session handler -> %d after %d attempt(s), login macro ran %d time(s)",
		resp.StatusCode, attempts, atomic.LoadInt32(&loginCount))

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 after re-auth, got %d", resp.StatusCode)
	}
	if atomic.LoadInt32(&loginCount) < 1 {
		t.Error("login macro was never executed")
	}
	if attempts < 2 {
		t.Errorf("expected at least 2 attempts (initial + retry), got %d", attempts)
	}
}

// newTestServer sets up an httptest server that simulates a login flow:
//   - POST /login -> sets session cookie, returns JSON with csrf_token
//   - GET /dashboard -> 200 if session cookie present, 401 otherwise
//   - GET /api/data -> 200 if session cookie + X-CSRF-Token present, 403 otherwise
func newTestServer() *httptest.Server {
	mux := http.NewServeMux()

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:  "session_id",
			Value: "abc123secret",
			Path:  "/",
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"status":"ok","csrf_token":"tok_xyz789"}`)
	})

	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil || cookie.Value != "abc123secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `<html><body><h1>Welcome</h1></body></html>`)
	})

	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil || cookie.Value != "abc123secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		csrf := r.Header.Get("X-CSRF-Token")
		if csrf != "tok_xyz789" {
			http.Error(w, "forbidden - missing csrf", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"data":"secret_value"}`)
	})

	mux.HandleFunc("/echo-vars", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"received_body":"%s"}`, r.URL.Query().Get("q"))
	})

	return httptest.NewServer(mux)
}

func TestNewMacro(t *testing.T) {
	m := NewMacro("Test Macro")
	if m.Name != "Test Macro" {
		t.Fatalf("expected name 'Test Macro', got %q", m.Name)
	}
	if m.ID == "" {
		t.Fatal("expected non-empty ID")
	}
	if len(m.Steps) != 0 {
		t.Fatalf("expected 0 steps, got %d", len(m.Steps))
	}
	if m.Variables == nil {
		t.Fatal("expected initialized Variables map")
	}
}

func TestAddStep(t *testing.T) {
	m := NewMacro("test")
	m.AddStep(MacroStep{Method: "GET", URL: "http://example.com"})
	m.AddStep(MacroStep{Method: "POST", URL: "http://example.com/login"})
	if len(m.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(m.Steps))
	}
}

func TestExecuteNilClient(t *testing.T) {
	m := NewMacro("test")
	m.AddStep(MacroStep{Method: "GET", URL: "http://example.com"})
	_, err := m.Execute(nil)
	if err == nil {
		t.Fatal("expected error for nil client")
	}
}

func TestExecuteNoSteps(t *testing.T) {
	m := NewMacro("test")
	_, err := m.Execute(&http.Client{})
	if err == nil {
		t.Fatal("expected error for macro with no steps")
	}
}

func TestExecuteSimpleGet(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Simple GET")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Headers: map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
		},
		Body: "user=admin&pass=secret",
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success, got error: %s", result.Error)
	}
	if len(result.StepResults) != 1 {
		t.Fatalf("expected 1 step result, got %d", len(result.StepResults))
	}
	if result.StepResults[0].StatusCode != 200 {
		t.Fatalf("expected status 200, got %d", result.StepResults[0].StatusCode)
	}
}

func TestExecuteWithExtraction(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Login + Extract")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Extractions: []Extraction{
			{Name: "csrf_token", Source: "body", Pattern: `"csrf_token":"([^"]+)"`, Group: 1},
			{Name: "session", Source: "cookie", Pattern: "session_id"},
		},
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success: %s", result.Error)
	}

	if result.Variables["csrf_token"] != "tok_xyz789" {
		t.Fatalf("expected csrf_token=tok_xyz789, got %q", result.Variables["csrf_token"])
	}
	if result.Variables["session"] != "abc123secret" {
		t.Fatalf("expected session=abc123secret, got %q", result.Variables["session"])
	}
}

func TestExecuteMultiStepWithVariableSubstitution(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Full Login Flow")

	// Step 1: Login, extract CSRF token.
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Extractions: []Extraction{
			{Name: "csrf_token", Source: "body", Pattern: `"csrf_token":"([^"]+)"`, Group: 1},
		},
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})

	// Step 2: Access API with extracted CSRF token via variable substitution.
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL + "/api/data",
		Headers: map[string]string{
			"X-CSRF-Token": "{{csrf_token}}",
		},
		Extractions: []Extraction{
			{Name: "secret", Source: "body", Pattern: `"data":"([^"]+)"`, Group: 1},
		},
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
			{Source: "body", Pattern: "secret_value"},
		},
	})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success: %s", result.Error)
	}
	if len(result.StepResults) != 2 {
		t.Fatalf("expected 2 step results, got %d", len(result.StepResults))
	}
	if result.Variables["secret"] != "secret_value" {
		t.Fatalf("expected secret=secret_value, got %q", result.Variables["secret"])
	}
}

func TestValidationFailure(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Should Fail")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Validations: []Validation{
			{Source: "status", Pattern: "404"}, // Will fail: login returns 200
		},
	})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Success {
		t.Fatal("expected failure due to validation mismatch")
	}
}

func TestValidationNegate(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Negate Test")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Validations: []Validation{
			{Source: "body", Pattern: "error", Negate: true}, // Should pass: body does NOT contain "error"
		},
	})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success with negated validation: %s", result.Error)
	}
}

func TestValidationRegex(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Regex Validation")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Validations: []Validation{
			{Source: "body", Pattern: `"csrf_token":"tok_[a-z0-9]+"`, IsRegex: true},
		},
	})

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected regex validation to pass: %s", result.Error)
	}
}

func TestStatusExtraction(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Status Extract")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Extractions: []Extraction{
			{Name: "status_code", Source: "status"},
		},
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Variables["status_code"] != "200" {
		t.Fatalf("expected status_code=200, got %q", result.Variables["status_code"])
	}
}

func TestHeaderExtraction(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Header Extract")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Extractions: []Extraction{
			{Name: "content_type", Source: "header", Pattern: "Content-Type"},
		},
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Variables["content_type"] != "application/json" {
		t.Fatalf("expected content_type=application/json, got %q", result.Variables["content_type"])
	}
}

func TestSaveAndLoadMacro(t *testing.T) {
	m := NewMacro("Persist Test")
	m.Description = "Test save/load round-trip"
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    "http://example.com/login",
		Headers: map[string]string{
			"Content-Type": "application/json",
		},
		Body: `{"user":"admin","pass":"secret"}`,
		Extractions: []Extraction{
			{Name: "token", Source: "body", Pattern: `"token":"([^"]+)"`, Group: 1},
		},
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
		Timeout: 10 * time.Second,
	})
	m.Variables["preset_var"] = "preset_value"

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test_macro.json")

	if err := SaveMacro(m, path); err != nil {
		t.Fatalf("SaveMacro failed: %v", err)
	}

	// Verify file exists and is valid JSON.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read saved file: %v", err)
	}
	var raw map[string]interface{}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("saved file is not valid JSON: %v", err)
	}

	loaded, err := LoadMacro(path)
	if err != nil {
		t.Fatalf("LoadMacro failed: %v", err)
	}

	if loaded.ID != m.ID {
		t.Fatalf("ID mismatch: %q != %q", loaded.ID, m.ID)
	}
	if loaded.Name != m.Name {
		t.Fatalf("Name mismatch: %q != %q", loaded.Name, m.Name)
	}
	if loaded.Description != m.Description {
		t.Fatalf("Description mismatch")
	}
	if len(loaded.Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(loaded.Steps))
	}
	if loaded.Steps[0].URL != "http://example.com/login" {
		t.Fatalf("step URL mismatch")
	}
	if loaded.Variables["preset_var"] != "preset_value" {
		t.Fatalf("variable mismatch")
	}
}

func TestLoadMacroNotFound(t *testing.T) {
	_, err := LoadMacro("/nonexistent/path/macro.json")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

func TestLoadMacroInvalidJSON(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "bad.json")
	if err := os.WriteFile(path, []byte("not json"), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadMacro(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestValidateMacro(t *testing.T) {
	tests := []struct {
		name      string
		macro     *Macro
		wantErrs  int
		wantMatch string // substring to find in at least one error
	}{
		{
			name:      "empty macro",
			macro:     &Macro{},
			wantErrs:  2, // name + no steps
			wantMatch: "name is required",
		},
		{
			name: "step missing URL",
			macro: &Macro{
				Name:  "test",
				Steps: []MacroStep{{Method: "GET"}},
			},
			wantErrs:  1,
			wantMatch: "URL is required",
		},
		{
			name: "step missing method",
			macro: &Macro{
				Name:  "test",
				Steps: []MacroStep{{URL: "http://example.com"}},
			},
			wantErrs:  1,
			wantMatch: "method is required",
		},
		{
			name: "invalid extraction source",
			macro: &Macro{
				Name: "test",
				Steps: []MacroStep{{
					Method: "GET",
					URL:    "http://example.com",
					Extractions: []Extraction{
						{Name: "x", Source: "invalid"},
					},
				}},
			},
			wantErrs:  1,
			wantMatch: "invalid source",
		},
		{
			name: "invalid extraction regex",
			macro: &Macro{
				Name: "test",
				Steps: []MacroStep{{
					Method: "GET",
					URL:    "http://example.com",
					Extractions: []Extraction{
						{Name: "x", Source: "body", Pattern: "[invalid"},
					},
				}},
			},
			wantErrs:  1,
			wantMatch: "invalid regex",
		},
		{
			name: "valid macro",
			macro: &Macro{
				Name: "valid",
				Steps: []MacroStep{{
					Method: "GET",
					URL:    "http://example.com",
				}},
			},
			wantErrs: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := ValidateMacro(tt.macro)
			if len(errs) != tt.wantErrs {
				t.Fatalf("expected %d errors, got %d: %v", tt.wantErrs, len(errs), errs)
			}
			if tt.wantMatch != "" {
				found := false
				for _, e := range errs {
					if contains(e, tt.wantMatch) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected error containing %q, got %v", tt.wantMatch, errs)
				}
			}
		})
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsSubstring(s, substr))
}

func containsSubstring(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestSessionHandlerBasic(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	sh := NewSessionHandler()
	if sh.CookieJar == nil {
		t.Fatal("expected initialized cookie jar")
	}

	m := NewMacro("Login")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})
	sh.AddMacro(m)

	sh.AddRule(SessionRule{
		Scope:   ".*",
		MacroID: m.ID,
		RunWhen: "always",
	})

	if len(sh.Macros) != 1 {
		t.Fatalf("expected 1 macro, got %d", len(sh.Macros))
	}
	if len(sh.Rules) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(sh.Rules))
	}
}

func TestSessionHandlerRunMacro(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	sh := NewSessionHandler()

	m := NewMacro("Login")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Extractions: []Extraction{
			{Name: "csrf_token", Source: "body", Pattern: `"csrf_token":"([^"]+)"`, Group: 1},
		},
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})
	sh.AddMacro(m)

	result, err := sh.RunMacro(m.ID)
	if err != nil {
		t.Fatalf("RunMacro failed: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success: %s", result.Error)
	}
	if result.Variables["csrf_token"] != "tok_xyz789" {
		t.Fatalf("expected csrf_token=tok_xyz789, got %q", result.Variables["csrf_token"])
	}
}

func TestSessionHandlerRunMacroNotFound(t *testing.T) {
	sh := NewSessionHandler()
	_, err := sh.RunMacro("nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent macro")
	}
}

func TestSessionHandlerHandleRequest(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	sh := NewSessionHandler()

	loginMacro := NewMacro("Login")
	loginMacro.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})
	sh.AddMacro(loginMacro)

	sh.AddRule(SessionRule{
		Scope:   ts.URL + "/dashboard",
		MacroID: loginMacro.ID,
		RunWhen: "always",
	})

	// Create a request to /dashboard. HandleRequest should run the login macro first.
	req, _ := http.NewRequest("GET", ts.URL+"/dashboard", nil)
	err := sh.HandleRequest(req, 0)
	if err != nil {
		t.Fatalf("HandleRequest failed: %v", err)
	}

	// The request should now have the session cookie applied.
	hasCookie := false
	for _, c := range req.Cookies() {
		if c.Name == "session_id" && c.Value == "abc123secret" {
			hasCookie = true
		}
	}
	if !hasCookie {
		t.Fatal("expected session_id cookie to be applied to request")
	}
}

func TestSessionHandlerConditionalRun(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	sh := NewSessionHandler()

	m := NewMacro("Login")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
	})
	sh.AddMacro(m)

	// Rule only runs on 401.
	sh.AddRule(SessionRule{
		Scope:   ".*",
		MacroID: m.ID,
		RunWhen: "on_401",
	})

	// With status 0, should not run the macro (no cookies set).
	req, _ := http.NewRequest("GET", ts.URL+"/dashboard", nil)
	err := sh.HandleRequest(req, 0)
	if err != nil {
		t.Fatalf("HandleRequest failed: %v", err)
	}
	// No cookies should be set since macro didn't run.
	if len(req.Cookies()) != 0 {
		t.Fatalf("expected no cookies, got %d", len(req.Cookies()))
	}

	// With status 401, macro should run.
	req2, _ := http.NewRequest("GET", ts.URL+"/dashboard", nil)
	err = sh.HandleRequest(req2, 401)
	if err != nil {
		t.Fatalf("HandleRequest with 401 failed: %v", err)
	}
	hasCookie := false
	for _, c := range req2.Cookies() {
		if c.Name == "session_id" {
			hasCookie = true
		}
	}
	if !hasCookie {
		t.Fatal("expected session cookie after 401 trigger")
	}
}

func TestCookieJarManagement(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	sh := NewSessionHandler()

	u, _ := url.Parse(ts.URL)

	// Set cookies manually.
	sh.SetCookies(u, []*http.Cookie{
		{Name: "manual_cookie", Value: "manual_value"},
	})

	cookies := sh.GetCookies(u)
	found := false
	for _, c := range cookies {
		if c.Name == "manual_cookie" && c.Value == "manual_value" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected manual_cookie in jar")
	}
}

func TestVariableSubstitution(t *testing.T) {
	tests := []struct {
		input    string
		vars     map[string]string
		expected string
	}{
		{"{{token}}", map[string]string{"token": "abc"}, "abc"},
		{"Bearer {{token}}", map[string]string{"token": "xyz"}, "Bearer xyz"},
		{"no vars here", map[string]string{"token": "abc"}, "no vars here"},
		{"{{a}} and {{b}}", map[string]string{"a": "1", "b": "2"}, "1 and 2"},
		{"{{missing}}", map[string]string{}, "{{missing}}"},
	}

	for _, tt := range tests {
		result := substituteVariables(tt.input, tt.vars)
		if result != tt.expected {
			t.Errorf("substituteVariables(%q, %v) = %q, want %q", tt.input, tt.vars, result, tt.expected)
		}
	}
}

func TestPresetVariables(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Preset Vars")
	m.Variables["base_url"] = ts.URL
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    "{{base_url}}/login",
		Validations: []Validation{
			{Source: "status", Pattern: "200"},
		},
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success: %s", result.Error)
	}
}

func TestStepTimeout(t *testing.T) {
	// Server that sleeps longer than the step timeout.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	m := NewMacro("Timeout Test")
	m.AddStep(MacroStep{
		Method:  "GET",
		URL:     ts.URL,
		Timeout: 100 * time.Millisecond,
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Success {
		t.Fatal("expected failure due to timeout")
	}
	if result.StepResults[0].Error == "" {
		t.Fatal("expected error message in step result")
	}
}

func TestShouldRun(t *testing.T) {
	sh := NewSessionHandler()

	tests := []struct {
		runWhen    string
		statusCode int
		expected   bool
	}{
		{"always", 0, true},
		{"always", 200, true},
		{"", 0, true},
		{"on_401", 401, true},
		{"on_401", 200, false},
		{"on_403", 403, true},
		{"on_403", 200, false},
		{"on_invalid_session", 401, true},
		{"on_invalid_session", 403, true},
		{"on_invalid_session", 200, false},
		{"unknown", 200, false},
	}

	for _, tt := range tests {
		result := sh.shouldRun(tt.runWhen, tt.statusCode)
		if result != tt.expected {
			t.Errorf("shouldRun(%q, %d) = %v, want %v", tt.runWhen, tt.statusCode, result, tt.expected)
		}
	}
}

func TestMatchesScope(t *testing.T) {
	sh := NewSessionHandler()

	tests := []struct {
		pattern  string
		url      string
		expected bool
	}{
		{"", "http://example.com", true},
		{".*", "http://example.com", true},
		{`example\.com`, "http://example.com/path", true},
		{`other\.com`, "http://example.com/path", false},
		{`/api/.*`, "http://example.com/api/data", true},
		{`[invalid`, "http://example.com", false}, // invalid regex
	}

	for _, tt := range tests {
		result := sh.matchesScope(tt.pattern, tt.url)
		if result != tt.expected {
			t.Errorf("matchesScope(%q, %q) = %v, want %v", tt.pattern, tt.url, result, tt.expected)
		}
	}
}

func TestStepDurationTracking(t *testing.T) {
	// Use a server with a small delay to ensure measurable duration.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(200)
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	m := NewMacro("Duration Test")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.StepResults[0].DurationMs <= 0 {
		t.Fatalf("expected positive duration, got %d", result.StepResults[0].DurationMs)
	}
}

func TestDefaultMethod(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Fatalf("expected GET, got %s", r.Method)
		}
		w.WriteHeader(200)
	}))
	defer ts.Close()

	m := NewMacro("Default Method")
	m.AddStep(MacroStep{
		URL: ts.URL,
		// Method intentionally left empty -- should default to GET.
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success: %s", result.Error)
	}
}

func TestHostHeaderHandling(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Host)
	}))
	defer ts.Close()

	m := NewMacro("Host Header")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Headers: map[string]string{
			"Host": "custom.example.com",
		},
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.StepResults[0].Body != "custom.example.com" {
		t.Fatalf("expected custom host, got %q", result.StepResults[0].Body)
	}
}

func TestHeaderValidation(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	m := NewMacro("Header Validation")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Validations: []Validation{
			{Source: "header", Pattern: "Content-Type"}, // Header exists
		},
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success for header presence check: %s", result.Error)
	}
}
