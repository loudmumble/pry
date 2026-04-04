package macro

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
)

// --- 7.10: JSON Path extraction tests ---

func TestEvaluateJSONPathSimple(t *testing.T) {
	body := []byte(`{"access_token":"abc123","status":"ok"}`)
	val, err := evaluateJSONPath(body, "$.access_token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "abc123" {
		t.Fatalf("expected abc123, got %q", val)
	}
}

func TestEvaluateJSONPathNested(t *testing.T) {
	body := []byte(`{"data":{"token":"nested_tok","count":42}}`)

	val, err := evaluateJSONPath(body, "$.data.token")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "nested_tok" {
		t.Fatalf("expected nested_tok, got %q", val)
	}

	val2, err := evaluateJSONPath(body, "$.data.count")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val2 != "42" {
		t.Fatalf("expected 42, got %q", val2)
	}
}

func TestEvaluateJSONPathArray(t *testing.T) {
	body := []byte(`{"items":[{"id":"first"},{"id":"second"}]}`)

	val, err := evaluateJSONPath(body, "$.items[0].id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "first" {
		t.Fatalf("expected first, got %q", val)
	}

	val2, err := evaluateJSONPath(body, "$.items[1].id")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val2 != "second" {
		t.Fatalf("expected second, got %q", val2)
	}
}

func TestEvaluateJSONPathErrors(t *testing.T) {
	tests := []struct {
		name string
		body []byte
		path string
	}{
		{"empty body", []byte{}, "$.token"},
		{"invalid json", []byte("not json"), "$.token"},
		{"missing key", []byte(`{"a":"b"}`), "$.missing"},
		{"out of range index", []byte(`{"items":[1]}`), "$.items[5]"},
		{"not an object", []byte(`"just a string"`), "$.token"},
		{"empty path", []byte(`{"a":1}`), "$"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := evaluateJSONPath(tt.body, tt.path)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestEvaluateJSONPathTypes(t *testing.T) {
	body := []byte(`{"s":"text","n":3.14,"b":true,"null_val":null}`)

	val, _ := evaluateJSONPath(body, "$.s")
	if val != "text" {
		t.Fatalf("expected text, got %q", val)
	}

	val, _ = evaluateJSONPath(body, "$.n")
	if val != "3.14" {
		t.Fatalf("expected 3.14, got %q", val)
	}

	val, _ = evaluateJSONPath(body, "$.b")
	if val != "true" {
		t.Fatalf("expected true, got %q", val)
	}

	val, _ = evaluateJSONPath(body, "$.null_val")
	if val != "" {
		t.Fatalf("expected empty string for null, got %q", val)
	}
}

func TestJSONExtractionInMacro(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, `{"data":{"token":"jwt_abc","items":[{"id":"item1"}]}}`)
	}))
	defer ts.Close()

	m := NewMacro("JSON Extract Test")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Extractions: []Extraction{
			{Name: "token", Source: "json", Pattern: "$.data.token"},
			{Name: "first_id", Source: "json", Pattern: "$.data.items[0].id"},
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
	if result.Variables["token"] != "jwt_abc" {
		t.Fatalf("expected token=jwt_abc, got %q", result.Variables["token"])
	}
	if result.Variables["first_id"] != "item1" {
		t.Fatalf("expected first_id=item1, got %q", result.Variables["first_id"])
	}
}

func TestJSONSourceInValidateMacro(t *testing.T) {
	m := &Macro{
		Name: "test",
		Steps: []MacroStep{{
			Method: "GET",
			URL:    "http://example.com",
			Extractions: []Extraction{
				{Name: "tok", Source: "json", Pattern: "$.token"},
			},
		}},
	}
	errs := ValidateMacro(m)
	if len(errs) != 0 {
		t.Fatalf("expected no errors for json source, got: %v", errs)
	}
}

// --- 7.11: Conditional branching tests ---

func TestEvaluateCondition(t *testing.T) {
	sr := StepResult{
		StatusCode:  200,
		Body:        `{"status":"ok"}`,
		Extractions: map[string]string{"token": "abc"},
	}

	tests := []struct {
		name     string
		cond     StepCondition
		expected bool
	}{
		{"status equals match", StepCondition{Type: "status_equals", Value: "200"}, true},
		{"status equals mismatch", StepCondition{Type: "status_equals", Value: "401"}, false},
		{"body contains match", StepCondition{Type: "body_contains", Value: "ok"}, true},
		{"body contains mismatch", StepCondition{Type: "body_contains", Value: "error"}, false},
		{"extraction empty - not empty", StepCondition{Type: "extraction_empty", Value: "token"}, false},
		{"extraction empty - missing", StepCondition{Type: "extraction_empty", Value: "missing"}, true},
		{"unknown type passes", StepCondition{Type: "unknown", Value: "x"}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := evaluateCondition(&tt.cond, sr)
			if result != tt.expected {
				t.Fatalf("expected %v, got %v", tt.expected, result)
			}
		})
	}
}

func TestConditionalBranchingAbort(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		fmt.Fprint(w, "forbidden")
	}))
	defer ts.Close()

	m := NewMacro("Abort Test")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Condition: &StepCondition{
			Type:    "status_equals",
			Value:   "200",
			OnFalse: -2, // abort
		},
	})
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL + "/should-not-reach",
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Success {
		t.Fatal("expected failure due to abort condition")
	}
	if len(result.StepResults) != 1 {
		t.Fatalf("expected 1 step result (aborted before step 2), got %d", len(result.StepResults))
	}
}

func TestConditionalBranchingJump(t *testing.T) {
	callCount := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.WriteHeader(200)
		fmt.Fprintf(w, "call %d", callCount)
	}))
	defer ts.Close()

	m := NewMacro("Jump Test")
	// Step 0: executes, condition fails, jumps to step 2.
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Condition: &StepCondition{
			Type:    "body_contains",
			Value:   "NEVER_MATCH",
			OnFalse: 2, // jump to step 2
		},
	})
	// Step 1: should be skipped.
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL + "/skipped",
	})
	// Step 2: should be reached.
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL + "/target",
	})

	client := &http.Client{}
	result, err := m.Execute(client)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Success {
		t.Fatalf("expected success: %s", result.Error)
	}
	// Should have 2 step results: step 0 and step 2 (step 1 skipped).
	if len(result.StepResults) != 2 {
		t.Fatalf("expected 2 step results (0 and 2), got %d", len(result.StepResults))
	}
	if result.StepResults[0].StepIndex != 0 {
		t.Fatalf("first result should be step 0, got %d", result.StepResults[0].StepIndex)
	}
	if result.StepResults[1].StepIndex != 2 {
		t.Fatalf("second result should be step 2, got %d", result.StepResults[1].StepIndex)
	}
}

func TestConditionalBranchingPass(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	m := NewMacro("Condition Pass Test")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Condition: &StepCondition{
			Type:    "status_equals",
			Value:   "200",
			OnFalse: -2,
		},
	})
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
	})

	client := &http.Client{}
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
}

// --- 7.12: Auto re-authentication tests ---

func TestHandleRequestWithRetryNoRetry(t *testing.T) {
	ts := newTestServer()
	defer ts.Close()

	sh := NewSessionHandler()

	loginMacro := NewMacro("Login")
	loginMacro.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
	})
	sh.AddMacro(loginMacro)
	sh.AddRule(SessionRule{
		Scope:   ".*",
		MacroID: loginMacro.ID,
		RunWhen: "always",
	})

	req, _ := http.NewRequest("GET", ts.URL+"/dashboard", nil)
	resp, err := sh.HandleRequestWithRetry(req, func(r *http.Request) (*http.Response, error) {
		client := &http.Client{}
		return client.Do(r)
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestHandleRequestWithRetryOn401(t *testing.T) {
	attempt := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			w.WriteHeader(200)
			return
		}
		attempt++
		if attempt == 1 {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
		fmt.Fprint(w, "success")
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	sh.RetryOn401 = true

	loginMacro := NewMacro("Login")
	loginMacro.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
	})
	sh.AddMacro(loginMacro)
	sh.AddRule(SessionRule{
		Scope:   ".*",
		MacroID: loginMacro.ID,
		RunWhen: "on_401",
	})
	// Also need an always rule so first HandleRequest(req,0) runs the macro.
	sh.AddRule(SessionRule{
		Scope:   ".*",
		MacroID: loginMacro.ID,
		RunWhen: "always",
	})

	req, _ := http.NewRequest("GET", ts.URL+"/protected", nil)
	resp, err := sh.HandleRequestWithRetry(req, func(r *http.Request) (*http.Response, error) {
		jar, _ := cookiejar.New(nil)
		client := &http.Client{Jar: jar}
		return client.Do(r)
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 on retry, got %d", resp.StatusCode)
	}
}

func TestHandleRequestWithRetryDisabled(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	sh.RetryOn401 = false // disabled

	req, _ := http.NewRequest("GET", ts.URL, nil)
	resp, err := sh.HandleRequestWithRetry(req, func(r *http.Request) (*http.Response, error) {
		client := &http.Client{}
		return client.Do(r)
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 (no retry), got %d", resp.StatusCode)
	}
}

// --- 7.13: Recording tests ---

func TestRecordingBasic(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sess", Value: "val123"})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, `{"token":"recorded_tok"}`)
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	sh.StartRecording()

	// Simulate a request/response pair.
	req, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader("user=admin"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}

	sh.RecordRequest(req, resp)
	resp.Body.Close()

	macro := sh.StopRecording()
	if macro == nil {
		t.Fatal("expected non-nil macro")
	}
	if len(macro.Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(macro.Steps))
	}

	step := macro.Steps[0]
	if step.Method != "POST" {
		t.Fatalf("expected POST, got %s", step.Method)
	}
	if !strings.Contains(step.URL, "/login") {
		t.Fatalf("expected /login in URL, got %s", step.URL)
	}

	// Should have cookie extraction + token extraction.
	hasCookieExt := false
	hasTokenExt := false
	for _, ext := range step.Extractions {
		if ext.Source == "cookie" && ext.Name == "sess" {
			hasCookieExt = true
		}
		if ext.Source == "json" && ext.Name == "token" {
			hasTokenExt = true
		}
	}
	if !hasCookieExt {
		t.Fatal("expected cookie extraction for 'sess'")
	}
	if !hasTokenExt {
		t.Fatal("expected json extraction for 'token'")
	}
}

func TestRecordingNotActive(t *testing.T) {
	sh := NewSessionHandler()
	// Not recording -- RecordRequest should be a no-op.
	req, _ := http.NewRequest("GET", "http://example.com", nil)
	sh.RecordRequest(req, nil)

	macro := sh.StopRecording()
	if len(macro.Steps) != 0 {
		t.Fatalf("expected 0 steps when not recording, got %d", len(macro.Steps))
	}
}

func TestRecordingMultipleRequests(t *testing.T) {
	sh := NewSessionHandler()
	sh.StartRecording()

	req1, _ := http.NewRequest("GET", "http://example.com/a", nil)
	sh.RecordRequest(req1, nil)

	req2, _ := http.NewRequest("POST", "http://example.com/b", strings.NewReader("data"))
	sh.RecordRequest(req2, nil)

	macro := sh.StopRecording()
	if len(macro.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(macro.Steps))
	}
	if macro.Steps[0].Method != "GET" {
		t.Fatalf("step 0: expected GET, got %s", macro.Steps[0].Method)
	}
	if macro.Steps[1].Method != "POST" {
		t.Fatalf("step 1: expected POST, got %s", macro.Steps[1].Method)
	}
}

func TestRecordingPreservesRequestBody(t *testing.T) {
	sh := NewSessionHandler()
	sh.StartRecording()

	body := "test body content"
	req, _ := http.NewRequest("POST", "http://example.com", strings.NewReader(body))
	sh.RecordRequest(req, nil)

	// The request body should have been restored for other consumers.
	restored, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("failed to read restored body: %v", err)
	}
	if string(restored) != body {
		t.Fatalf("expected restored body %q, got %q", body, string(restored))
	}
}

// --- 7.14: Shared cookie jar tests ---

func TestSetCookieJar(t *testing.T) {
	sh := NewSessionHandler()
	originalJar := sh.CookieJar

	newJar, _ := cookiejar.New(nil)
	sh.SetCookieJar(newJar)

	if sh.CookieJar == originalJar {
		t.Fatal("expected cookie jar to be replaced")
	}
	if sh.CookieJar != newJar {
		t.Fatal("expected cookie jar to be the new jar")
	}
}

// --- 7.15: ApplyAs tests ---

func TestApplyAsHeader(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, `{"status":"ok","csrf_token":"tok_xyz789"}`)
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	m := NewMacro("ApplyAs Header")
	m.AddStep(MacroStep{
		Method: "POST",
		URL:    ts.URL + "/login",
		Extractions: []Extraction{
			{Name: "X-Custom-Token", Source: "body", Pattern: `"csrf_token":"([^"]+)"`, Group: 1, ApplyAs: "header"},
		},
	})
	sh.AddMacro(m)
	sh.AddRule(SessionRule{Scope: ".*", MacroID: m.ID, RunWhen: "always"})

	req, _ := http.NewRequest("GET", ts.URL+"/api", nil)
	err := sh.HandleRequest(req, 0)
	if err != nil {
		t.Fatalf("HandleRequest failed: %v", err)
	}
	if req.Header.Get("X-Custom-Token") != "tok_xyz789" {
		t.Fatalf("expected X-Custom-Token header, got %q", req.Header.Get("X-Custom-Token"))
	}
}

func TestApplyAsCookie(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `tok_abc`)
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	m := NewMacro("ApplyAs Cookie")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Extractions: []Extraction{
			{Name: "my_session", Source: "body", Pattern: `(tok_\w+)`, Group: 1, ApplyAs: "cookie"},
		},
	})
	sh.AddMacro(m)
	sh.AddRule(SessionRule{Scope: ".*", MacroID: m.ID, RunWhen: "always"})

	req, _ := http.NewRequest("GET", ts.URL+"/page", nil)
	err := sh.HandleRequest(req, 0)
	if err != nil {
		t.Fatalf("HandleRequest failed: %v", err)
	}
	found := false
	for _, c := range req.Cookies() {
		if c.Name == "my_session" && c.Value == "tok_abc" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected my_session cookie to be applied")
	}
}

func TestApplyAsQueryParam(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `key123`)
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	m := NewMacro("ApplyAs Query")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Extractions: []Extraction{
			{Name: "api_key", Source: "body", Pattern: `(\w+)`, Group: 1, ApplyAs: "query_param"},
		},
	})
	sh.AddMacro(m)
	sh.AddRule(SessionRule{Scope: ".*", MacroID: m.ID, RunWhen: "always"})

	req, _ := http.NewRequest("GET", ts.URL+"/data", nil)
	err := sh.HandleRequest(req, 0)
	if err != nil {
		t.Fatalf("HandleRequest failed: %v", err)
	}
	if req.URL.Query().Get("api_key") != "key123" {
		t.Fatalf("expected api_key query param, got %q", req.URL.Query().Get("api_key"))
	}
}

func TestApplyAsFallbackHeuristic(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `mytoken123`)
	}))
	defer ts.Close()

	sh := NewSessionHandler()
	m := NewMacro("Heuristic Fallback")
	m.AddStep(MacroStep{
		Method: "GET",
		URL:    ts.URL,
		Extractions: []Extraction{
			// No ApplyAs set, name contains "token" -> should fall back to header heuristic.
			{Name: "csrf_token", Source: "body", Pattern: `(\w+)`, Group: 1},
		},
	})
	sh.AddMacro(m)
	sh.AddRule(SessionRule{Scope: ".*", MacroID: m.ID, RunWhen: "always"})

	req, _ := http.NewRequest("GET", ts.URL+"/page", nil)
	err := sh.HandleRequest(req, 0)
	if err != nil {
		t.Fatalf("HandleRequest failed: %v", err)
	}
	if req.Header.Get("csrf_token") != "mytoken123" {
		t.Fatalf("expected csrf_token header via heuristic, got %q", req.Header.Get("csrf_token"))
	}
}

// --- 7.10: parseArrayIndex tests ---

func TestParseArrayIndex(t *testing.T) {
	tests := []struct {
		input   string
		name    string
		idx     int
		hasIdx  bool
	}{
		{"items", "items", 0, false},
		{"items[0]", "items", 0, true},
		{"items[5]", "items", 5, true},
		{"[0]", "", 0, true},
		{"items[abc]", "items[abc]", 0, false},   // non-numeric index
		{"items[]", "items[]", 0, false},           // empty brackets
		{"items[", "items[", 0, false},             // unclosed bracket
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			name, idx, hasIdx := parseArrayIndex(tt.input)
			if name != tt.name || idx != tt.idx || hasIdx != tt.hasIdx {
				t.Fatalf("parseArrayIndex(%q) = (%q, %d, %v), want (%q, %d, %v)",
					tt.input, name, idx, hasIdx, tt.name, tt.idx, tt.hasIdx)
			}
		})
	}
}
