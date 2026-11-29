// Package macro implements session handling macros for recording and replaying
// HTTP request sequences to maintain authentication during scanning.
// This is the pry equivalent of Burp Suite Pro's Session Handling Rules.
package macro

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/internal/config"
)

// Macro defines a recorded sequence of HTTP requests that can be replayed
// to establish or maintain a session (e.g., login flows, CSRF token acquisition).
type Macro struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Steps       []MacroStep       `json:"steps"`
	Variables   map[string]string `json:"variables"` // extracted values carried between steps
}

// MacroStep is a single HTTP request within a macro, along with extraction
// and validation rules to apply to the response.
type MacroStep struct {
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	Extractions []Extraction      `json:"extractions"` // values to extract from response
	Validations []Validation      `json:"validations"` // check response meets expectations
	Timeout     time.Duration     `json:"timeout"`
	Condition   *StepCondition    `json:"condition,omitempty"` // optional conditional branching
}

// StepCondition defines a post-execution condition that can redirect
// the macro flow to a different step or abort execution.
type StepCondition struct {
	Type    string `json:"type"`     // "status_equals", "body_contains", "extraction_empty"
	Value   string `json:"value"`    // expected value for the check
	OnFalse int    `json:"on_false"` // step index to jump to (-1 = skip to next, -2 = abort)
}

// Extraction defines how to pull a value from an HTTP response and store it
// as a named variable for use in subsequent steps.
type Extraction struct {
	Name    string `json:"name"`               // variable name to store result
	Source  string `json:"source"`             // "header", "body", "cookie", "status", "json"
	Pattern string `json:"pattern"`            // regex with capture group, header/cookie name, or JSON path (e.g. $.data.token)
	Group   int    `json:"group"`              // regex capture group (0 = whole match)
	ApplyAs string `json:"apply_as,omitempty"` // how to apply: "header", "cookie", "query_param", "body_replace", "" (auto heuristic)
}

// Validation defines an assertion against the HTTP response to verify
// the step produced the expected result.
type Validation struct {
	Source  string `json:"source"`  // "status", "header", "body"
	Pattern string `json:"pattern"` // expected value or regex
	IsRegex bool   `json:"is_regex"`
	Negate  bool   `json:"negate"` // true = must NOT match
}

// MacroResult holds the aggregate outcome of executing all steps in a macro.
type MacroResult struct {
	StepResults []StepResult      `json:"step_results"`
	Variables   map[string]string `json:"variables"`
	Success     bool              `json:"success"`
	Error       string            `json:"error,omitempty"`
}

// StepResult captures the outcome of a single macro step execution.
type StepResult struct {
	StepIndex   int                 `json:"step_index"`
	StatusCode  int                 `json:"status_code"`
	Headers     map[string][]string `json:"headers"`
	Body        string              `json:"body"`
	DurationMs  int64               `json:"duration_ms"`
	Extractions map[string]string   `json:"extractions"` // extracted values
	Validations []ValidationResult  `json:"validations"`
	Error       string              `json:"error,omitempty"`
}

// ValidationResult records whether a single validation passed or failed.
type ValidationResult struct {
	Validation Validation `json:"validation"`
	Passed     bool       `json:"passed"`
	Actual     string     `json:"actual"`
}

// SessionHandler manages a collection of macros and session rules, providing
// automatic macro execution based on request scope and response conditions.
type SessionHandler struct {
	Macros     []*Macro
	CookieJar  http.CookieJar
	Rules      []SessionRule
	RetryOn401 bool // when true, auto re-auth on 401/403 and retry once
	mu         sync.Mutex
	regexCache map[string]*regexp.Regexp
	recording  bool        // true while recording proxy traffic
	recorded   []MacroStep // steps captured during recording
}

// SessionRule maps a URL scope pattern to a macro that should be executed
// before (or in response to) matching requests.
type SessionRule struct {
	Scope   string `json:"scope"`    // URL regex pattern -- which requests trigger this rule
	MacroID string `json:"macro_id"` // which macro to run before the request
	RunWhen string `json:"run_when"` // "always", "on_401", "on_403", "on_invalid_session"
}

// generateID returns a short random hex identifier.
func generateID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// NewMacro creates a new macro with the given name and a generated ID.
func NewMacro(name string) *Macro {
	return &Macro{
		ID:        generateID(),
		Name:      name,
		Steps:     []MacroStep{},
		Variables: make(map[string]string),
	}
}

// AddStep appends a step to the macro.
func (m *Macro) AddStep(step MacroStep) {
	m.Steps = append(m.Steps, step)
}

// substituteVariables replaces {{variable_name}} placeholders in s with
// values from the variables map.
func substituteVariables(s string, vars map[string]string) string {
	result := s
	for k, v := range vars {
		result = strings.ReplaceAll(result, "{{"+k+"}}", v)
	}
	return result
}

// Execute runs all steps in sequence using the provided HTTP client.
// Variables extracted in earlier steps are substituted into later steps.
func (m *Macro) Execute(client *http.Client) (*MacroResult, error) {
	if client == nil {
		return nil, fmt.Errorf("http client is required")
	}
	if len(m.Steps) == 0 {
		return nil, fmt.Errorf("macro has no steps")
	}

	result := &MacroResult{
		StepResults: make([]StepResult, 0, len(m.Steps)),
		Variables:   make(map[string]string),
		Success:     true,
	}

	// Regex cache shared across all steps in this execution.
	regexCache := make(map[string]*regexp.Regexp)

	// Seed with any pre-set variables.
	for k, v := range m.Variables {
		result.Variables[k] = v
	}

	// Index-based loop to support conditional branching (StepCondition.OnFalse jump targets).
	maxExecutions := len(m.Steps) * 10
	if maxExecutions < 50 {
		maxExecutions = 50
	}
	executed := 0
	i := 0
	for i < len(m.Steps) {
		if executed >= maxExecutions {
			result.Success = false
			result.Error = fmt.Sprintf("macro aborted: exceeded maximum step iterations (%d)", maxExecutions)
			break
		}
		executed++
		step := m.Steps[i]
		sr := m.executeStep(client, i, step, result.Variables, regexCache)
		result.StepResults = append(result.StepResults, sr)

		if sr.Error != "" {
			result.Success = false
			result.Error = fmt.Sprintf("step %d failed: %s", i, sr.Error)
			break
		}

		// Merge extracted values into running variable set.
		for k, v := range sr.Extractions {
			result.Variables[k] = v
		}

		// Check validations.
		for _, vr := range sr.Validations {
			if !vr.Passed {
				result.Success = false
				result.Error = fmt.Sprintf("step %d validation failed: source=%s pattern=%s actual=%s",
					i, vr.Validation.Source, vr.Validation.Pattern, vr.Actual)
				break
			}
		}
		if !result.Success {
			break
		}

		// Evaluate conditional branching (7.11) after successful step execution.
		if step.Condition != nil {
			if !evaluateCondition(step.Condition, sr) {
				switch step.Condition.OnFalse {
				case -2: // abort macro
					result.Success = false
					result.Error = fmt.Sprintf("step %d condition failed (type=%s), aborting", i, step.Condition.Type)
					i = len(m.Steps)
					continue
				case -1: // skip to next step (default)
					i++
					continue
				default:
					if step.Condition.OnFalse >= 0 && step.Condition.OnFalse < len(m.Steps) {
						i = step.Condition.OnFalse
						continue
					}
				}
			}
		}

		i++
	}

	return result, nil
}

// executeStep sends a single request with variable substitution and processes the response.
// regexCache is shared across steps so extraction patterns are compiled once per macro execution.
func (m *Macro) executeStep(client *http.Client, idx int, step MacroStep, vars map[string]string, regexCache map[string]*regexp.Regexp) StepResult {
	sr := StepResult{
		StepIndex:   idx,
		Extractions: make(map[string]string),
	}

	// Apply variable substitution.
	reqURL := substituteVariables(step.URL, vars)
	reqBody := substituteVariables(step.Body, vars)
	reqHeaders := make(map[string]string, len(step.Headers))
	for k, v := range step.Headers {
		reqHeaders[k] = substituteVariables(v, vars)
	}

	method := strings.ToUpper(step.Method)
	if method == "" {
		method = "GET"
	}

	var body io.Reader
	if reqBody != "" {
		body = strings.NewReader(reqBody)
	}

	req, err := http.NewRequest(method, reqURL, body)
	if err != nil {
		sr.Error = fmt.Sprintf("failed to create request: %v", err)
		return sr
	}

	for k, v := range reqHeaders {
		lk := strings.ToLower(k)
		if lk == "host" {
			req.Host = v
			continue
		}
		if lk == "content-length" {
			continue
		}
		req.Header.Set(k, v)
	}

	timeout := step.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	// Use a per-step client with the appropriate timeout while preserving
	// the original client's transport and cookie jar.
	stepClient := &http.Client{
		Transport:     client.Transport,
		Jar:           client.Jar,
		CheckRedirect: client.CheckRedirect,
		Timeout:       timeout,
	}

	start := time.Now()
	resp, err := stepClient.Do(req)
	if err != nil {
		sr.Error = fmt.Sprintf("request failed: %v", err)
		sr.DurationMs = maxInt64(time.Since(start).Milliseconds(), 1)
		return sr
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
	if err != nil {
		sr.Error = fmt.Sprintf("failed to read response: %v", err)
		sr.DurationMs = maxInt64(time.Since(start).Milliseconds(), 1)
		return sr
	}

	sr.DurationMs = time.Since(start).Milliseconds()
	sr.StatusCode = resp.StatusCode
	sr.Body = string(respBody)
	sr.Headers = make(map[string][]string)
	for k, v := range resp.Header {
		sr.Headers[k] = v
	}

	// Run extractions (regexCache avoids recompiling the same patterns across steps).
	for _, ext := range step.Extractions {
		val := runExtraction(ext, resp, sr.Body, regexCache)
		if val != "" {
			sr.Extractions[ext.Name] = val
		}
	}

	// Run validations.
	for _, val := range step.Validations {
		vr := runValidation(val, resp, sr.Body)
		sr.Validations = append(sr.Validations, vr)
	}

	return sr
}

// runExtraction extracts a value from the response according to the Extraction rule.
// If regexCache is non-nil, compiled body regexps are cached for reuse across calls.
func runExtraction(ext Extraction, resp *http.Response, body string, regexCache map[string]*regexp.Regexp) string {
	switch ext.Source {
	case "body":
		var re *regexp.Regexp
		if regexCache != nil {
			if cached, ok := regexCache[ext.Pattern]; ok {
				re = cached
			} else {
				var err error
				re, err = regexp.Compile(ext.Pattern)
				if err != nil {
					return ""
				}
				regexCache[ext.Pattern] = re
			}
		} else {
			var err error
			re, err = regexp.Compile(ext.Pattern)
			if err != nil {
				return ""
			}
		}
		matches := re.FindStringSubmatch(body)
		if ext.Group < len(matches) {
			return matches[ext.Group]
		}
		return ""

	case "header":
		val := resp.Header.Get(ext.Pattern)
		return val

	case "cookie":
		for _, c := range resp.Cookies() {
			if c.Name == ext.Pattern {
				return c.Value
			}
		}
		return ""

	case "json":
		val, err := evaluateJSONPath([]byte(body), ext.Pattern)
		if err != nil {
			return ""
		}
		return val

	case "status":
		return fmt.Sprintf("%d", resp.StatusCode)
	}
	return ""
}

// runValidation checks whether the response satisfies the Validation rule.
func runValidation(val Validation, resp *http.Response, body string) ValidationResult {
	vr := ValidationResult{
		Validation: val,
	}

	var actual string
	switch val.Source {
	case "status":
		actual = fmt.Sprintf("%d", resp.StatusCode)
	case "header":
		// Pattern format for header validation: "Header-Name: expected"
		// Or just check if header exists with the pattern as header name.
		actual = resp.Header.Get(val.Pattern)
		if actual == "" {
			// Treat pattern as a header name check.
			vr.Actual = ""
			vr.Passed = val.Negate
			return vr
		}
		vr.Actual = actual
		vr.Passed = !val.Negate
		return vr
	case "body":
		actual = body
	default:
		vr.Actual = ""
		vr.Passed = val.Negate
		return vr
	}

	vr.Actual = actual

	if val.IsRegex {
		re, err := regexp.Compile(val.Pattern)
		if err != nil {
			vr.Passed = val.Negate
			return vr
		}
		matched := re.MatchString(actual)
		if val.Negate {
			vr.Passed = !matched
		} else {
			vr.Passed = matched
		}
	} else {
		matched := strings.Contains(actual, val.Pattern)
		if val.Negate {
			vr.Passed = !matched
		} else {
			vr.Passed = matched
		}
	}

	return vr
}

// NewSessionHandler creates a SessionHandler with an initialized cookie jar.
func NewSessionHandler() *SessionHandler {
	jar, _ := cookiejar.New(nil)
	return &SessionHandler{
		Macros:    []*Macro{},
		CookieJar: jar,
		Rules:     []SessionRule{},
	}
}

// AddMacro registers a macro with the session handler.
func (sh *SessionHandler) AddMacro(m *Macro) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.Macros = append(sh.Macros, m)
}

// AddRule adds a session rule that maps URL patterns to macro executions.
func (sh *SessionHandler) AddRule(rule SessionRule) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.Rules = append(sh.Rules, rule)
}

// SetRules replaces all session rules (preserving the shared cookie jar).
func (sh *SessionHandler) SetRules(rules []SessionRule) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.Rules = rules
}

// SetMacros replaces the registered macros available to session rules.
func (sh *SessionHandler) SetMacros(macros []*Macro) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.Macros = macros
}

// SetRetryOn401 toggles automatic re-auth + retry on 401/403 responses.
func (sh *SessionHandler) SetRetryOn401(v bool) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.RetryOn401 = v
}

// Snapshot returns the current rules and retry setting for display.
func (sh *SessionHandler) Snapshot() ([]SessionRule, bool) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	rules := make([]SessionRule, len(sh.Rules))
	copy(rules, sh.Rules)
	return rules, sh.RetryOn401
}

// HandleRequest examines session rules and runs matching macros, applying
// resulting cookies/tokens to the request. The statusCode parameter allows
// callers to pass the status code from a prior response (use 0 on first call).
func (sh *SessionHandler) HandleRequest(req *http.Request, statusCode int) error {
	sh.mu.Lock()
	defer sh.mu.Unlock()

	for _, rule := range sh.Rules {
		if !sh.matchesScope(rule.Scope, req.URL.String()) {
			continue
		}

		if !sh.shouldRun(rule.RunWhen, statusCode) {
			continue
		}

		m := sh.findMacro(rule.MacroID)
		if m == nil {
			continue
		}

		client := &http.Client{
			Jar:     sh.CookieJar,
			Timeout: 30 * time.Second,
		}

		result, err := m.Execute(client)
		if err != nil {
			return fmt.Errorf("macro %q execution failed: %w", m.Name, err)
		}
		if !result.Success {
			return fmt.Errorf("macro %q failed: %s", m.Name, result.Error)
		}

		// Apply cookies from the jar to the outgoing request, replacing any stale cookie with the same name.
		jarCookies := sh.CookieJar.Cookies(req.URL)
		if len(jarCookies) > 0 {
			existing := req.Cookies()
			updated := make(map[string]*http.Cookie, len(existing)+len(jarCookies))
			order := make([]string, 0, len(existing)+len(jarCookies))
			for _, c := range existing {
				if _, seen := updated[c.Name]; !seen {
					order = append(order, c.Name)
				}
				updated[c.Name] = c
			}
			for _, c := range jarCookies {
				if _, seen := updated[c.Name]; !seen {
					order = append(order, c.Name)
				}
				updated[c.Name] = c
			}
			req.Header.Del("Cookie")
			for _, name := range order {
				req.AddCookie(updated[name])
			}
		}

		// Apply extracted variables using ApplyAs when set, fall back to heuristic.
		sh.applyExtractions(req, m, result)
	}

	return nil
}

// HandleRequestWithRetry wraps HandleRequest and, when RetryOn401 is enabled,
// automatically re-runs associated macros on 401/403 and retries the request once.
// The doRequest callback performs the actual HTTP request; it is called up to 2 times.
func (sh *SessionHandler) HandleRequestWithRetry(req *http.Request, doRequest func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	sh.mu.Lock()
	retryEnabled := sh.RetryOn401
	sh.mu.Unlock()

	// Buffer request body so POST/PUT/PATCH retries can rewind it if needed.
	var savedBody []byte
	if retryEnabled && req.Body != nil && req.GetBody == nil {
		if b, readErr := io.ReadAll(io.LimitReader(req.Body, 10<<20)); readErr == nil {
			_ = req.Body.Close()
			savedBody = b
			req.Body = io.NopCloser(bytes.NewReader(savedBody))
		}
	}

	// First pass: run "always" macros.
	if err := sh.HandleRequest(req, 0); err != nil {
		return nil, err
	}

	resp, err := doRequest(req)
	if err != nil {
		return nil, err
	}

	// If auto re-auth is disabled or response is not 401/403, return as-is.
	if !retryEnabled || (resp.StatusCode != 401 && resp.StatusCode != 403) {
		return resp, nil
	}

	// Re-run macros triggered by the auth failure status code.
	if err := sh.HandleRequest(req, resp.StatusCode); err != nil {
		return resp, nil // return original response on macro failure
	}

	// Rewind request body before retrying.
	if req.GetBody != nil {
		if newBody, gerr := req.GetBody(); gerr == nil {
			req.Body = newBody
		}
	} else if savedBody != nil {
		req.Body = io.NopCloser(bytes.NewReader(savedBody))
	}

	// Retry the original request once with updated credentials.
	retryResp, retryErr := doRequest(req)
	if retryErr != nil {
		return resp, nil // return original response on retry failure
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}

	return retryResp, nil
}

// applyExtractions applies extracted variables to the request. When an extraction
// has ApplyAs set, it uses that method. Otherwise falls back to the name-based heuristic.
func (sh *SessionHandler) applyExtractions(req *http.Request, m *Macro, result *MacroResult) {
	// Build a lookup of extraction ApplyAs by variable name.
	applyAsMap := make(map[string]string)
	for _, step := range m.Steps {
		for _, ext := range step.Extractions {
			if ext.ApplyAs != "" {
				applyAsMap[ext.Name] = ext.ApplyAs
			}
		}
	}

	for k, v := range result.Variables {
		applyAs, hasExplicit := applyAsMap[k]
		if hasExplicit {
			switch applyAs {
			case "header":
				req.Header.Set(k, v)
			case "cookie":
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			case "query_param":
				q := req.URL.Query()
				q.Set(k, v)
				req.URL.RawQuery = q.Encode()
			case "body_replace":
				if req.Body != nil && req.ContentLength != 0 {
					bodyBytes, readErr := io.ReadAll(req.Body)
					if readErr == nil {
						replaced := strings.ReplaceAll(string(bodyBytes), "{{"+k+"}}", v)
						req.Body = io.NopCloser(strings.NewReader(replaced))
						req.ContentLength = int64(len(replaced))
					}
				}
			}
			continue
		}

		// Fall back to original heuristic for backward compatibility.
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "csrf") ||
			strings.Contains(lk, "authorization") {
			req.Header.Set(k, v)
		}
	}
}

// RunMacro manually executes a specific macro by ID.
func (sh *SessionHandler) RunMacro(macroID string) (*MacroResult, error) {
	sh.mu.Lock()
	macro := sh.findMacro(macroID)
	sh.mu.Unlock()

	if macro == nil {
		return nil, fmt.Errorf("macro %q not found", macroID)
	}

	client := &http.Client{
		Jar:     sh.CookieJar,
		Timeout: 30 * time.Second,
	}

	return macro.Execute(client)
}

// GetCookies returns cookies for the given URL from the shared jar.
func (sh *SessionHandler) GetCookies(u *url.URL) []*http.Cookie {
	return sh.CookieJar.Cookies(u)
}

// SetCookies sets cookies for the given URL in the shared jar.
func (sh *SessionHandler) SetCookies(u *url.URL, cookies []*http.Cookie) {
	sh.CookieJar.SetCookies(u, cookies)
}

// SaveMacro serializes a macro to JSON and writes it to the given path.
func SaveMacro(m *Macro, path string) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal macro: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write macro file: %w", err)
	}
	return nil
}

// LoadMacro reads a macro from a JSON file at the given path.
func LoadMacro(path string) (*Macro, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read macro file: %w", err)
	}
	var m Macro
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("failed to parse macro file: %w", err)
	}
	if m.Variables == nil {
		m.Variables = make(map[string]string)
	}
	return &m, nil
}

// ValidateMacro checks a macro for common configuration errors.
func ValidateMacro(m *Macro) []string {
	var errs []string

	if m.Name == "" {
		errs = append(errs, "macro name is required")
	}
	if len(m.Steps) == 0 {
		errs = append(errs, "macro must have at least one step")
	}

	for i, step := range m.Steps {
		if step.URL == "" {
			errs = append(errs, fmt.Sprintf("step %d: URL is required", i))
		}
		if step.Method == "" {
			errs = append(errs, fmt.Sprintf("step %d: method is required", i))
		}
		for j, ext := range step.Extractions {
			if ext.Name == "" {
				errs = append(errs, fmt.Sprintf("step %d extraction %d: name is required", i, j))
			}
			validSources := map[string]bool{"header": true, "body": true, "cookie": true, "status": true, "json": true}
			if !validSources[ext.Source] {
				errs = append(errs, fmt.Sprintf("step %d extraction %d: invalid source %q (must be header, body, cookie, status, or json)", i, j, ext.Source))
			}
			if ext.Source == "body" && ext.Pattern != "" {
				if _, err := regexp.Compile(ext.Pattern); err != nil {
					errs = append(errs, fmt.Sprintf("step %d extraction %d: invalid regex pattern: %v", i, j, err))
				}
			}
		}
		for j, val := range step.Validations {
			validSources := map[string]bool{"status": true, "header": true, "body": true}
			if !validSources[val.Source] {
				errs = append(errs, fmt.Sprintf("step %d validation %d: invalid source %q (must be status, header, or body)", i, j, val.Source))
			}
			if val.IsRegex && val.Pattern != "" {
				if _, err := regexp.Compile(val.Pattern); err != nil {
					errs = append(errs, fmt.Sprintf("step %d validation %d: invalid regex pattern: %v", i, j, err))
				}
			}
		}
	}

	return errs
}

// matchesScope checks whether a URL matches the scope regex pattern.
func (sh *SessionHandler) matchesScope(pattern, urlStr string) bool {
	if pattern == "" {
		return true
	}
	if sh.regexCache == nil {
		sh.regexCache = make(map[string]*regexp.Regexp)
	}
	re, ok := sh.regexCache[pattern]
	if !ok {
		var err error
		re, err = regexp.Compile(pattern)
		if err != nil {
			return false
		}
		sh.regexCache[pattern] = re
	}
	return re.MatchString(urlStr)
}

// shouldRun determines whether a macro should execute based on the RunWhen
// condition and the current HTTP status code.
func (sh *SessionHandler) shouldRun(runWhen string, statusCode int) bool {
	switch runWhen {
	case "always", "":
		return true
	case "on_401":
		return statusCode == 401
	case "on_403":
		return statusCode == 403
	case "on_invalid_session":
		return statusCode == 401 || statusCode == 403
	}
	return false
}

// findMacro looks up a macro by its ID. Caller must hold sh.mu.
func (sh *SessionHandler) findMacro(id string) *Macro {
	for _, m := range sh.Macros {
		if m.ID == id {
			return m
		}
	}
	return nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
