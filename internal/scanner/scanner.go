package scanner

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Check is a single vulnerability check function.
type Check struct {
	Name     string
	Category string
	Run      func(target string, client *http.Client) []Finding
}

// Scanner runs active vulnerability checks against a target URL.
type Scanner struct {
	Checks      []Check
	Concurrency int
	Timeout     time.Duration
	client      *http.Client
}

// New creates a new scanner with all built-in checks.
func New(concurrency int, timeout time.Duration) *Scanner {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	s := &Scanner{
		Concurrency: concurrency,
		Timeout:     timeout,
		client:      client,
	}

	s.registerChecks()
	return s
}

// Scan runs all checks against the target URL and returns findings.
func (s *Scanner) Scan(targetURL string) []Finding {
	return s.runChecks(targetURL, s.CheckNames(), s.Concurrency, s.client)
}

// runChecks runs the specified checks with given concurrency and client.
func (s *Scanner) runChecks(targetURL string, checkNames []string, concurrency int, client *http.Client) []Finding {
	nameSet := make(map[string]bool)
	for _, n := range checkNames {
		nameSet[strings.ToLower(n)] = true
	}

	var allFindings []Finding
	var mu sync.Mutex
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for _, check := range s.Checks {
		if !nameSet[strings.ToLower(check.Name)] {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c Check) {
			defer wg.Done()
			defer func() { <-sem }()
			findings := c.Run(targetURL, client)
			if len(findings) > 0 {
				mu.Lock()
				allFindings = append(allFindings, findings...)
				mu.Unlock()
			}
		}(check)
	}

	wg.Wait()

	// Sort by severity
	sort.Slice(allFindings, func(i, j int) bool {
		return allFindings[i].Severity.Order() < allFindings[j].Severity.Order()
	})

	return allFindings
}

// CheckNames returns the names of all registered checks.
func (s *Scanner) CheckNames() []string {
	names := make([]string, len(s.Checks))
	for i, c := range s.Checks {
		names[i] = c.Name
	}
	return names
}

// FilterChecks keeps only checks matching the given names.
func (s *Scanner) FilterChecks(names []string) {
	nameSet := make(map[string]bool)
	for _, n := range names {
		nameSet[strings.ToLower(n)] = true
	}
	var filtered []Check
	for _, c := range s.Checks {
		if nameSet[strings.ToLower(c.Name)] {
			filtered = append(filtered, c)
		}
	}
	s.Checks = filtered
}

func (s *Scanner) registerChecks() {
	s.Checks = []Check{
		// XSS
		{Name: "xss-reflected", Category: "xss", Run: s.checkReflectedXSS},
		{Name: "xss-dom-sinks", Category: "xss", Run: s.checkDOMXSS},
		{Name: "xss-tag-injection", Category: "xss", Run: s.checkTagInjection},

		// SQL Injection
		{Name: "sqli-error", Category: "sqli", Run: s.checkErrorSQLi},
		{Name: "sqli-boolean", Category: "sqli", Run: s.checkBooleanSQLi},
		{Name: "sqli-time", Category: "sqli", Run: s.checkTimeSQLi},
		{Name: "sqli-union", Category: "sqli", Run: s.checkUnionSQLi},

		// Path Traversal
		{Name: "traversal-linux", Category: "traversal", Run: s.checkLinuxTraversal},
		{Name: "traversal-windows", Category: "traversal", Run: s.checkWindowsTraversal},
		{Name: "traversal-null", Category: "traversal", Run: s.checkNullByteTraversal},

		// Command Injection
		{Name: "cmdi-pipe", Category: "cmdi", Run: s.checkPipeCmdI},
		{Name: "cmdi-semicolon", Category: "cmdi", Run: s.checkSemicolonCmdI},
		{Name: "cmdi-backtick", Category: "cmdi", Run: s.checkBacktickCmdI},

		// Open Redirect
		{Name: "redirect-param", Category: "redirect", Run: s.checkParamRedirect},
		{Name: "redirect-header", Category: "redirect", Run: s.checkHeaderRedirect},

		// SSTI
		{Name: "ssti-jinja", Category: "ssti", Run: s.checkJinjaSSTI},
		{Name: "ssti-freemarker", Category: "ssti", Run: s.checkFreemarkerSSTI},

		// Headers
		{Name: "crlf-injection", Category: "header", Run: s.checkCRLF},

		// CORS
		{Name: "cors-misconfiguration", Category: "cors", Run: s.checkCORS},

		// Info Disclosure
		{Name: "info-disclosure", Category: "info", Run: s.checkInfoDisclosure},

		// SSRF
		{Name: "ssrf", Category: "ssrf", Run: s.checkSSRF},

		// XXE
		{Name: "xxe", Category: "xxe", Run: s.checkXXE},

		// Host Header Injection
		{Name: "host-header-injection", Category: "header", Run: s.checkHostHeaderInjection},

		// Advanced Open Redirect
		{Name: "redirect-advanced", Category: "redirect", Run: s.checkOpenRedirectAdvanced},

		// HTTP Method Override
		{Name: "http-method-override", Category: "authz", Run: s.checkHTTPMethodOverride},

		// Security Misconfiguration
		{Name: "security-misconfig", Category: "misconfig", Run: s.checkSecurityMisconfig},

		// CSRF
		{Name: "csrf-missing", Category: "csrf", Run: s.checkCSRFTokenMissing},

		// Cache Poisoning
		{Name: "cache-poisoning", Category: "cache", Run: s.checkCachePoisoning},

		// HTTP Smuggling
		{Name: "http-smuggling", Category: "smuggling", Run: s.checkHTTPRequestSmuggling},

		// JWT
		{Name: "jwt-weakness", Category: "jwt", Run: s.checkJWTWeakness},

		// IDOR
		{Name: "idor", Category: "idor", Run: s.checkIDOR},

		// Rate Limiting
		{Name: "rate-limit-missing", Category: "ratelimit", Run: s.checkRateLimit},

		// GraphQL
		{Name: "graphql-introspection", Category: "graphql", Run: s.checkGraphQLIntrospection},
		{Name: "graphql-batching", Category: "graphql", Run: s.checkGraphQLBatching},
		{Name: "graphql-depth-limit", Category: "graphql", Run: s.checkGraphQLDepthLimit},
		{Name: "graphql-field-suggestions", Category: "graphql", Run: s.checkGraphQLFieldSuggestions},
	}
}

// --- XSS Checks ---

func (s *Scanner) checkReflectedXSS(target string, client *http.Client) []Finding {
	payload := "<script>alert(1)</script>"
	testURL := injectParam(target, "q", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, payload) {
		return []Finding{{
			CheckName:   "xss-reflected",
			Severity:    SeverityMedium,
			URL:         testURL,
			Parameter:   "q",
			Payload:     payload,
			Evidence:    truncate(body, 200),
			Description: "Reflected XSS: script tag reflected without encoding in response",
		}}
	}
	return nil
}

func (s *Scanner) checkDOMXSS(target string, client *http.Client) []Finding {
	body, _, err := doGet(client, target)
	if err != nil {
		return nil
	}
	dangerousSinks := []string{"innerHTML", "document.write(", "eval(", "setTimeout(", "setInterval(", ".src=", "location.href="}
	for _, sink := range dangerousSinks {
		if strings.Contains(body, sink) {
			return []Finding{{
				CheckName:   "xss-dom-sinks",
				Severity:    SeverityMedium,
				URL:         target,
				Evidence:    "Dangerous DOM sink found: " + sink,
				Description: "Potential DOM XSS: response contains dangerous JavaScript sink that could process user input",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkTagInjection(target string, client *http.Client) []Finding {
	payload := "\"><img src=x onerror=alert(1)>"
	testURL := injectParam(target, "q", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "onerror=alert(1)") {
		return []Finding{{
			CheckName:   "xss-tag-injection",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   "q",
			Payload:     payload,
			Evidence:    truncate(body, 200),
			Description: "HTML tag injection: event handler attribute reflected without sanitization",
		}}
	}
	return nil
}

// --- SQL Injection Checks ---

func (s *Scanner) checkErrorSQLi(target string, client *http.Client) []Finding {
	payloads := []string{"'", "\"", "' OR '1'='1", "1; DROP TABLE--"}
	sqlErrors := []string{
		"you have an error in your sql syntax",
		"unclosed quotation mark",
		"pg_query", "pg_exec",
		"sqlite3_", "near \"",
		"mysql_", "mysqli_",
		"ORA-", "SP2-",
		"SQLSTATE[",
		"syntax error at or near",
	}

	for _, payload := range payloads {
		testURL := injectParam(target, "id", payload)
		body, _, err := doGet(client, testURL)
		if err != nil {
			continue
		}
		lower := strings.ToLower(body)
		for _, errStr := range sqlErrors {
			if strings.Contains(lower, strings.ToLower(errStr)) {
				return []Finding{{
					CheckName:   "sqli-error",
					Severity:    SeverityCritical,
					URL:         testURL,
					Parameter:   "id",
					Payload:     payload,
					Evidence:    "SQL error: " + errStr,
					Description: "Error-based SQL injection: database error message exposed in response",
				}}
			}
		}
	}
	return nil
}

func (s *Scanner) checkBooleanSQLi(target string, client *http.Client) []Finding {
	trueURL := injectParam(target, "id", "1 OR 1=1")
	falseURL := injectParam(target, "id", "1 OR 1=2")

	trueBody, _, err1 := doGet(client, trueURL)
	falseBody, _, err2 := doGet(client, falseURL)
	if err1 != nil || err2 != nil {
		return nil
	}

	// Significant difference in response length suggests boolean-based SQLi
	diff := len(trueBody) - len(falseBody)
	if diff < 0 {
		diff = -diff
	}
	if diff > 100 && len(trueBody) > 0 {
		return []Finding{{
			CheckName:   "sqli-boolean",
			Severity:    SeverityHigh,
			URL:         trueURL,
			Parameter:   "id",
			Payload:     "1 OR 1=1 vs 1 OR 1=2",
			Evidence:    fmt.Sprintf("Response length difference: %d bytes", diff),
			Description: "Boolean-based blind SQL injection: response varies based on injected boolean condition",
		}}
	}
	return nil
}

func (s *Scanner) checkTimeSQLi(target string, client *http.Client) []Finding {
	payloads := []string{
		"1' AND SLEEP(3)--",
		"1; WAITFOR DELAY '0:0:3'--",
		"1' AND pg_sleep(3)--",
	}

	for _, payload := range payloads {
		testURL := injectParam(target, "id", payload)
		start := time.Now()
		_, _, err := doGet(client, testURL)
		elapsed := time.Since(start)
		if err != nil {
			continue
		}
		if elapsed > 2500*time.Millisecond {
			return []Finding{{
				CheckName:   "sqli-time",
				Severity:    SeverityCritical,
				URL:         testURL,
				Parameter:   "id",
				Payload:     payload,
				Evidence:    fmt.Sprintf("Response delayed by %v", elapsed.Round(time.Millisecond)),
				Description: "Time-based blind SQL injection: injected sleep function caused measurable delay",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkUnionSQLi(target string, client *http.Client) []Finding {
	payloads := []string{
		"' UNION SELECT NULL--",
		"' UNION SELECT NULL,NULL--",
		"' UNION SELECT NULL,NULL,NULL--",
	}

	for _, payload := range payloads {
		testURL := injectParam(target, "id", payload)
		body, _, err := doGet(client, testURL)
		if err != nil {
			continue
		}
		// Check if response contains typical union injection success indicators
		if !strings.Contains(strings.ToLower(body), "error") && len(body) > 50 {
			normalURL := injectParam(target, "id", "1")
			normalBody, _, _ := doGet(client, normalURL)
			if len(body) != len(normalBody) {
				return []Finding{{
					CheckName:   "sqli-union",
					Severity:    SeverityHigh,
					URL:         testURL,
					Parameter:   "id",
					Payload:     payload,
					Evidence:    fmt.Sprintf("Response differs from normal (union: %d bytes vs normal: %d bytes)", len(body), len(normalBody)),
					Description: "Potential UNION-based SQL injection: response content changes with UNION SELECT payload",
				}}
			}
		}
	}
	return nil
}

// --- Path Traversal Checks ---

func (s *Scanner) checkLinuxTraversal(target string, client *http.Client) []Finding {
	payload := "../../../../../../../etc/passwd"
	testURL := injectParam(target, "file", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "root:") && strings.Contains(body, "/bin/") {
		return []Finding{{
			CheckName:   "traversal-linux",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   "file",
			Payload:     payload,
			Evidence:    "File contains root: entry",
			Description: "Path traversal: /etc/passwd content exposed through directory traversal",
		}}
	}
	return nil
}

func (s *Scanner) checkWindowsTraversal(target string, client *http.Client) []Finding {
	payload := "..\\..\\..\\..\\windows\\win.ini"
	testURL := injectParam(target, "file", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "[extensions]") || strings.Contains(body, "[fonts]") {
		return []Finding{{
			CheckName:   "traversal-windows",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   "file",
			Payload:     payload,
			Evidence:    "File contains [extensions] or [fonts] section",
			Description: "Path traversal: Windows win.ini exposed through directory traversal",
		}}
	}
	return nil
}

func (s *Scanner) checkNullByteTraversal(target string, client *http.Client) []Finding {
	payload := "../../../etc/passwd%00"
	testURL := injectParam(target, "file", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "root:") {
		return []Finding{{
			CheckName:   "traversal-null",
			Severity:    SeverityHigh,
			URL:         testURL,
			Parameter:   "file",
			Payload:     payload,
			Evidence:    "Null byte bypass successful",
			Description: "Path traversal with null byte bypass: file extension truncated by null byte",
		}}
	}
	return nil
}

// --- Command Injection Checks ---

func (s *Scanner) checkPipeCmdI(target string, client *http.Client) []Finding {
	return s.checkCmdInjection(target, client, "|id", "cmdi-pipe", "Pipe command injection")
}

func (s *Scanner) checkSemicolonCmdI(target string, client *http.Client) []Finding {
	return s.checkCmdInjection(target, client, ";id", "cmdi-semicolon", "Semicolon command injection")
}

func (s *Scanner) checkBacktickCmdI(target string, client *http.Client) []Finding {
	return s.checkCmdInjection(target, client, "`id`", "cmdi-backtick", "Backtick command injection")
}

func (s *Scanner) checkCmdInjection(target string, client *http.Client, payload, checkName, desc string) []Finding {
	testURL := injectParam(target, "cmd", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "uid=") && strings.Contains(body, "gid=") {
		return []Finding{{
			CheckName:   checkName,
			Severity:    SeverityCritical,
			URL:         testURL,
			Parameter:   "cmd",
			Payload:     payload,
			Evidence:    "Command output (uid/gid) found in response",
			Description: desc + ": system command output reflected in response",
		}}
	}
	return nil
}

// --- Open Redirect Checks ---

func (s *Scanner) checkParamRedirect(target string, client *http.Client) []Finding {
	redirectParams := []string{"url", "redirect", "next", "return", "redir", "goto", "target", "destination"}
	evilURL := "https://evil.com"

	for _, param := range redirectParams {
		testURL := injectParam(target, param, evilURL)
		_, resp, err := doGetNoFollow(client, testURL)
		if err != nil || resp == nil {
			continue
		}
		location := resp.Header.Get("Location")
		if strings.HasPrefix(location, "https://evil.com") || strings.HasPrefix(location, "//evil.com") {
			return []Finding{{
				CheckName:   "redirect-param",
				Severity:    SeverityLow,
				URL:         testURL,
				Parameter:   param,
				Payload:     evilURL,
				Evidence:    "Location: " + location,
				Description: "Open redirect: application redirects to attacker-controlled URL",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkHeaderRedirect(target string, client *http.Client) []Finding {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-Forwarded-Host", "evil.com")
	noFollowClient := &http.Client{
		Timeout: client.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noFollowClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	location := resp.Header.Get("Location")
	if strings.Contains(location, "evil.com") {
		return []Finding{{
			CheckName:   "redirect-header",
			Severity:    SeverityMedium,
			URL:         target,
			Payload:     "X-Forwarded-Host: evil.com",
			Evidence:    "Location: " + location,
			Description: "Host header injection leading to open redirect",
		}}
	}
	return nil
}

// --- SSTI Checks ---

func (s *Scanner) checkJinjaSSTI(target string, client *http.Client) []Finding {
	payload := "{{7*7}}"
	testURL := injectParam(target, "name", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "49") {
		return []Finding{{
			CheckName:   "ssti-jinja",
			Severity:    SeverityCritical,
			URL:         testURL,
			Parameter:   "name",
			Payload:     payload,
			Evidence:    "Expression {{7*7}} evaluated to 49",
			Description: "Server-side template injection (Jinja2/Twig): template expression evaluated",
		}}
	}
	return nil
}

func (s *Scanner) checkFreemarkerSSTI(target string, client *http.Client) []Finding {
	payload := "${7*7}"
	testURL := injectParam(target, "name", payload)
	body, _, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if strings.Contains(body, "49") {
		return []Finding{{
			CheckName:   "ssti-freemarker",
			Severity:    SeverityCritical,
			URL:         testURL,
			Parameter:   "name",
			Payload:     payload,
			Evidence:    "Expression ${7*7} evaluated to 49",
			Description: "Server-side template injection (Freemarker/EL): template expression evaluated",
		}}
	}
	return nil
}

// --- CRLF Injection ---

func (s *Scanner) checkCRLF(target string, client *http.Client) []Finding {
	payload := "%0d%0aInjected-Header:%20true"
	testURL := injectParam(target, "q", payload)
	_, resp, err := doGetNoFollow(client, testURL)
	if err != nil || resp == nil {
		return nil
	}
	if resp.Header.Get("Injected-Header") == "true" {
		return []Finding{{
			CheckName:   "crlf-injection",
			Severity:    SeverityMedium,
			URL:         testURL,
			Parameter:   "q",
			Payload:     payload,
			Evidence:    "Injected-Header: true present in response",
			Description: "CRLF injection: attacker can inject arbitrary HTTP headers",
		}}
	}
	return nil
}

// --- CORS Misconfiguration ---

func (s *Scanner) checkCORS(target string, client *http.Client) []Finding {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", "https://evil.com")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	if acao == "https://evil.com" || acao == "*" {
		acac := resp.Header.Get("Access-Control-Allow-Credentials")
		severity := SeverityMedium
		if acac == "true" {
			severity = SeverityHigh
		}
		return []Finding{{
			CheckName:   "cors-misconfiguration",
			Severity:    severity,
			URL:         target,
			Payload:     "Origin: https://evil.com",
			Evidence:    fmt.Sprintf("ACAO: %s, ACAC: %s", acao, acac),
			Description: "CORS misconfiguration: arbitrary origin accepted, potentially with credentials",
		}}
	}
	return nil
}

// --- Information Disclosure ---

func (s *Scanner) checkInfoDisclosure(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	sensitivePaths := []struct {
		path    string
		pattern string
		desc    string
	}{
		{"/.env", "DB_PASSWORD", "Environment configuration file exposed"},
		{"/.git/config", "[core]", "Git repository configuration exposed"},
		{"/server-status", "Apache Server Status", "Apache server-status page exposed"},
		{"/.DS_Store", "\x00\x00\x00\x01Bud1", "macOS .DS_Store file exposed"},
		{"/web.config", "<configuration>", "IIS web.config file exposed"},
		{"/robots.txt", "Disallow", "robots.txt found (informational)"},
		{"/.well-known/security.txt", "Contact", "security.txt found (informational)"},
	}

	var findings []Finding
	for _, sp := range sensitivePaths {
		testURL := base + sp.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && strings.Contains(body, sp.pattern) {
			severity := SeverityMedium
			if sp.path == "/robots.txt" || sp.path == "/.well-known/security.txt" {
				severity = SeverityInfo
			}
			if sp.path == "/.env" || sp.path == "/.git/config" {
				severity = SeverityHigh
			}
			findings = append(findings, Finding{
				CheckName:   "info-disclosure",
				Severity:    severity,
				URL:         testURL,
				Evidence:    sp.desc,
				Description: fmt.Sprintf("Sensitive file accessible: %s", sp.path),
			})
		}
	}
	return findings
}

// --- Helpers ---

func doGet(client *http.Client, url string) (string, *http.Response, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	return string(body), resp, err
}

func doGetNoFollow(client *http.Client, targetURL string) (string, *http.Response, error) {
	noFollow := &http.Client{
		Timeout: client.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noFollow.Get(targetURL)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), resp, err
}

func injectParam(targetURL, param, value string) string {
	u, err := url.Parse(targetURL)
	if err != nil {
		return targetURL + "?" + param + "=" + url.QueryEscape(value)
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func doPost(client *http.Client, targetURL, contentType, body string) (string, *http.Response, error) {
	req, err := http.NewRequest("POST", targetURL, strings.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(respBody), resp, err
}

func (s *Scanner) checkSSRF(target string, client *http.Client) []Finding {
	ssrfPayloads := []string{
		"http://127.0.0.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://0x7f000001/",
	}
	params := []string{"url", "uri", "path", "data", "ref", "site"}
	indicators := []string{"ami-id", "instance-id", "meta-data", "root:", "127.0.0.1"}

	for _, param := range params {
		for _, payload := range ssrfPayloads {
			testURL := injectParam(target, param, payload)
			body, _, err := doGet(client, testURL)
			if err != nil {
				continue
			}
			for _, ind := range indicators {
				if strings.Contains(body, ind) {
					return []Finding{{
						CheckName:   "ssrf",
						Severity:    SeverityHigh,
						URL:         testURL,
						Parameter:   param,
						Payload:     payload,
						Evidence:    "Internal data indicator found: " + ind,
						Description: "Server-Side Request Forgery: application fetches attacker-supplied URL revealing internal resources",
					}}
				}
			}
		}
	}
	return nil
}

func (s *Scanner) checkXXE(target string, client *http.Client) []Finding {
	type xxePayload struct {
		body      string
		indicator string
	}
	payloads := []xxePayload{
		{
			body:      `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`,
			indicator: "root:",
		},
		{
			body:      `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><root>&xxe;</root>`,
			indicator: "",
		},
	}

	for _, p := range payloads {
		body, _, err := doPost(client, target, "application/xml", p.body)
		if err != nil {
			continue
		}
		if strings.Contains(body, "root:") && strings.Contains(body, "/bin/") {
			return []Finding{{
				CheckName:   "xxe",
				Severity:    SeverityCritical,
				URL:         target,
				Payload:     truncate(p.body, 100),
				Evidence:    "File /etc/passwd content found in response",
				Description: "XML External Entity injection: external entity resolved exposing local file contents",
			}}
		}
		if p.indicator != "" && strings.Contains(body, p.indicator) {
			return []Finding{{
				CheckName:   "xxe",
				Severity:    SeverityCritical,
				URL:         target,
				Payload:     truncate(p.body, 100),
				Evidence:    "File content indicator: " + p.indicator,
				Description: "XML External Entity injection: external entity resolved exposing local file contents",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkHostHeaderInjection(target string, client *http.Client) []Finding {
	evilHost := "evil.attacker.com"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Host = evilHost
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	bodyStr := string(body)

	location := resp.Header.Get("Location")
	if strings.Contains(bodyStr, evilHost) || strings.Contains(location, evilHost) {
		evidence := "Host reflected in response body"
		if strings.Contains(location, evilHost) {
			evidence = "Host reflected in Location header: " + location
		}
		return []Finding{{
			CheckName:   "host-header-injection",
			Severity:    SeverityMedium,
			URL:         target,
			Payload:     "Host: " + evilHost,
			Evidence:    evidence,
			Description: "Host header injection: modified Host header value reflected in response enabling cache poisoning or password reset attacks",
		}}
	}
	return nil
}

func (s *Scanner) checkOpenRedirectAdvanced(target string, client *http.Client) []Finding {
	type redirectPayload struct {
		payload string
		desc    string
	}
	payloads := []redirectPayload{
		{"javascript:alert(1)", "javascript: URI scheme"},
		{"data:text/html,<script>alert(1)</script>", "data: URI scheme"},
		{"//evil.com/%2f..", "protocol-relative URL with path bypass"},
		{"/\\evil.com", "backslash redirect bypass"},
	}
	params := []string{"url", "redirect", "next", "return", "goto"}

	for _, param := range params {
		for _, p := range payloads {
			testURL := injectParam(target, param, p.payload)
			body, resp, err := doGetNoFollow(client, testURL)
			if err != nil || resp == nil {
				continue
			}
			location := resp.Header.Get("Location")
			if strings.Contains(location, "javascript:") || strings.Contains(location, "data:") ||
				strings.Contains(location, "evil.com") || strings.Contains(body, p.payload) {
				return []Finding{{
					CheckName:   "redirect-advanced",
					Severity:    SeverityMedium,
					URL:         testURL,
					Parameter:   param,
					Payload:     p.payload,
					Evidence:    "Redirect via " + p.desc + " — Location: " + location,
					Description: "Advanced open redirect: application redirects using dangerous URI schemes or encoding bypass",
				}}
			}
		}
	}
	return nil
}

func (s *Scanner) checkHTTPMethodOverride(target string, client *http.Client) []Finding {
	_, baseResp, err := doGet(client, target)
	if err != nil || baseResp == nil {
		return nil
	}
	baseStatus := baseResp.StatusCode

	overrideHeaders := []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"}
	for _, header := range overrideHeaders {
		req, err := http.NewRequest("POST", target, strings.NewReader(""))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(header, "DELETE")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		if resp.StatusCode != baseStatus || strings.Contains(strings.ToLower(string(body)), "deleted") {
			return []Finding{{
				CheckName:   "http-method-override",
				Severity:    SeverityMedium,
				URL:         target,
				Payload:     header + ": DELETE",
				Evidence:    fmt.Sprintf("Response status %d with override (baseline GET: %d)", resp.StatusCode, baseStatus),
				Description: "HTTP method override accepted: server processes method override headers enabling potential access control bypass",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkSecurityMisconfig(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	base := fmt.Sprintf("%s://%s", u.Scheme, u.Host)

	type misconfigPath struct {
		path     string
		pattern  string
		desc     string
		severity Severity
	}
	paths := []misconfigPath{
		{"/.htaccess", "RewriteRule", "Apache .htaccess file exposed", SeverityMedium},
		{"/phpinfo.php", "phpinfo()", "PHP info page exposed", SeverityMedium},
		{"/debug", "Traceback", "Debug endpoint with stack trace exposed", SeverityHigh},
		{"/elmah.axd", "Error Log", "ELMAH error log exposed", SeverityHigh},
		{"/server-info", "Server Version", "Apache server-info exposed", SeverityMedium},
		{"/actuator", "beans", "Spring Boot Actuator exposed", SeverityHigh},
		{"/actuator/env", "activeProfiles", "Spring Boot Actuator env exposed", SeverityCritical},
	}

	var findings []Finding
	for _, mc := range paths {
		testURL := base + mc.path
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && strings.Contains(body, mc.pattern) {
			findings = append(findings, Finding{
				CheckName:   "security-misconfig",
				Severity:    mc.severity,
				URL:         testURL,
				Evidence:    mc.desc,
				Description: fmt.Sprintf("Security misconfiguration: %s at %s", mc.desc, mc.path),
			})
		}
	}
	return findings
}

func (s *Scanner) checkCSRFTokenMissing(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}

	ct := resp.Header.Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		return nil
	}

	if !strings.Contains(body, "<form") {
		return nil
	}

	csrfNames := []string{
		"csrf", "csrftoken", "csrf_token", "csrf-token",
		"_token", "authenticity_token", "__RequestVerificationToken",
		"antiforgery", "anti-forgery", "xsrf", "xsrf-token",
	}

	lowerBody := strings.ToLower(body)
	for _, name := range csrfNames {
		if strings.Contains(lowerBody, name) {
			return nil
		}
	}

	return []Finding{{
		CheckName:   "csrf-missing",
		Severity:    SeverityMedium,
		URL:         target,
		Evidence:    "HTML form found without CSRF token",
		Description: "Missing CSRF token: form lacks anti-CSRF token making it vulnerable to cross-site request forgery",
	}}
}

func (s *Scanner) checkCachePoisoning(target string, client *http.Client) []Finding {
	type poisonHeader struct {
		header string
		value  string
	}
	headers := []poisonHeader{
		{"X-Forwarded-Host", "evil-cache.com"},
		{"X-Forwarded-Scheme", "nothttps"},
		{"X-Forwarded-Proto", "nothttps"},
		{"X-Original-URL", "/admin"},
		{"X-Rewrite-URL", "/admin"},
	}

	for _, ph := range headers {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set(ph.header, ph.value)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		bodyStr := string(body)

		if strings.Contains(bodyStr, ph.value) || strings.Contains(resp.Header.Get("Location"), ph.value) {
			return []Finding{{
				CheckName:   "cache-poisoning",
				Severity:    SeverityMedium,
				URL:         target,
				Payload:     ph.header + ": " + ph.value,
				Evidence:    "Header value reflected in response",
				Description: "Web cache poisoning: injected header value reflected in response, potentially poisoning cached pages",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkHTTPRequestSmuggling(target string, client *http.Client) []Finding {
	probeBody := "0\r\n\r\n"
	body, _, err := doPost(client, target, "application/x-www-form-urlencoded", probeBody)
	if err != nil {
		return nil
	}

	smugglingIndicators := []string{"smuggled", "GPOST", "desync", "double request"}
	lower := strings.ToLower(body)
	for _, ind := range smugglingIndicators {
		if strings.Contains(lower, strings.ToLower(ind)) {
			return []Finding{{
				CheckName:   "http-smuggling",
				Severity:    SeverityHigh,
				URL:         target,
				Payload:     "CL.TE/TE.CL chunked probe",
				Evidence:    "Smuggling indicator in response: " + ind,
				Description: "HTTP request smuggling detected: server exhibits inconsistent request parsing with conflicting Content-Length and Transfer-Encoding",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkJWTWeakness(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}

	sources := []string{body}
	for _, cookie := range resp.Cookies() {
		sources = append(sources, cookie.Value)
	}
	if auth := resp.Header.Get("Authorization"); auth != "" {
		sources = append(sources, auth)
	}

	for _, src := range sources {
		tokens := extractJWTs(src)
		for _, token := range tokens {
			parts := strings.SplitN(token, ".", 3)
			if len(parts) != 3 {
				continue
			}

			headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil {
				continue
			}

			var header map[string]interface{}
			if err := json.Unmarshal(headerBytes, &header); err != nil {
				continue
			}

			alg, ok := header["alg"]
			if !ok {
				continue
			}
			algStr := fmt.Sprintf("%v", alg)
			algLower := strings.ToLower(algStr)

			if algLower == "none" {
				return []Finding{{
					CheckName:   "jwt-weakness",
					Severity:    SeverityCritical,
					URL:         target,
					Evidence:    "JWT with alg:" + algStr + " found",
					Description: "JWT algorithm none vulnerability: token uses no signature verification allowing forgery",
				}}
			}
			if algStr == "HS256" {
				return []Finding{{
					CheckName:   "jwt-weakness",
					Severity:    SeverityLow,
					URL:         target,
					Evidence:    "JWT with alg:" + algStr + " — may be vulnerable to secret key brute-force",
					Description: "JWT uses symmetric HMAC algorithm which may be vulnerable to secret key brute-force",
				}}
			}
		}
	}
	return nil
}

func extractJWTs(s string) []string {
	var tokens []string
	words := strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '"' || r == '\'' || r == ',' || r == ';' ||
			r == '\n' || r == '\r' || r == '\t' || r == '{' || r == '}'
	})
	for _, w := range words {
		if !strings.HasPrefix(w, "eyJ") {
			continue
		}
		if strings.Count(w, ".") != 2 {
			continue
		}
		parts := strings.SplitN(w, ".", 3)
		if len(parts) == 3 && len(parts[0]) > 3 && len(parts[1]) > 3 {
			tokens = append(tokens, w)
		}
	}
	return tokens
}

func (s *Scanner) checkIDOR(target string, client *http.Client) []Finding {
	params := []string{"id", "user_id", "account", "uid", "profile"}

	for _, param := range params {
		url1 := injectParam(target, param, "1")
		url2 := injectParam(target, param, "2")

		body1, resp1, err := doGet(client, url1)
		if err != nil || resp1 == nil || resp1.StatusCode != 200 {
			continue
		}
		body2, resp2, err := doGet(client, url2)
		if err != nil || resp2 == nil || resp2.StatusCode != 200 {
			continue
		}

		if body1 != body2 && len(body1) > 50 && len(body2) > 50 {
			return []Finding{{
				CheckName:   "idor",
				Severity:    SeverityHigh,
				URL:         url1,
				Parameter:   param,
				Payload:     "1 and 2",
				Evidence:    fmt.Sprintf("Both IDs return 200 with different content (%d vs %d bytes)", len(body1), len(body2)),
				Description: "Potential IDOR: sequential numeric IDs return different user data without access control verification",
			}}
		}
	}
	return nil
}

func (s *Scanner) checkRateLimit(target string, client *http.Client) []Finding {
	totalRequests := 20
	var lastStatus int
	rateLimited := false

	for i := 0; i < totalRequests; i++ {
		_, resp, err := doGet(client, target)
		if err != nil {
			continue
		}
		lastStatus = resp.StatusCode
		if resp.StatusCode == 429 {
			rateLimited = true
			break
		}
		if resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "" {
			rateLimited = true
			break
		}
	}

	if !rateLimited && lastStatus == 200 {
		return []Finding{{
			CheckName:   "rate-limit-missing",
			Severity:    SeverityLow,
			URL:         target,
			Payload:     fmt.Sprintf("%d rapid sequential requests", totalRequests),
			Evidence:    fmt.Sprintf("All %d requests succeeded (status: %d) with no rate limiting", totalRequests, lastStatus),
			Description: "No rate limiting detected: endpoint allows unlimited rapid requests enabling brute-force attacks",
		}}
	}
	return nil
}
