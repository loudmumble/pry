package scanner

import (
	"crypto/tls"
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
	var allFindings []Finding
	var mu sync.Mutex
	sem := make(chan struct{}, s.Concurrency)
	var wg sync.WaitGroup

	for _, check := range s.Checks {
		wg.Add(1)
		sem <- struct{}{}
		go func(c Check) {
			defer wg.Done()
			defer func() { <-sem }()
			findings := c.Run(targetURL, s.client)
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
