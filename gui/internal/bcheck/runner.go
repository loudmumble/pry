package bcheck

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RunResult holds the outcome of running a BCheck.
type RunResult struct {
	CheckName string  `json:"check_name"`
	Issues    []Issue `json:"issues"`
	Error     string  `json:"error,omitempty"`
}

// RunPassiveCheck evaluates only passive (non-active) BCheck rules against an
// already-captured proxied HTTP response, never issuing outbound network requests.
// If the check contains active "send request" steps, it returns no issues.
func RunPassiveCheck(check *BCheck, targetURL, method, reqBody string, respStatus int, respBody string, respHeaders http.Header) RunResult {
	result := RunResult{CheckName: check.Metadata.Name}
	for _, step := range check.Then {
		if step.SendRequest != nil {
			// Active BChecks must not fire during passive proxying.
			return result
		}
		if step.If != nil {
			if evaluateCondition(step.If.Expression, respStatus, respBody, respHeaders) {
				for _, ri := range step.If.Then {
					result.Issues = append(result.Issues, Issue{
						Name:       resolveTemplate(ri.Name, method, targetURL, reqBody),
						Severity:   ri.Severity,
						Confidence: ri.Confidence,
						Detail:     resolveTemplate(ri.Detail, method, targetURL, reqBody),
					})
				}
			}
		}
	}
	return result
}

// RunCheck executes a BCheck against the given target URL and base request details.
func RunCheck(check *BCheck, targetURL string, method string, body string, headers map[string]string) RunResult {
	result := RunResult{CheckName: check.Metadata.Name}

	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var lastStatus int
	var lastBody string
	var lastHeaders http.Header

	for _, step := range check.Then {
		if step.SendRequest != nil {
			sr := step.SendRequest
			reqMethod := resolveTemplate(sr.Method, method, targetURL, body)
			if reqMethod == "" {
				reqMethod = method
			}
			reqPath := resolveTemplate(sr.Path, method, targetURL, body)
			reqBody := resolveTemplate(sr.Body, method, targetURL, body)

			reqURL := targetURL
			if reqPath != "" && reqPath != targetURL {
				if strings.HasPrefix(reqPath, "http") {
					reqURL = reqPath
				} else {
					parts := strings.SplitN(targetURL, "/", 4)
					if len(parts) >= 3 {
						reqURL = parts[0] + "//" + parts[2] + reqPath
					}
				}
			}

			var bodyReader io.Reader
			if reqBody != "" {
				bodyReader = strings.NewReader(reqBody)
			}
			httpReq, err := http.NewRequest(reqMethod, reqURL, bodyReader)
			if err != nil {
				result.Error = fmt.Sprintf("create request: %v", err)
				return result
			}
			for k, v := range headers {
				httpReq.Header.Set(k, v)
			}
			for k, v := range sr.Headers {
				httpReq.Header.Set(k, resolveTemplate(v, method, targetURL, body))
			}

			resp, err := client.Do(httpReq)
			if err != nil {
				result.Error = fmt.Sprintf("send request: %v", err)
				return result
			}
			respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()

			lastStatus = resp.StatusCode
			lastBody = string(respBody)
			lastHeaders = resp.Header
		}

		if step.If != nil {
			matched := evaluateCondition(step.If.Expression, lastStatus, lastBody, lastHeaders)
			if matched {
				for _, ri := range step.If.Then {
					issue := Issue{
						Name:       resolveTemplate(ri.Name, method, targetURL, body),
						Severity:   ri.Severity,
						Confidence: ri.Confidence,
						Detail:     resolveTemplate(ri.Detail, method, targetURL, body),
						URL:        targetURL,
						CheckName:  check.Metadata.Name,
					}
					result.Issues = append(result.Issues, issue)
				}
			}
		}

		if step.ReportIssue != nil {
			issue := Issue{
				Name:       resolveTemplate(step.ReportIssue.Name, method, targetURL, body),
				Severity:   step.ReportIssue.Severity,
				Confidence: step.ReportIssue.Confidence,
				Detail:     resolveTemplate(step.ReportIssue.Detail, method, targetURL, body),
				URL:        targetURL,
				CheckName:  check.Metadata.Name,
			}
			result.Issues = append(result.Issues, issue)
		}
	}

	return result
}

// evaluateCondition checks a BCheck condition expression against response data.
// Supports " and " and " or " combinators. "and" binds tighter than "or":
// "A or B and C" is evaluated as "A or (B and C)".
func evaluateCondition(expr string, status int, body string, headers http.Header) bool {
	expr = strings.TrimSpace(expr)

	// Split on " or " first (lower precedence).
	orParts := strings.Split(expr, " or ")
	for _, orPart := range orParts {
		orPart = strings.TrimSpace(orPart)
		// Each or-branch is a conjunction of " and " parts.
		andParts := strings.Split(orPart, " and ")
		allMatch := true
		for _, andPart := range andParts {
			andPart = strings.TrimSpace(andPart)
			if !evaluateSingleCondition(andPart, status, body, headers) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func evaluateSingleCondition(part string, status int, body string, headers http.Header) bool {
	part = strings.TrimSpace(part)

	// Normalize Burp BCheck v2 variable syntax ({latest.response.status_code}, {base.response.body}, etc.)
	part = normalizeBCheckExpr(part)

	// Burp "needle" in response.body / response.headers
	if idx := strings.Index(part, " in response.body"); idx > 0 {
		needle := strings.Trim(strings.TrimSpace(part[:idx]), "\"'")
		return strings.Contains(body, needle)
	}
	if idx := strings.Index(part, " in response.headers"); idx > 0 {
		needle := strings.ToLower(strings.Trim(strings.TrimSpace(part[:idx]), "\"'"))
		return headersContain(headers, needle)
	}

	// response.status comparators: ==, !=, >=, <=, <, >, is, is not
	if strings.HasPrefix(part, "response.status") {
		rest := strings.TrimPrefix(part, "response.status")
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "is not ") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, "is not ")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status != num
			}
		}
		if strings.HasPrefix(rest, "is ") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, "is ")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status == num
			}
		}
		// Check two-character operators first to avoid prefix conflicts.
		if strings.HasPrefix(rest, "==") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, "==")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status == num
			}
		}
		if strings.HasPrefix(rest, "!=") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, "!=")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status != num
			}
		}
		if strings.HasPrefix(rest, ">=") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, ">=")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status >= num
			}
		}
		if strings.HasPrefix(rest, "<=") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, "<=")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status <= num
			}
		}
		if strings.HasPrefix(rest, ">") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, ">")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status > num
			}
		}
		if strings.HasPrefix(rest, "<") {
			numStr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(rest, "<")), "\"'")
			if num, err := strconv.Atoi(numStr); err == nil {
				return status < num
			}
		}
	}

	// response.body matches "<regex>"
	if strings.Contains(part, "response.body") && strings.Contains(part, " matches ") {
		idx := strings.Index(part, " matches ")
		pat := strings.Trim(strings.TrimSpace(part[idx+9:]), "\"'")
		if re, err := regexp.Compile(pat); err == nil {
			return re.MatchString(body)
		}
		return false
	}

	// response.body "not contains" must be checked before "contains".
	if strings.Contains(part, "response.body") && strings.Contains(part, "not contains") {
		idx := strings.Index(part, "not contains")
		searchStr := strings.Trim(strings.TrimSpace(part[idx+12:]), "\"'")
		return !strings.Contains(body, searchStr)
	}

	// response.body contains "..."
	if strings.Contains(part, "response.body") && strings.Contains(part, "contains") {
		idx := strings.Index(part, "contains")
		searchStr := strings.Trim(strings.TrimSpace(part[idx+8:]), "\"'")
		return strings.Contains(body, searchStr)
	}

	// response.headers matches "<regex>"
	if strings.Contains(part, "response.headers") && strings.Contains(part, " matches ") {
		idx := strings.Index(part, " matches ")
		pat := strings.Trim(strings.TrimSpace(part[idx+9:]), "\"'")
		if re, err := regexp.Compile(pat); err == nil {
			return re.MatchString(formatHeadersString(headers))
		}
		return false
	}

	// response.headers "not contains" (checks both header names and values)
	if strings.Contains(part, "response.headers") && strings.Contains(part, "not contains") {
		idx := strings.Index(part, "not contains")
		searchStr := strings.ToLower(strings.Trim(strings.TrimSpace(part[idx+12:]), "\"'"))
		return !headersContain(headers, searchStr)
	}

	// response.headers contains "..." (checks both header names and values)
	if strings.Contains(part, "response.headers") && strings.Contains(part, "contains") {
		idx := strings.Index(part, "contains")
		searchStr := strings.ToLower(strings.Trim(strings.TrimSpace(part[idx+8:]), "\"'"))
		return headersContain(headers, searchStr)
	}

	return false
}

var (
	bcheckStatusVarRe  = regexp.MustCompile(`\{[A-Za-z0-9_]+\.response\.status_code\}`)
	bcheckBodyVarRe    = regexp.MustCompile(`\{[A-Za-z0-9_]+\.response\.body\}`)
	bcheckHeadersVarRe = regexp.MustCompile(`\{[A-Za-z0-9_]+\.response\.headers\}`)
)

func normalizeBCheckExpr(expr string) string {
	expr = bcheckStatusVarRe.ReplaceAllString(expr, "response.status")
	expr = bcheckBodyVarRe.ReplaceAllString(expr, "response.body")
	expr = bcheckHeadersVarRe.ReplaceAllString(expr, "response.headers")
	return strings.TrimSpace(expr)
}

func formatHeadersString(headers http.Header) string {
	var b strings.Builder
	for k, vals := range headers {
		for _, v := range vals {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func headersContain(headers http.Header, lowerNeedle string) bool {
	if lowerNeedle == "" {
		return false
	}
	for k, vals := range headers {
		if strings.Contains(strings.ToLower(k), lowerNeedle) {
			return true
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(k+": "+v), lowerNeedle) {
				return true
			}
		}
	}
	return false
}

// resolveTemplate replaces BCheck template variables like {base.request.method}.
func resolveTemplate(tmpl string, method, url, body string) string {
	if tmpl == "" {
		return tmpl
	}
	r := strings.NewReplacer(
		"{base.request.method}", method,
		"{base.request.url}", url,
		"{base.request.body}", body,
		"{base.request.path}", extractPath(url),
	)
	return r.Replace(tmpl)
}

func extractPath(rawURL string) string {
	idx := strings.Index(rawURL, "://")
	if idx < 0 {
		return rawURL
	}
	rest := rawURL[idx+3:]
	slashIdx := strings.Index(rest, "/")
	if slashIdx < 0 {
		return "/"
	}
	return rest[slashIdx:]
}
