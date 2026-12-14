package proxy

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// SecurityHeaderCheck maps response header names to display names.
var SecurityHeaderCheck = map[string]string{
	"strict-transport-security": "HSTS",
	"content-security-policy":   "CSP",
	"x-frame-options":           "X-Frame-Options",
	"x-content-type-options":    "X-Content-Type-Options",
	"x-xss-protection":          "X-XSS-Protection",
	"referrer-policy":           "Referrer-Policy",
	"permissions-policy":        "Permissions-Policy",
}

// Finding represents a passive analysis finding.
type Finding struct {
	Severity    string `json:"severity"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// Technology represents a detected technology.
type Technology struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
}

// CookieInfo represents analysis of a cookie.
type CookieInfo struct {
	Value    string `json:"value"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"http_only"`
	SameSite bool   `json:"same_site"`
}

// CORSInfo holds CORS analysis data.
type CORSInfo struct {
	AllowOrigin      string `json:"allow_origin"`
	AllowCredentials bool   `json:"allow_credentials"`
	AllowMethods     string `json:"allow_methods,omitempty"`
	AllowHeaders     string `json:"allow_headers,omitempty"`
}

// SensitiveData represents detected sensitive data.
type SensitiveData struct {
	Type    string   `json:"type"`
	Count   int      `json:"count"`
	Samples []string `json:"samples"`
}

// AnalysisResult holds complete passive analysis results.
type AnalysisResult struct {
	Technologies    []Technology          `json:"technologies"`
	SecurityHeaders map[string]HeaderInfo `json:"security_headers"`
	Cookies         []CookieInfo          `json:"cookies"`
	SensitiveData   []SensitiveData       `json:"sensitive_data"`
	CORS            *CORSInfo             `json:"cors,omitempty"`
	Findings        []Finding             `json:"findings"`
}

// HeaderInfo stores the check result for a security header.
type HeaderInfo struct {
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
	Finding string `json:"finding,omitempty"`
}

// SensitivePattern defines a regex pattern for sensitive data detection.
type SensitivePattern struct {
	Pattern *regexp.Regexp
	Type    string
}

var sensitivePatterns = []SensitivePattern{
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "AWS Access Key"},
	{regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`), "Private Key"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`), "GitHub Token"},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), "Slack Token"},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`), "Google API Key"},
	{regexp.MustCompile(`(?i)api[_-]?key["'\s:=]+([a-zA-Z0-9_-]{20,})`), "API Key"},
	{regexp.MustCompile(`(?i)password["'\s:=]+([^\s"',}]{8,})`), "Password"},
	{regexp.MustCompile(`(?i)bearer\s+([a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)`), "JWT Token"},
	{regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), "Email"},
	{regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "SSN"},
}

// highSeverityData are the sensitive data types that are credentials.
var highSeverityData = map[string]bool{
	"Password": true, "API Key": true, "AWS Access Key": true, "Private Key": true,
	"GitHub Token": true, "Slack Token": true, "Google API Key": true,
}

// CORSProbeOrigin is the made-up origin `pry analyze` sends. A response that
// allows it allows any site.
const CORSProbeOrigin = "https://pry-cors-probe.invalid"

// PerformPassiveAnalysis analyzes a request/response entry for security issues.
func PerformPassiveAnalysis(entry *RequestEntry) *AnalysisResult {
	if entry == nil {
		return &AnalysisResult{}
	}

	result := &AnalysisResult{
		SecurityHeaders: make(map[string]HeaderInfo),
	}

	// Flatten response headers to lowercase map
	respHeaders := make(map[string]string)
	for k, v := range entry.ResponseHeaders {
		if len(v) > 0 {
			respHeaders[strings.ToLower(k)] = v[0]
		}
	}

	// Detect technologies
	if server, ok := respHeaders["server"]; ok {
		result.Technologies = append(result.Technologies, Technology{
			Category: "Server",
			Name:     server,
		})
	}
	if powered, ok := respHeaders["x-powered-by"]; ok {
		result.Technologies = append(result.Technologies, Technology{
			Category: "Framework",
			Name:     powered,
		})
	}

	// Check security headers, in a fixed order so output is stable.
	headers := make([]string, 0, len(SecurityHeaderCheck))
	for header := range SecurityHeaderCheck {
		headers = append(headers, header)
	}
	sort.Strings(headers)
	isHTTPS := strings.HasPrefix(strings.ToLower(entry.URL), "https://")
	for _, header := range headers {
		name := SecurityHeaderCheck[header]
		if val, ok := respHeaders[header]; ok {
			result.SecurityHeaders[name] = HeaderInfo{
				Present: true,
				Value:   val,
			}
		} else {
			result.SecurityHeaders[name] = HeaderInfo{
				Present: false,
				Finding: "Missing " + name + " header",
			}
			// X-XSS-Protection is deprecated (modern browsers ignore it and
			// OWASP advises against it), and HSTS only takes effect on HTTPS.
			if name == "X-XSS-Protection" || (name == "HSTS" && !isHTTPS) {
				continue
			}
			severity := "low"
			if name == "CSP" || name == "HSTS" {
				severity = "medium"
			}
			result.Findings = append(result.Findings, Finding{
				Severity:    severity,
				Category:    "missing_security_header",
				Title:       "Missing " + name,
				Description: "The response does not include the " + name + " security header.",
			})
		}
	}

	// Check cookies — use stdlib parser to avoid breaking on comma in Expires dates.
	// strings.Split(setCookie, ",") misparses "Expires=Thu, 01 Jan 2026 00:00:00 GMT".
	if setCookieValues, hasCookies := entry.ResponseHeaders["Set-Cookie"]; hasCookies {
		fakeResp := &http.Response{Header: http.Header{"Set-Cookie": setCookieValues}}
		for _, cookie := range fakeResp.Cookies() {
			ci := CookieInfo{
				Value:    cookie.Name + "=" + cookie.Value,
				Secure:   cookie.Secure,
				HttpOnly: cookie.HttpOnly,
				SameSite: cookie.SameSite != 0, // 0: no SameSite attribute at all
			}
			result.Cookies = append(result.Cookies, ci)

			if !ci.Secure || !ci.HttpOnly || !ci.SameSite {
				missing := []string{}
				if !ci.Secure {
					missing = append(missing, "Secure")
				}
				if !ci.HttpOnly {
					missing = append(missing, "HttpOnly")
				}
				if !ci.SameSite {
					missing = append(missing, "SameSite")
				}
				result.Findings = append(result.Findings, Finding{
					Severity:    "medium",
					Category:    "insecure_cookie",
					Title:       "Insecure Cookie Configuration",
					Description: "Cookie missing " + strings.Join(missing, " ") + " flag",
				})
			}
		}
	}

	// CORS analysis
	if allowOrigin, ok := respHeaders["access-control-allow-origin"]; ok {
		cors := &CORSInfo{
			AllowOrigin:      allowOrigin,
			AllowCredentials: respHeaders["access-control-allow-credentials"] == "true",
			AllowMethods:     respHeaders["access-control-allow-methods"],
			AllowHeaders:     respHeaders["access-control-allow-headers"],
		}
		result.CORS = cors

		requestOrigin := ""
		for k, v := range entry.RequestHeaders {
			if strings.EqualFold(k, "Origin") && len(v) > 0 {
				requestOrigin = v[0]
			}
		}
		switch {
		case cors.AllowCredentials && allowOrigin == "null":
			result.Findings = append(result.Findings, Finding{
				Severity:    "high",
				Category:    "cors_misconfiguration",
				Title:       "CORS Trusts the null Origin",
				Description: "Credentialed requests are allowed from the null origin, which sandboxed iframes and local files can send",
			})
		case cors.AllowCredentials && requestOrigin != "" && allowOrigin == requestOrigin && crossSite(requestOrigin, entry.URL):
			severity, desc := "medium", "The response allows credentialed requests from the cross-site origin that sent the request; check whether any origin is accepted"
			if requestOrigin == CORSProbeOrigin {
				severity, desc = "high", "The response allows credentialed requests from an arbitrary origin (it reflected "+CORSProbeOrigin+"), so any website can read authenticated responses"
			}
			result.Findings = append(result.Findings, Finding{
				Severity:    severity,
				Category:    "cors_misconfiguration",
				Title:       "CORS Reflects the Request Origin",
				Description: desc,
			})
		case allowOrigin == "*" && cors.AllowCredentials:
			result.Findings = append(result.Findings, Finding{
				Severity:    "low",
				Category:    "cors_misconfiguration",
				Title:       "Invalid CORS Configuration",
				Description: "CORS allows any origin with credentials enabled; browsers refuse this combination, so credentialed reads fail rather than leak",
			})
		}
	}

	// Sensitive data detection
	responseBody := string(entry.ResponseBody)
	for _, sp := range sensitivePatterns {
		matches := sp.Pattern.FindAllString(responseBody, -1)
		if len(matches) > 0 {
			samples := matches
			if len(samples) > 3 {
				samples = samples[:3]
			}
			result.SensitiveData = append(result.SensitiveData, SensitiveData{
				Type:    sp.Type,
				Count:   len(matches),
				Samples: samples,
			})

			severity := "medium"
			if highSeverityData[sp.Type] {
				severity = "high"
			}
			result.Findings = append(result.Findings, Finding{
				Severity:    severity,
				Category:    "sensitive_data_exposure",
				Title:       sp.Type + " Detected in Response",
				Description: "Found instances of " + sp.Type + " in the response body",
			})
		}
	}

	return result
}

// crossSite reports whether origin belongs to a different site than target,
// comparing the last two labels of each host (app.example.com and
// api.example.com are the same site).
func crossSite(origin, target string) bool {
	o, err1 := url.Parse(origin)
	t, err2 := url.Parse(target)
	if err1 != nil || err2 != nil || o.Hostname() == "" || t.Hostname() == "" {
		return true
	}
	site := func(host string) string {
		labels := strings.Split(strings.ToLower(host), ".")
		if len(labels) > 2 {
			labels = labels[len(labels)-2:]
		}
		return strings.Join(labels, ".")
	}
	return site(o.Hostname()) != site(t.Hostname())
}
