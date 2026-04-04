package proxy

import (
	"net/http"
	"regexp"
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
	{regexp.MustCompile(`(?i)api[_-]?key["'\s:=]+([a-zA-Z0-9_-]{20,})`), "API Key"},
	{regexp.MustCompile(`(?i)password["'\s:=]+([^\s"',}]{8,})`), "Password"},
	{regexp.MustCompile(`(?i)bearer\s+([a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)`), "JWT Token"},
	{regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`), "Email"},
	{regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "SSN"},
}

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

	// Check security headers
	for header, name := range SecurityHeaderCheck {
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
				SameSite: cookie.SameSite != http.SameSiteDefaultMode,
			}
			result.Cookies = append(result.Cookies, ci)

			if !ci.Secure || !ci.HttpOnly {
				missing := []string{}
				if !ci.Secure {
					missing = append(missing, "Secure")
				}
				if !ci.HttpOnly {
					missing = append(missing, "HttpOnly")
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

		if allowOrigin == "*" && cors.AllowCredentials {
			result.Findings = append(result.Findings, Finding{
				Severity:    "high",
				Category:    "cors_misconfiguration",
				Title:       "Dangerous CORS Configuration",
				Description: "CORS allows any origin with credentials enabled",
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
			if sp.Type == "Password" || sp.Type == "API Key" {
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
