package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// autoFuzzWordlist contains 50 common security payloads for automated fuzzing.
var autoFuzzWordlist = []string{
	// SQL Injection (10)
	"'",
	"\"",
	"' OR '1'='1",
	"' OR '1'='1'--",
	"\" OR \"1\"=\"1",
	"1; DROP TABLE users--",
	"' UNION SELECT NULL--",
	"1' AND SLEEP(3)--",
	"admin'--",
	"1 OR 1=1",
	// XSS (10)
	"<script>alert(1)</script>",
	"<img src=x onerror=alert(1)>",
	"\"><script>alert(1)</script>",
	"'><img src=x onerror=alert(1)>",
	"javascript:alert(1)",
	"<svg onload=alert(1)>",
	"<body onload=alert(1)>",
	"<iframe src=\"javascript:alert(1)\">",
	"\"><svg/onload=alert(1)>",
	"'-alert(1)-'",
	// SSTI (5)
	"{{7*7}}",
	"${7*7}",
	"<%= 7*7 %>",
	"#{7*7}",
	"{{constructor.constructor('return this')()}}", //nolint:gocritic
	// Path Traversal (5)
	"../../../etc/passwd",
	"..\\..\\..\\windows\\win.ini",
	"....//....//....//etc/passwd",
	"..%252f..%252f..%252fetc/passwd",
	"/etc/passwd%00",
	// Command Injection (5)
	"; ls",
	"| id",
	"`id`",
	"$(whoami)",
	"; cat /etc/passwd",
	// CRLF / Header Injection (3)
	"%0d%0aInjected-Header: true",
	"\r\nX-Injected: true",
	"%0aHost: evil.com",
	// Null byte / Overflow (3)
	"\x00",
	string(make([]byte, 0)) + strings.Repeat("A", 10000),
	"NULL",
	// LDAP / NoSQL (3)
	"*)(objectClass=*",
	"' || '1'=='1",
	"{\"$gt\": \"\"}",
	// Open Redirect (2)
	"//evil.com",
	"https://evil.com",
	// XML/XXE (2)
	"<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><foo>&xxe;</foo>",
	"<![CDATA[<script>alert(1)</script>]]>",
}

// extractParameters extracts parameter names from request body (form-encoded or JSON).
func extractParameters(body []byte, contentType string) map[string]string {
	params := make(map[string]string)

	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "application/json") {
		var jsonData map[string]interface{}
		if err := json.Unmarshal(body, &jsonData); err == nil {
			flattenJSON("", jsonData, params)
		}
		return params
	}

	// Default: try form-encoded
	values, err := url.ParseQuery(string(body))
	if err == nil {
		for k, v := range values {
			if len(v) > 0 {
				params[k] = v[0]
			}
		}
	}

	// If nothing was parsed, try JSON as fallback
	if len(params) == 0 {
		var jsonData map[string]interface{}
		if err := json.Unmarshal(body, &jsonData); err == nil {
			flattenJSON("", jsonData, params)
		}
	}

	return params
}

// flattenJSON extracts top-level keys from a JSON object.
func flattenJSON(prefix string, data map[string]interface{}, result map[string]string) {
	for k, v := range data {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch val := v.(type) {
		case string:
			result[key] = val
		case float64:
			result[key] = fmt.Sprintf("%g", val)
		case bool:
			result[key] = fmt.Sprintf("%t", val)
		case nil:
			result[key] = ""
		case map[string]interface{}:
			flattenJSON(key, val, result)
		default:
			b, _ := json.Marshal(val)
			result[key] = string(b)
		}
	}
}

// runAutoFuzz performs a sniper intruder pass against all detected parameters.
func (p *Proxy) runAutoFuzz(ctx context.Context, entry *RequestEntry) {
	contentType := ""
	for k, vals := range entry.RequestHeaders {
		if strings.ToLower(k) == "content-type" && len(vals) > 0 {
			contentType = vals[0]
			break
		}
	}

	params := extractParameters(entry.RequestBody, contentType)
	if len(params) == 0 {
		return
	}

	p.logger.Printf("[auto-fuzz] Fuzzing %s %s with %d parameters x %d payloads",
		entry.Method, entry.URL, len(params), len(autoFuzzWordlist))

	for paramName, originalValue := range params {
		for _, payload := range autoFuzzWordlist {
			// Check for cancellation before each fuzz request
			select {
			case <-ctx.Done():
				p.logger.Printf("[auto-fuzz] Cancelled fuzzing %s %s", entry.Method, entry.URL)
				return
			default:
			}

			// Build fuzzed body
			var fuzzedBody string
			if strings.Contains(strings.ToLower(contentType), "application/json") {
				fuzzedBody = replacejsonParam(string(entry.RequestBody), paramName, payload)
			} else {
				fuzzedBody = replaceFormParam(string(entry.RequestBody), paramName, payload)
			}

			rr := RepeatRequest{
				Method:  entry.Method,
				URL:     entry.URL,
				Headers: flattenHeaders(entry.RequestHeaders),
				Body:    fuzzedBody,
				Timeout: 10,
			}

			resp, err := Repeat(rr)
			if err != nil {
				continue
			}

			// Log interesting responses (status changes, error patterns)
			if resp.Status != entry.ResponseStatus || resp.Size != len(entry.ResponseBody) {
				p.logger.Printf("[auto-fuzz] %s param=%s payload=%q status=%d len=%d (original: status=%d len=%d)",
					entry.URL, paramName, truncatePayload(payload, 40), resp.Status, resp.Size,
					entry.ResponseStatus, len(entry.ResponseBody))

				// Store findings in DB annotations if available
				if p.historyDB != nil {
					finding := fmt.Sprintf("auto-fuzz: param=%s payload=%s status=%d len=%d orig_status=%d orig_len=%d",
						paramName, truncatePayload(payload, 60), resp.Status, resp.Size,
						entry.ResponseStatus, len(entry.ResponseBody))
					p.historyDB.AppendAnnotation(entry.ID, finding)
				}
			}

			// Small delay to avoid overwhelming target
			select {
			case <-ctx.Done():
				p.logger.Printf("[auto-fuzz] Cancelled fuzzing %s %s", entry.Method, entry.URL)
				return
			case <-time.After(50 * time.Millisecond):
			}
			_ = originalValue // used in replacement logic
		}
	}

	p.logger.Printf("[auto-fuzz] Completed fuzzing %s %s", entry.Method, entry.URL)
}

func replacejsonParam(body, paramName, payload string) string {
	// Simple JSON parameter replacement via re-parse/re-serialize
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		return body
	}

	// Handle dotted paths for nested JSON
	parts := strings.Split(paramName, ".")
	setNestedJSON(data, parts, payload)

	result, err := json.Marshal(data)
	if err != nil {
		return body
	}
	return string(result)
}

func setNestedJSON(data map[string]interface{}, path []string, value string) {
	if len(path) == 1 {
		data[path[0]] = value
		return
	}
	if nested, ok := data[path[0]].(map[string]interface{}); ok {
		setNestedJSON(nested, path[1:], value)
	}
}

func replaceFormParam(body, paramName, payload string) string {
	values, err := url.ParseQuery(body)
	if err != nil {
		return body
	}
	values.Set(paramName, payload)
	return values.Encode()
}

func flattenHeaders(headers map[string][]string) map[string]string {
	result := make(map[string]string)
	for k, vals := range headers {
		if len(vals) > 0 {
			result[k] = vals[0]
		}
	}
	return result
}

func truncatePayload(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
