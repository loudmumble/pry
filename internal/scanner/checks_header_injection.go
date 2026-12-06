package scanner

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ============================================================
//  Header-based Access Control & Injection Checks
// ============================================================

// checkXOriginalURL tests X-Original-URL / X-Rewrite-URL access control bypass.
// Many reverse proxies (Nginx, Varnish) honour these headers for internal routing,
// allowing an attacker to reach admin endpoints even when the public URL is blocked.
func (s *Scanner) checkXOriginalURL(target string, client *http.Client) []Finding {
	// Use a no-redirect copy of client so a 302 -> 200 redirect cannot falsely
	// look like an X-Original-URL dispatch bypass.
	noRedirectClient := *client
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	fetch := func(hdrName, hdrVal string) (int, string, *http.Response, bool) {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			return 0, "", nil, false
		}
		if hdrName != "" {
			req.Header.Set(hdrName, hdrVal)
		}
		resp, err := noRedirectClient.Do(req)
		if err != nil {
			return 0, "", nil, false
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if readErr != nil {
			return 0, "", nil, false
		}
		return resp.StatusCode, strings.TrimSpace(string(b)), resp, true
	}

	// Capture two baseline responses to detect dynamic nonces / timestamps.
	baseStatus1, baseBody1, _, ok1 := fetch("", "")
	baseStatus2, baseBody2, _, ok2 := fetch("", "")
	if !ok1 || !ok2 {
		return nil
	}
	baselineStable := baseStatus1 == baseStatus2 && baseBody1 == baseBody2

	adminPaths := []string{"/admin", "/admin/", "/management", "/internal", "/api/admin", "/dashboard", "/control"}
	headers := []struct {
		name  string
		label string
	}{
		{"X-Original-URL", "X-Original-URL"},
		{"X-Rewrite-URL", "X-Rewrite-URL"},
		{"X-Override-URL", "X-Override-URL"},
	}

	for _, hdr := range headers {
		// Negative control: send a nonexistent path in the override header.
		// If the server honors the header, it should return 404/403 (different from 200).
		// If it ignores the header, it returns the same status/body as baseline.
		ctrlStatus, ctrlBody, _, ctrlOK := fetch(hdr.name, "/pry-nonexistent-ctrl-9a7b3c")
		if !ctrlOK {
			continue
		}
		headerDispatches := ctrlStatus != baseStatus1 || (baselineStable && ctrlBody != baseBody1)

		for _, adminPath := range adminPaths {
			st, body, resp, ok := fetch(hdr.name, adminPath)
			if !ok || st != 200 || body == "" {
				continue
			}
			// Always require body content beyond the public baseline and negative
			// control so non-200 status shortcuts or dynamic nonces alone cannot
			// report a High-confidence access-control bypass.
			hasDistinctBody := body != baseBody1 && body != ctrlBody
			dispatched := hasDistinctBody && (ctrlStatus != 200 || baseStatus1 != 200 || (baselineStable && headerDispatches))
			if !dispatched {
				continue
			}
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "x-original-url-bypass",
				Severity:   SeverityHigh,
				CVSS:       8.3,
				Confidence: ConfidenceHigh,
				URL:        target,
				Payload:    fmt.Sprintf("%s: %s", hdr.name, adminPath),
				Evidence:   fmt.Sprintf("%s: %s → HTTP 200 (control status=%d, baseline status=%d)", hdr.name, adminPath, ctrlStatus, baseStatus1),
					Description: "Access control bypass via " + hdr.name + ": the proxy or application server " +
						"honours the " + hdr.name + " header for internal path dispatch, overriding the URL-based " +
						"access control applied by the front-end proxy. An attacker can reach any back-end path " +
						"by sending a permitted URL with a blocked path in the header.",
					Remediation: "Strip " + hdr.name + " at the edge proxy before forwarding to the application. " +
						"Apply access controls in application middleware, not only at the proxy URL level. " +
						"For Nginx: proxy_set_header X-Original-URL \"\";",
					PoC: fmt.Sprintf("curl -H '%s: %s' '%s'", hdr.name, adminPath, target),
					ExploitSteps: []string{
						fmt.Sprintf("1. Send: curl -H '%s: %s' '%s'", hdr.name, adminPath, target),
						"2. Proxy dispatches request to " + adminPath + " while URL-level ACL sees /",
						"3. Enumerate all admin paths using this bypass",
						"4. Access management functions: user management, config, debug endpoints",
					},
					References: []string{
						"https://portswigger.net/web-security/authentication/other-mechanisms",
						"https://owasp.org/www-project-web-security-testing-guide/",
					},
				})}
		}
	}
	return nil
}

// checkXForwardedForBypass tests whether X-Forwarded-For / X-Real-IP manipulation
// allows bypassing IP-based access controls (e.g. admin panels restricted to localhost).
func (s *Scanner) checkXForwardedForBypass(target string, client *http.Client) []Finding {
	localIPs := []string{"127.0.0.1", "::1", "localhost", "192.168.0.1", "10.0.0.1", "172.16.0.1"}
	headerNames := []string{"X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP",
		"CF-Connecting-IP", "X-Originating-IP", "X-Cluster-Client-IP"}

	// First probe baseline response for admin paths
	adminPaths := []string{"/admin", "/admin/", "/management", "/internal", "/api/internal"}

	for _, adminPath := range adminPaths {
		adminURL := strings.TrimRight(target, "/") + adminPath
		_, baselineResp, err := doGet(client, adminURL)
		if err != nil || baselineResp == nil {
			continue
		}
		if baselineResp.StatusCode != 401 && baselineResp.StatusCode != 403 {
			continue
		}
		// It's blocked — try spoofing local IP
		for _, hdr := range headerNames {
			for _, ip := range localIPs {
				req, err := http.NewRequest("GET", adminURL, nil)
				if err != nil {
					continue
				}
				req.Header.Set(hdr, ip)
				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				resp.Body.Close()
				if resp.StatusCode == 200 {
					return []Finding{withRaw(resp, "", Finding{
						CheckName:  "xff-bypass",
						Severity:   SeverityHigh,
						CVSS:       8.6,
						Confidence: ConfidenceHigh,
						URL:        adminURL,
						Payload:    fmt.Sprintf("%s: %s", hdr, ip),
						Evidence:   fmt.Sprintf("Baseline 403 → %s: %s → 200 on %s", hdr, ip, adminPath),
						Description: "IP-based access control bypass via " + hdr + ": the application trusts the " + hdr +
							" header for client IP determination without validating it at the network level. " +
							"An attacker can spoof a localhost/internal IP to bypass admin access restrictions.",
						Remediation: "Never trust XFF/X-Real-IP headers for access control decisions. " +
							"Use the actual TCP peer IP (RemoteAddr) for trust decisions. " +
							"If behind a trusted proxy, validate the proxy's address first.",
						PoC: fmt.Sprintf("curl -H '%s: %s' '%s'", hdr, ip, adminURL),
						ExploitSteps: []string{
							"1. Confirm: baseline GET " + adminPath + " returns 403",
							fmt.Sprintf("2. Bypass: curl -H '%s: %s' %s → 200", hdr, ip, adminURL),
							"3. Access admin panel: create admin user, read all data, modify configuration",
							"4. Combine with other vulnerabilities for full compromise",
						},
						References: []string{
							"https://portswigger.net/web-security/authentication/other-mechanisms",
							"https://owasp.org/www-project-web-security-testing-guide/",
						},
					})}
				}
			}
		}
	}
	return nil
}

// checkHostHeaderPoisoning checks for Host header injection leading to cache poisoning or
// password reset link manipulation. Distinct from checkHostHeaderInjection (DNS rebinding).
func (s *Scanner) checkHostHeaderPoisoning(target string, client *http.Client) []Finding {
	poisons := []string{"evil.example.com", "attacker.com", "evil.example.com:8080"}
	for _, poison := range poisons {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Host = poison
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body := make([]byte, 8192)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		bodyStr := string(body[:n])
		if strings.Contains(bodyStr, poison) {
			return []Finding{withRaw(resp, bodyStr, Finding{
				CheckName:  "host-header-poisoning",
				Severity:   SeverityHigh,
				CVSS:       7.5,
				Confidence: ConfidenceHigh,
				URL:        target,
				Payload:    "Host: " + poison,
				Evidence:   fmt.Sprintf("Injected host %q reflected in response body", poison),
				Description: "Host header poisoning: the application reflects the Host header value in response " +
					"content (links, redirect targets, absolute URLs) without validation. " +
					"This enables password reset link poisoning, cache poisoning, and open redirect via Host.",
				Remediation: "Validate the Host header against an explicit allowlist of expected hostnames. " +
					"Never use request.Host for generating URLs in response bodies. " +
					"Configure your web server with an explicit ServerName / server_name directive.",
				PoC: fmt.Sprintf("curl -H 'Host: %s' '%s'", poison, target),
				ExploitSteps: []string{
					"1. Confirm: attacker domain appears in password reset links or absolute URLs in response",
					"2. Password reset attack: trigger reset for victim@example.com with Host: attacker.com",
					"3. Victim clicks reset link → attacker.com/reset?token=XXX → token captured",
					"4. Cache poisoning: inject Host header into cacheable response — all users see poisoned content",
				},
				References: []string{
					"https://portswigger.net/web-security/host-header",
					"https://portswigger.net/research/cracking-the-lens-targeting-https-hidden-attack-surface",
				},
			})}
		}
	}
	return nil
}

// checkRefererInjection tests whether the Referer header is reflected in responses
// without sanitisation (can lead to stored or reflected injection).
func (s *Scanner) checkRefererInjection(target string, client *http.Client) []Finding {
	probe := `"><img src=x onerror=alert(1)>`
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Referer", probe)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	body := make([]byte, 32768)
	n, _ := resp.Body.Read(body)
	resp.Body.Close()
	bodyStr := string(body[:n])
	if strings.Contains(bodyStr, probe) || strings.Contains(bodyStr, "onerror=alert") {
		return []Finding{withRaw(resp, bodyStr, Finding{
			CheckName:  "referer-injection",
			Severity:   SeverityMedium,
			CVSS:       5.4,
			Confidence: ConfidenceHigh,
			URL:        target,
			Payload:    "Referer: " + probe,
			Evidence:   "Referer header value reflected unencoded in response body",
			Description: "Referer header injection/XSS: the Referer header is reflected in the response body " +
				"without HTML encoding, enabling XSS attacks on visitors who arrive via a malicious page " +
				"that sets a crafted Referer header.",
			Remediation: "HTML-encode the Referer header value before including it in responses. " +
				"Never trust or render HTTP header values without validation and encoding.",
			PoC:        fmt.Sprintf("curl -H 'Referer: %s' '%s'", probe, target),
			References: []string{"https://owasp.org/www-community/attacks/Cross-site-Scripting-(XSS)"},
		})}
	}
	return nil
}

// checkViaHeaderInjection tests Via/X-Forwarded-Proto header manipulation affecting
// redirects or content generation based on assumed protocol.
func (s *Scanner) checkViaHeaderInjection(target string, client *http.Client) []Finding {
	headers := []struct {
		name  string
		value string
	}{
		{"X-Forwarded-Proto", "https"},
		{"X-Forwarded-Proto", "http"},
		{"X-Forwarded-Scheme", "http"},
		{"Front-End-Https", "on"},
	}
	_, baselineResp, err := doGet(client, target)
	if err != nil || baselineResp == nil {
		return nil
	}
	baselineLocation := baselineResp.Header.Get("Location")

	for _, hdr := range headers {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set(hdr.name, hdr.value)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if loc != baselineLocation && loc != "" {
			if strings.HasPrefix(loc, "http://") && hdr.value == "http" {
				return []Finding{withRaw(resp, "", Finding{
					CheckName:  "via-header-injection",
					Severity:   SeverityLow,
					CVSS:       3.7,
					Confidence: ConfidenceMedium,
					URL:        target,
					Payload:    fmt.Sprintf("%s: %s", hdr.name, hdr.value),
					Evidence:   fmt.Sprintf("Redirect destination changed: %q vs baseline %q", loc, baselineLocation),
					Description: "Protocol downgrade via " + hdr.name + " header: the application trusts " +
						"forwarded-proto headers to determine scheme, potentially redirecting HTTPS users to HTTP " +
						"when the header is spoofed to 'http'.",
					Remediation: "Do not trust X-Forwarded-Proto headers unless the request arrives from a trusted, " +
						"validated proxy. Use strict HTTPS redirection at the network level.",
					PoC:        fmt.Sprintf("curl -H '%s: %s' -v '%s'", hdr.name, hdr.value, target),
					References: []string{"https://owasp.org/www-project-web-security-testing-guide/"},
				})}
			}
		}
	}
	return nil
}

// checkArbitraryHeaderReflection probes whether arbitrary request headers are reflected
// in responses (misconfigured diagnostic endpoints, debug mode).
func (s *Scanner) checkArbitraryHeaderReflection(target string, client *http.Client) []Finding {
	probe := "pry-header-probe-12345"
	testHeaders := []string{"X-Debug-Token", "X-Custom-Header", "X-Test-Header", "X-Probe"}
	for _, hdrName := range testHeaders {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set(hdrName, probe)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body := make([]byte, 16384)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		bodyStr := string(body[:n])
		// Also check response headers for reflection
		reflectedInBody := strings.Contains(bodyStr, probe)
		reflectedInHeader := false
		for _, vals := range resp.Header {
			for _, v := range vals {
				if strings.Contains(v, probe) {
					reflectedInHeader = true
				}
			}
		}
		if reflectedInBody || reflectedInHeader {
			location := "response body"
			if reflectedInHeader {
				location = "response headers"
			}
			return []Finding{withRaw(resp, bodyStr, Finding{
				CheckName:  "header-reflection",
				Severity:   SeverityLow,
				CVSS:       3.1,
				Confidence: ConfidenceHigh,
				URL:        target,
				Payload:    fmt.Sprintf("%s: %s", hdrName, probe),
				Evidence:   fmt.Sprintf("Request header value reflected in %s", location),
				Description: "Arbitrary header reflection: the application echoes arbitrary request header values " +
					"in the response. This may indicate a debug mode endpoint or misconfigured proxy that could " +
					"enable header injection, cache poisoning, or information disclosure.",
				Remediation: "Disable debug/echo endpoints in production. " +
					"Audit proxy configurations for unexpected header pass-through. " +
					"Strip internal headers at the edge.",
				PoC:        fmt.Sprintf("curl -H '%s: %s' '%s'", hdrName, probe, target),
				References: []string{"https://portswigger.net/research/practical-web-cache-poisoning"},
			})}
		}
	}
	return nil
}
