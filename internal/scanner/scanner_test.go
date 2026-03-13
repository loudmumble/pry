package scanner

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	s := New(4, 10*time.Second)
	if s == nil {
		t.Fatal("New returned nil")
	}
	if s.Concurrency != 4 {
		t.Errorf("Concurrency = %d, want 4", s.Concurrency)
	}
	if s.Timeout != 10*time.Second {
		t.Errorf("Timeout = %v, want 10s", s.Timeout)
	}
	if s.client == nil {
		t.Error("client is nil")
	}
}

func TestCheckNamesNotEmpty(t *testing.T) {
	s := New(1, 5*time.Second)
	names := s.CheckNames()
	if len(names) == 0 {
		t.Fatal("CheckNames returned empty list")
	}
}

func TestCheckNamesCount(t *testing.T) {
	s := New(1, 5*time.Second)
	names := s.CheckNames()
	if len(names) != 52 {
		t.Errorf("CheckNames returned %d, want 52", len(names))
	}
}

func TestCheckNamesUnique(t *testing.T) {
	s := New(1, 5*time.Second)
	seen := make(map[string]bool)
	for _, name := range s.CheckNames() {
		if seen[name] {
			t.Errorf("duplicate check name: %s", name)
		}
		seen[name] = true
	}
}

func TestFilterChecks(t *testing.T) {
	s := New(1, 5*time.Second)
	original := len(s.Checks)
	s.FilterChecks([]string{"xss-reflected", "sqli-error"})
	if len(s.Checks) != 2 {
		t.Errorf("after filter: got %d checks, want 2 (from %d)", len(s.Checks), original)
	}
	names := s.CheckNames()
	nameSet := make(map[string]bool)
	for _, n := range names {
		nameSet[n] = true
	}
	if !nameSet["xss-reflected"] || !nameSet["sqli-error"] {
		t.Errorf("filtered checks missing expected: %v", names)
	}
}

func TestFilterChecksCaseInsensitive(t *testing.T) {
	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"XSS-REFLECTED"})
	if len(s.Checks) != 1 {
		t.Errorf("case-insensitive filter: got %d, want 1", len(s.Checks))
	}
}

func TestFilterChecksNoMatch(t *testing.T) {
	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"nonexistent-check"})
	if len(s.Checks) != 0 {
		t.Errorf("filter nonexistent: got %d, want 0", len(s.Checks))
	}
}

func TestInjectParam(t *testing.T) {
	tests := []struct {
		target string
		param  string
		value  string
		want   string
	}{
		{"https://example.com", "q", "test", "https://example.com?q=test"},
		{"https://example.com?a=1", "b", "2", "https://example.com?a=1&b=2"},
		{"https://example.com?q=old", "q", "new", "https://example.com?q=new"},
	}
	for _, tc := range tests {
		got := injectParam(tc.target, tc.param, tc.value)
		if got != tc.want {
			t.Errorf("injectParam(%q, %q, %q) = %q, want %q", tc.target, tc.param, tc.value, got, tc.want)
		}
	}
}

func TestInjectParamSpecialChars(t *testing.T) {
	got := injectParam("https://example.com", "q", "<script>alert(1)</script>")
	// URL should be properly encoded
	if got == "https://example.com?q=<script>alert(1)</script>" {
		t.Error("special chars should be URL-encoded")
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		input  string
		maxLen int
		want   string
	}{
		{"hello", 10, "hello"},
		{"hello world", 5, "hello..."},
		{"", 5, ""},
		{"ab", 2, "ab"},
		{"abc", 2, "ab..."},
	}
	for _, tc := range tests {
		got := truncate(tc.input, tc.maxLen)
		if got != tc.want {
			t.Errorf("truncate(%q, %d) = %q, want %q", tc.input, tc.maxLen, got, tc.want)
		}
	}
}

func TestSeverityOrder(t *testing.T) {
	tests := []struct {
		sev  Severity
		want int
	}{
		{SeverityCritical, 0},
		{SeverityHigh, 1},
		{SeverityMedium, 2},
		{SeverityLow, 3},
		{SeverityInfo, 4},
		{Severity("unknown"), 5},
	}
	for _, tc := range tests {
		got := tc.sev.Order()
		if got != tc.want {
			t.Errorf("%s.Order() = %d, want %d", tc.sev, got, tc.want)
		}
	}
}

func TestSeverityOrdering(t *testing.T) {
	// Critical < High < Medium < Low < Info
	if SeverityCritical.Order() >= SeverityHigh.Order() {
		t.Error("critical should sort before high")
	}
	if SeverityHigh.Order() >= SeverityMedium.Order() {
		t.Error("high should sort before medium")
	}
	if SeverityMedium.Order() >= SeverityLow.Order() {
		t.Error("medium should sort before low")
	}
	if SeverityLow.Order() >= SeverityInfo.Order() {
		t.Error("low should sort before info")
	}
}

func TestScanEmptyChecks(t *testing.T) {
	s := New(1, 5*time.Second)
	s.Checks = nil // no checks
	findings := s.Scan("https://example.com")
	if len(findings) != 0 {
		t.Errorf("scan with no checks should return 0 findings, got %d", len(findings))
	}
}

func TestCheckCategories(t *testing.T) {
	s := New(1, 5*time.Second)
	validCategories := map[string]bool{
		"xss": true, "sqli": true, "traversal": true, "cmdi": true,
		"redirect": true, "ssti": true, "header": true, "cors": true, "info": true,
		"ssrf": true, "xxe": true, "authz": true, "misconfig": true, "csrf": true,
		"cache": true, "smuggling": true, "jwt": true, "idor": true, "ratelimit": true,
		"graphql": true, "passive": true, "rce": true, "injection": true, "nosqli": true,
		"upload": true, "transform": true,
	}
	for _, c := range s.Checks {
		if !validCategories[c.Category] {
			t.Errorf("check %s has unexpected category: %q", c.Name, c.Category)
		}
	}
}

func TestCheckSSRF(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("url") != "" {
			fmt.Fprint(w, "ami-id: i-1234567890abcdef0\ninstance-id: i-abc")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"ssrf"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected SSRF finding, got none")
	}
	if findings[0].CheckName != "ssrf" {
		t.Errorf("check name = %q, want ssrf", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckXXE(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "xml") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"xxe"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected XXE finding, got none")
	}
	if findings[0].CheckName != "xxe" {
		t.Errorf("check name = %q, want xxe", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical", findings[0].Severity)
	}
}

func TestCheckHostHeaderInjection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Welcome to %s", r.Host)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"host-header-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected host header injection finding, got none")
	}
	if findings[0].CheckName != "host-header-injection" {
		t.Errorf("check name = %q, want host-header-injection", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckOpenRedirectAdvanced(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redir := r.URL.Query().Get("redirect")
		if redir != "" {
			w.Header().Set("Location", redir)
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"redirect-advanced"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected advanced redirect finding, got none")
	}
	if findings[0].CheckName != "redirect-advanced" {
		t.Errorf("check name = %q, want redirect-advanced", findings[0].CheckName)
	}
}

func TestCheckHTTPMethodOverride(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-HTTP-Method-Override") == "DELETE" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"http-method-override"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected method override finding, got none")
	}
	if findings[0].CheckName != "http-method-override" {
		t.Errorf("check name = %q, want http-method-override", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckSecurityMisconfig(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/phpinfo.php":
			fmt.Fprint(w, "<html>phpinfo() output here</html>")
		case "/actuator":
			fmt.Fprint(w, `{"beans":[],"contexts":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"security-misconfig"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected security misconfig finding, got none")
	}
	foundPHP := false
	foundActuator := false
	for _, f := range findings {
		if f.CheckName != "security-misconfig" {
			t.Errorf("unexpected check name: %q", f.CheckName)
		}
		if strings.Contains(f.URL, "phpinfo") {
			foundPHP = true
		}
		if strings.Contains(f.URL, "actuator") {
			foundActuator = true
		}
	}
	if !foundPHP {
		t.Error("expected phpinfo finding")
	}
	if !foundActuator {
		t.Error("expected actuator finding")
	}
}

func TestCheckCSRFTokenMissing(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form action="/submit" method="POST">
			<input type="text" name="username">
			<input type="password" name="password">
			<button type="submit">Login</button>
		</form></body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"csrf-missing"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected CSRF missing finding, got none")
	}
	if findings[0].CheckName != "csrf-missing" {
		t.Errorf("check name = %q, want csrf-missing", findings[0].CheckName)
	}
}

func TestCheckCSRFTokenPresent(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form action="/submit" method="POST">
			<input type="hidden" name="csrf_token" value="abc123">
			<input type="text" name="username">
			<button type="submit">Login</button>
		</form></body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"csrf-missing"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings when CSRF token present, got %d", len(findings))
	}
}

func TestCheckCachePoisoning(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fwdHost := r.Header.Get("X-Forwarded-Host")
		if fwdHost != "" {
			fmt.Fprintf(w, `<link href="http://%s/style.css">`, fwdHost)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"cache-poisoning"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected cache poisoning finding, got none")
	}
	if findings[0].CheckName != "cache-poisoning" {
		t.Errorf("check name = %q, want cache-poisoning", findings[0].CheckName)
	}
}

func TestCheckHTTPRequestSmuggling(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprint(w, "desync detected in request parsing")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"http-smuggling"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected smuggling finding, got none")
	}
	if findings[0].CheckName != "http-smuggling" {
		t.Errorf("check name = %q, want http-smuggling", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckJWTWeakness(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890","name":"John Doe"}`))
	jwt := header + "." + payload + "."

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":"%s"}`, jwt)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"jwt-weakness"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected JWT weakness finding, got none")
	}
	if findings[0].CheckName != "jwt-weakness" {
		t.Errorf("check name = %q, want jwt-weakness", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical", findings[0].Severity)
	}
}

func TestCheckJWTWeaknessHS256(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890"}`))
	jwt := header + "." + payload + ".signature"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"access_token":"%s"}`, jwt)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"jwt-weakness"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected JWT HS256 finding, got none")
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("severity = %q, want low for HS256", findings[0].Severity)
	}
}

func TestCheckIDOR(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch id {
		case "1":
			fmt.Fprint(w, "User: Alice, Email: alice@example.com, Account: 12345, Balance: $1000.00, Status: active")
		case "2":
			fmt.Fprint(w, "User: Bob, Email: bob@example.com, Account: 67890, Balance: $2500.00, Status: active, Role: admin")
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"idor"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected IDOR finding, got none")
	}
	if findings[0].CheckName != "idor" {
		t.Errorf("check name = %q, want idor", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckRateLimit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"rate-limit-missing"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected rate limit finding, got none")
	}
	if findings[0].CheckName != "rate-limit-missing" {
		t.Errorf("check name = %q, want rate-limit-missing", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityLow {
		t.Errorf("severity = %q, want low", findings[0].Severity)
	}
}

func TestCheckRateLimitWithLimiting(t *testing.T) {
	requestCount := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++
		if requestCount > 5 {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, "rate limited")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"rate-limit-missing"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings when rate limiting active, got %d", len(findings))
	}
}

func TestExtractJWTs(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1"}`))
	jwt := header + "." + payload + ".sig"

	tokens := extractJWTs(`token: "` + jwt + `" done`)
	if len(tokens) != 1 {
		t.Fatalf("extractJWTs: got %d tokens, want 1", len(tokens))
	}
	if tokens[0] != jwt {
		t.Errorf("extractJWTs: got %q, want %q", tokens[0], jwt)
	}
}

func TestExtractJWTsNoMatch(t *testing.T) {
	tokens := extractJWTs("no jwt here at all")
	if len(tokens) != 0 {
		t.Errorf("extractJWTs: got %d tokens, want 0", len(tokens))
	}
}

func TestNewCheckNamesIncludesNew(t *testing.T) {
	s := New(1, 5*time.Second)
	names := make(map[string]bool)
	for _, n := range s.CheckNames() {
		names[n] = true
	}
	newChecks := []string{
		"ssrf", "xxe", "host-header-injection", "redirect-advanced",
		"http-method-override", "security-misconfig", "csrf-missing",
		"cache-poisoning", "http-smuggling", "jwt-weakness", "idor", "rate-limit-missing",
		"graphql-introspection", "graphql-batching", "graphql-depth-limit", "graphql-field-suggestions",
		"security-headers", "blind-ssrf", "blind-xss", "blind-xxe", "blind-cmdi",
		"shellshock", "el-injection", "perl-open", "ruby-open",
		"esi-injection", "nosql-injection", "log4shell", "deserialization",
		"file-upload", "stored-xss-probe", "suspect-transform",
	}
	for _, c := range newChecks {
		if !names[c] {
			t.Errorf("missing new check: %s", c)
		}
	}
}

func TestCheckSecurityHeaders(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		w.Header().Set("X-Powered-By", "PHP/7.4")
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"security-headers"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected security header findings, got none")
	}
	foundMissing := false
	foundServer := false
	foundPoweredBy := false
	for _, f := range findings {
		if f.CheckName != "security-headers" {
			t.Errorf("unexpected check name: %q", f.CheckName)
		}
		if strings.Contains(f.Evidence, "Header missing:") {
			foundMissing = true
		}
		if strings.Contains(f.Evidence, "Server:") {
			foundServer = true
		}
		if strings.Contains(f.Evidence, "X-Powered-By:") {
			foundPoweredBy = true
		}
	}
	if !foundMissing {
		t.Error("expected missing header finding")
	}
	if !foundServer {
		t.Error("expected Server version leak finding")
	}
	if !foundPoweredBy {
		t.Error("expected X-Powered-By finding")
	}
}

func TestCheckSecurityHeadersAllPresent(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"security-headers"})
	findings := s.Scan(ts.URL)
	for _, f := range findings {
		if strings.Contains(f.Evidence, "Header missing:") {
			t.Errorf("unexpected missing header finding: %s", f.Evidence)
		}
	}
}

func TestCheckBlindSSRFNoOOB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"blind-ssrf"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings without OOB client, got %d", len(findings))
	}
}

func TestCheckBlindXXENoOOB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"blind-xxe"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings without OOB client, got %d", len(findings))
	}
}

func TestCheckBlindCmdINoOOB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"blind-cmdi"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings without OOB client, got %d", len(findings))
	}
}

func TestCheckBlindXSSNoOOB(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"blind-xss"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings without OOB client, got %d", len(findings))
	}
}

func TestCheckESIInjection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q != "" {
			fmt.Fprintf(w, "Result: %s", q)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"esi-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected ESI injection finding, got none")
	}
	if findings[0].CheckName != "esi-injection" {
		t.Errorf("check name = %q, want esi-injection", findings[0].CheckName)
	}
}

func TestCheckNoSQLi(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "$gt") {
			fmt.Fprint(w, strings.Repeat("MongoDB found documents matching query with bson results ", 5))
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"nosql-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected NoSQL injection finding, got none")
	}
	if findings[0].CheckName != "nosql-injection" {
		t.Errorf("check name = %q, want nosql-injection", findings[0].CheckName)
	}
}

func TestCheckLog4Shell(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		if strings.Contains(ua, "jndi") {
			fmt.Fprint(w, "Error: JNDI lookup failed for ldap://")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"log4shell"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected Log4Shell finding, got none")
	}
	if findings[0].CheckName != "log4shell" {
		t.Errorf("check name = %q, want log4shell", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical", findings[0].Severity)
	}
}

func TestCheckDeserialization(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			body := make([]byte, 64)
			r.Body.Read(body)
			if body[0] == 0xac && body[1] == 0xed {
				fmt.Fprint(w, "java.io.InvalidClassException: ClassNotFoundException for Test")
				return
			}
			if strings.Contains(string(body), "O:4:") {
				fmt.Fprint(w, "Warning: unserialize(): Error at offset 0")
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"deserialization"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected deserialization finding, got none")
	}
	if findings[0].CheckName != "deserialization" {
		t.Errorf("check name = %q, want deserialization", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical", findings[0].Severity)
	}
}

func TestCheckFileUpload(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && strings.Contains(r.Header.Get("Content-Type"), "multipart") {
			r.ParseMultipartForm(1 << 20)
			if r.MultipartForm != nil {
				for _, fhs := range r.MultipartForm.File {
					for _, fh := range fhs {
						f, _ := fh.Open()
						data := make([]byte, 256)
						n, _ := f.Read(data)
						f.Close()
						fmt.Fprintf(w, "Uploaded: %s content: %s", fh.Filename, string(data[:n]))
						return
					}
				}
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"file-upload"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected file upload finding, got none")
	}
	if findings[0].CheckName != "file-upload" {
		t.Errorf("check name = %q, want file-upload", findings[0].CheckName)
	}
}

func TestCheckStoredXSSProbe(t *testing.T) {
	var storedValue string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			if v := r.PostFormValue("comment"); v != "" {
				storedValue = v
			}
			fmt.Fprint(w, "saved")
			return
		}
		fmt.Fprintf(w, "Comments: %s", storedValue)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"stored-xss-probe"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected stored XSS probe finding, got none")
	}
	if findings[0].CheckName != "stored-xss-probe" {
		t.Errorf("check name = %q, want stored-xss-probe", findings[0].CheckName)
	}
}

func TestCheckSuspectTransform(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q == "{{7*7}}" {
			fmt.Fprint(w, "Result: 49")
			return
		}
		if q != "" {
			fmt.Fprintf(w, "Result: %s", q)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"suspect-transform"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected suspect transform finding, got none")
	}
	if findings[0].CheckName != "suspect-transform" {
		t.Errorf("check name = %q, want suspect-transform", findings[0].CheckName)
	}
}

func TestCheckReflectedXSSPostBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			q := r.PostFormValue("q")
			if q != "" {
				fmt.Fprintf(w, "Search: %s", q)
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"xss-reflected"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected XSS reflected via POST, got none")
	}
	if findings[0].Parameter != "q (POST body)" {
		t.Errorf("parameter = %q, want 'q (POST body)'", findings[0].Parameter)
	}
}

func TestCheckErrorSQLiPostBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			id := r.PostFormValue("id")
			if strings.Contains(id, "'") {
				fmt.Fprint(w, "You have an error in your SQL syntax near")
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"sqli-error"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected SQLi error via POST, got none")
	}
	if findings[0].Parameter != "id (POST body)" {
		t.Errorf("parameter = %q, want 'id (POST body)'", findings[0].Parameter)
	}
}

func TestCheckLinuxTraversalPostBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			file := r.PostFormValue("file")
			if strings.Contains(file, "etc/passwd") {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash")
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"traversal-linux"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected Linux traversal via POST, got none")
	}
	if findings[0].Parameter != "file (POST body)" {
		t.Errorf("parameter = %q, want 'file (POST body)'", findings[0].Parameter)
	}
}

func TestCheckCmdInjectionPostBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			cmd := r.PostFormValue("cmd")
			if strings.Contains(cmd, "|id") {
				fmt.Fprint(w, "uid=1000(user) gid=1000(user)")
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"cmdi-pipe"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected cmd injection via POST, got none")
	}
	if findings[0].Parameter != "cmd (POST body)" {
		t.Errorf("parameter = %q, want 'cmd (POST body)'", findings[0].Parameter)
	}
}

func TestCheckJinjaSSTIPostBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			r.ParseForm()
			name := r.PostFormValue("name")
			if name == "{{7*7}}" {
				fmt.Fprint(w, "Hello 49!")
				return
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"ssti-jinja"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected Jinja SSTI via POST, got none")
	}
	if findings[0].Parameter != "name (POST body)" {
		t.Errorf("parameter = %q, want 'name (POST body)'", findings[0].Parameter)
	}
}

func TestInjectBodyParam(t *testing.T) {
	got := injectBodyParam(nil, "q", "test")
	if got != "q=test" {
		t.Errorf("injectBodyParam(nil, q, test) = %q, want q=test", got)
	}

	got = injectBodyParam(map[string]string{"a": "1"}, "b", "2")
	if !strings.Contains(got, "a=1") || !strings.Contains(got, "b=2") {
		t.Errorf("injectBodyParam with existing params = %q, want a=1&b=2", got)
	}
}

func TestCheckLog4ShellNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"log4shell"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckDeserializationNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"deserialization"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckShellshockNoDelay(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"shellshock"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for non-delayed server, got %d", len(findings))
	}
}

func TestCheckELInjectionNoDelay(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"el-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for non-delayed server, got %d", len(findings))
	}
}

func TestCheckPerlOpenNoDelay(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"perl-open"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for non-delayed server, got %d", len(findings))
	}
}

func TestCheckRubyOpenNoDelay(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"ruby-open"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for non-delayed server, got %d", len(findings))
	}
}

func TestCheckESIInjectionNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "safe content only")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"esi-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckNoSQLiNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"nosql-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckFileUploadNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"file-upload"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckSuspectTransformNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q != "" {
			fmt.Fprintf(w, "You searched for: %s", q)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"suspect-transform"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings when input not transformed, got %d", len(findings))
	}
}
