package scanner

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/interactsh"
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
	if len(names) != 126 {
		t.Errorf("CheckNames returned %d, want 126", len(names))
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
		// More categories
		"oauth": true, "logic": true,
		// More categories
		"cloud": true,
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
	// Basic string-indicator smuggling check was removed (returns nil) because it
	// is redundant with the real CL.TE desync check in checks_extended.go.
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
	if len(findings) != 0 {
		t.Errorf("expected no findings from disabled basic smuggling check, got %d", len(findings))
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
	if findings[0].Severity != SeverityInfo {
		t.Errorf("severity = %q, want info for HS256 with no weak secret match", findings[0].Severity)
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
	if findings[0].Severity != SeverityInfo {
		t.Errorf("severity = %q, want info (IDOR reclassified to informational)", findings[0].Severity)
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
		"cache-poisoning", "smuggling-clte", "jwt-weakness", "idor", "rate-limit-missing",
		"graphql-introspection", "graphql-batching", "graphql-depth-limit", "graphql-field-suggestions",
		"security-headers", "blind-ssrf", "blind-xss", "blind-xxe", "blind-cmdi",
		"shellshock", "el-injection", "perl-open", "ruby-open",
		"esi-injection", "nosql-injection", "log4shell", "deserialization",
		"file-upload", "stored-xss-probe", "suspect-transform",
		"iis-tilde", "backslash-powered", "web-cache-deception",
		"php-object-injection", "client-path-traversal", "httpoxy",
		"sri-check", "dns-rebinding", "html5-audit",
		"sqli-tamper", "type-confusion", "padding-oracle",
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
	// An edge that processes ESI strips the tags from the echoed value.
	esiTag := regexp.MustCompile(`<esi:[^>]*/>`)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if q != "" {
			fmt.Fprintf(w, "Result: %s", esiTag.ReplaceAllString(q, ""))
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

// Echoing the tag back unprocessed is reflection, not ESI injection.
func TestCheckESIInjectionIgnoresReflection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Result: %s", r.URL.Query().Get("q"))
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"esi-injection"})
	if findings := s.Scan(ts.URL + "/?q=a"); len(findings) != 0 {
		t.Fatalf("reflection reported as ESI injection: %+v", findings)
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
				w.Header().Set("Content-Type", "text/html")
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
			if name == "{{1337*1337}}" {
				fmt.Fprint(w, "Hello 1787569!")
				return
			}
			if name == "{{13*37}}" {
				fmt.Fprint(w, "Hello 481!")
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

func TestCheckIISTilde(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "~1") {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "found")
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"iis-tilde"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected IIS tilde finding, got none")
	}
	if findings[0].CheckName != "iis-tilde" {
		t.Errorf("check name = %q, want iis-tilde", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckIISTildeNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"iis-tilde"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckBackslashPowered(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.RequestURI
		if strings.Contains(raw, "%5c") || strings.Contains(raw, "%5C") {
			fmt.Fprint(w, strings.Repeat("Directory listing: file1.txt file2.txt secret.txt ", 3))
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"backslash-powered"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected backslash-powered finding, got none")
	}
	if findings[0].CheckName != "backslash-powered" {
		t.Errorf("check name = %q, want backslash-powered", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckBackslashPoweredNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"backslash-powered"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckWebCacheDeception(t *testing.T) {
	content := strings.Repeat("Welcome back, admin! Your account balance is $12345. ", 3)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".css") || strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Header().Set("X-Cache", "HIT")
			fmt.Fprint(w, content)
			return
		}
		fmt.Fprint(w, content)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"web-cache-deception"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected web cache deception finding, got none")
	}
	if findings[0].CheckName != "web-cache-deception" {
		t.Errorf("check name = %q, want web-cache-deception", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckWebCacheDeceptionNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, strings.Repeat("private content here ", 10))
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"web-cache-deception"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for non-caching server, got %d", len(findings))
	}
}

func TestCheckPHPObjectInjection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := r.URL.Query().Get("data")
		if strings.Contains(data, "stdClass") {
			fmt.Fprint(w, "Warning: unserialize(): Error at offset 0 of 25 bytes")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"php-object-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected PHP object injection finding, got none")
	}
	if findings[0].CheckName != "php-object-injection" {
		t.Errorf("check name = %q, want php-object-injection", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical", findings[0].Severity)
	}
}

func TestCheckPHPObjectInjectionNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"php-object-injection"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckClientPathTraversal(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script>
			var path = location.hash.substring(1);
			document.getElementById('content').innerHTML = path;
		</script><div id="content"></div></body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"client-path-traversal"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected client path traversal finding, got none")
	}
	if findings[0].CheckName != "client-path-traversal" {
		t.Errorf("check name = %q, want client-path-traversal", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckClientPathTraversalNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>safe content</body></html>")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"client-path-traversal"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckHTTPoxy(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Header.Get("Proxy")
		if proxy != "" {
			fmt.Fprintf(w, "Using proxy: %s to connect", proxy)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"httpoxy"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected HTTPoxy finding, got none")
	}
	if findings[0].CheckName != "httpoxy" {
		t.Errorf("check name = %q, want httpoxy", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckHTTPoxyNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"httpoxy"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckSRICheck(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head>
			<script src="https://cdn.example.com/lib.js"></script>
			<link href="https://cdn.example.com/style.css" rel="stylesheet">
		</head><body>Hello</body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"sri-check"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected SRI check finding, got none")
	}
	if findings[0].CheckName != "sri-check" {
		t.Errorf("check name = %q, want sri-check", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityInfo {
		t.Errorf("severity = %q, want info", findings[0].Severity)
	}
}

func TestCheckSRICheckNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head>
			<script src="https://cdn.example.com/lib.js" integrity="sha384-abc123"></script>
		</head><body>Hello</body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"sri-check"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings when integrity present, got %d", len(findings))
	}
}

func TestCheckDNSRebinding(t *testing.T) {
	content := strings.Repeat("This is a test page with enough content to pass checks. ", 2)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, content)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"dns-rebinding"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected DNS rebinding finding, got none")
	}
	if findings[0].CheckName != "dns-rebinding" {
		t.Errorf("check name = %q, want dns-rebinding", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckDNSRebindingNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Host, "127.0.0.1") && !strings.Contains(r.Host, "localhost") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "Invalid host")
			return
		}
		fmt.Fprint(w, strings.Repeat("This is a valid host page. ", 3))
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"dns-rebinding"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for host-validating server, got %d", len(findings))
	}
}

func TestCheckHTML5Audit(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script>
			window.addEventListener('message', function(e) {
				document.getElementById('output').innerHTML = e.data;
			});
			window.postMessage('test', '*');
		</script></body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"html5-audit"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected HTML5 audit finding, got none")
	}
	if findings[0].CheckName != "html5-audit" {
		t.Errorf("check name = %q, want html5-audit", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityInfo {
		t.Errorf("severity = %q, want info", findings[0].Severity)
	}
}

func TestCheckHTML5AuditNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>safe content only</body></html>")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"html5-audit"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckSQLiTamper(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "/**/") || strings.Contains(id, "UnIoN") || strings.Contains(id, "/*!OR*/") {
			fmt.Fprint(w, "You have an error in your SQL syntax near 'OR 1=1' at line 1")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"sqli-tamper"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected SQL injection tamper finding, got none")
	}
	if findings[0].CheckName != "sqli-tamper" {
		t.Errorf("check name = %q, want sqli-tamper", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckSQLiTamperNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"sqli-tamper"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckTypeConfusion(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch id {
		case "1":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "access denied")
		case "true":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, strings.Repeat("Admin panel: secret data here with lots of content. ", 5))
		default:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "access denied")
		}
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"type-confusion"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected type confusion finding, got none")
	}
	if findings[0].CheckName != "type-confusion" {
		t.Errorf("check name = %q, want type-confusion", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckTypeConfusionNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"type-confusion"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckPaddingOracle(t *testing.T) {
	data := make([]byte, 32)
	for i := range data {
		data[i] = byte(i + 10)
	}
	cookieValue := base64.StdEncoding.EncodeToString(data)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: cookieValue})
		c, err := r.Cookie("session")
		if err == nil && c.Value != cookieValue {
			decoded, decErr := base64.StdEncoding.DecodeString(c.Value)
			if decErr == nil && len(decoded) >= 32 {
				lastByte := decoded[len(decoded)-1]
				switch lastByte {
				case 0:
					w.WriteHeader(http.StatusBadRequest)
					return
				case 1:
					w.WriteHeader(http.StatusInternalServerError)
					return
				default:
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"padding-oracle"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected padding oracle finding, got none")
	}
	if findings[0].CheckName != "padding-oracle" {
		t.Errorf("check name = %q, want padding-oracle", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}
}

func TestCheckPaddingOracleNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"padding-oracle"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for server without cookies, got %d", len(findings))
	}
}

func TestExtractOOBToken(t *testing.T) {
	tests := []struct {
		payload  string
		expected string
	}{
		{"http://abcd1234.corrID.oast.fun", "abcd1234"},
		{"https://toktoken.corrID.oast.fun", "toktoken"},
		{"abcd1234.corrID.oast.fun", "abcd1234"},        // DNS bare domain
		{"ldap://abcd1234.corrID.oast.fun", "abcd1234"}, // LDAP
		{"test@abcd1234.corrID.oast.fun", "abcd1234"},   // SMTP
		{"", ""},
		{"nodotshere", ""},
	}
	for _, tt := range tests {
		got := extractOOBToken(tt.payload)
		if got != tt.expected {
			t.Errorf("extractOOBToken(%q) = %q, want %q", tt.payload, got, tt.expected)
		}
	}
}

func TestOOBRegistryResolve(t *testing.T) {
	reg := &oobRegistry{}

	reg.Register("tok1", Finding{CheckName: "blind-ssrf", Severity: SeverityCritical, URL: "http://target"})
	reg.Register("tok2", Finding{CheckName: "blind-xxe", Severity: SeverityCritical, URL: "http://target"})

	interactions := []interactsh.Interaction{
		{FullID: "tok2.corrID.oast.fun", Protocol: "dns", RemoteAddress: "1.2.3.4"},
	}

	findings := reg.Resolve(interactions)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].CheckName != "blind-xxe" {
		t.Errorf("expected blind-xxe, got %s", findings[0].CheckName)
	}
	if !strings.Contains(findings[0].Evidence, "dns") {
		t.Errorf("evidence should contain protocol, got: %s", findings[0].Evidence)
	}
}

func TestOOBRegistryNoMatch(t *testing.T) {
	reg := &oobRegistry{}
	reg.Register("tok1", Finding{CheckName: "blind-ssrf"})

	interactions := []interactsh.Interaction{
		{FullID: "unrelated.corrID.oast.fun", Protocol: "http", RemoteAddress: "5.6.7.8"},
	}

	findings := reg.Resolve(interactions)
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for unrelated interaction, got %d", len(findings))
	}
}

func TestGroupFindings(t *testing.T) {
	findings := []Finding{
		{CheckName: "xss", URL: "http://a.com"},
		{CheckName: "sqli", URL: "http://b.com"},
		{CheckName: "xss", URL: "http://c.com"},
	}
	groups := GroupFindings(findings)
	if len(groups) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(groups))
	}
	if len(groups["xss"]) != 2 {
		t.Errorf("expected 2 xss findings, got %d", len(groups["xss"]))
	}
	if len(groups["sqli"]) != 1 {
		t.Errorf("expected 1 sqli finding, got %d", len(groups["sqli"]))
	}
}

func TestDeduplicateFindings(t *testing.T) {
	findings := []Finding{
		{CheckName: "xss", URL: "http://a.com", Parameter: "q"},
		{CheckName: "xss", URL: "http://a.com", Parameter: "q"},  // duplicate
		{CheckName: "xss", URL: "http://a.com", Parameter: "p"},  // different param
		{CheckName: "sqli", URL: "http://a.com", Parameter: "q"}, // different check
	}
	deduped := DeduplicateFindings(findings)
	if len(deduped) != 3 {
		t.Fatalf("expected 3 unique findings, got %d", len(deduped))
	}
}

func TestDeduplicateFindingsEmpty(t *testing.T) {
	deduped := DeduplicateFindings(nil)
	if len(deduped) != 0 {
		t.Errorf("expected 0 for nil input, got %d", len(deduped))
	}
}

func TestGenerateCSRFPoC(t *testing.T) {
	poc := GenerateCSRFPoC("http://example.com/change", "POST", map[string]string{
		"email": "attacker@evil.com",
	})
	if poc == "" {
		t.Fatal("expected non-empty PoC")
	}
	if !containsStr(poc, `action="http://example.com/change"`) {
		t.Error("expected action URL in PoC")
	}
	if !containsStr(poc, `method="POST"`) {
		t.Error("expected POST method in PoC")
	}
	if !containsStr(poc, `name="email"`) {
		t.Error("expected email param in PoC")
	}
	if !containsStr(poc, `document.forms[0].submit()`) {
		t.Error("expected auto-submit script in PoC")
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || findStr(s, sub))
}
func findStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestInjectPayloadReturnsThreeVectors(t *testing.T) {
	reqs := injectPayload("http://example.com/api", "user", "test")
	if len(reqs) != 3 {
		t.Fatalf("expected 3 injected requests (query, form, json), got %d", len(reqs))
	}
	types := map[string]bool{}
	for _, ir := range reqs {
		types[ir.ContentType] = true
	}
	for _, ct := range []string{"query", "form", "json"} {
		if !types[ct] {
			t.Errorf("missing content type %q in injected requests", ct)
		}
	}
}

func TestInjectPayloadQueryParam(t *testing.T) {
	reqs := injectPayload("http://example.com/search?q=old", "q", "injected")
	found := false
	for _, ir := range reqs {
		if ir.ContentType == "query" && strings.Contains(ir.Request.URL.RawQuery, "injected") {
			found = true
		}
	}
	if !found {
		t.Error("query injection did not inject into URL query string")
	}
}

func TestInjectPayloadJSONBody(t *testing.T) {
	reqs := injectPayload("http://example.com/api", "name", "payload")
	for _, ir := range reqs {
		if ir.ContentType == "json" {
			if ir.Request.Header.Get("Content-Type") != "application/json" {
				t.Error("JSON injection request missing application/json Content-Type")
			}
			if ir.Param != "name (JSON body)" {
				t.Errorf("JSON param = %q, want 'name (JSON body)'", ir.Param)
			}
		}
	}
}

func TestXSSReflectedJSONInjection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.Header.Get("Content-Type") == "application/json" {
			// A JSON request whose value lands in an HTML page.
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, string(body))
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"xss-reflected"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected XSS finding via JSON injection, got none")
	}
	foundJSON := false
	for _, f := range findings {
		if strings.Contains(f.Description, "json") {
			foundJSON = true
			break
		}
	}
	if !foundJSON {
		t.Error("expected at least one finding with JSON content type in description")
	}
}

func TestSQLiErrorJSONInjection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.Header.Get("Content-Type") == "application/json" {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "'") {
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
		t.Fatal("expected SQLi error via JSON injection, got none")
	}
	if !strings.Contains(findings[0].Description, "json") {
		t.Errorf("expected JSON content type in description, got %q", findings[0].Description)
	}
}

func TestCheckH2CLSmugglingNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "safe response")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"h2cl-smuggling"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for safe server, got %d", len(findings))
	}
}

func TestCheckH2CLSmugglingDetection(t *testing.T) {
	// Simulate a vulnerable server: any POST response includes the smuggled
	// path indicator, mimicking what happens when a desync causes the second
	// request's path to leak into the first response.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprint(w, "h2cl-probe detected in request queue")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"h2cl-smuggling"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected H2CL smuggling finding, got none")
	}
	if findings[0].CheckName != "h2cl-smuggling" {
		t.Errorf("check name = %q, want h2cl-smuggling", findings[0].CheckName)
	}
	if findings[0].Severity != SeverityMedium {
		t.Errorf("severity = %q, want medium", findings[0].Severity)
	}
}

func TestCheckH2TESmugglingNoMatch(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		fmt.Fprint(w, "method not allowed")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"h2te-smuggling"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings for non-200 server, got %d", len(findings))
	}
}

func TestCheckBFLADetection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprintf(w, "ok: %s", r.Method)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"bfla"})
	findings := s.Scan(ts.URL)
	if len(findings) == 0 {
		t.Fatal("expected BFLA findings, got none")
	}
	methods := map[string]bool{}
	for _, f := range findings {
		if f.CheckName != "bfla" {
			t.Errorf("unexpected check name: %q", f.CheckName)
		}
		if f.Severity != SeverityInfo {
			t.Errorf("severity = %q, want info", f.Severity)
		}
		for _, m := range []string{"PUT", "DELETE", "PATCH"} {
			if strings.Contains(f.Payload, m) {
				methods[m] = true
			}
		}
	}
	for _, m := range []string{"PUT", "DELETE", "PATCH"} {
		if !methods[m] {
			t.Errorf("expected BFLA finding for method %s", m)
		}
	}
}

func TestCheckBFLANoMatchWhenMethodsRejected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, "ok")
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		fmt.Fprint(w, "method not allowed")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"bfla"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no BFLA findings when methods are rejected, got %d", len(findings))
	}
}

func TestCheckBFLANoMatchWhenGETFails(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.FilterChecks([]string{"bfla"})
	findings := s.Scan(ts.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings when GET returns 404, got %d", len(findings))
	}
}

func TestDiscoverParamsFromHTML(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>
			<form action="/submit">
				<input type="text" name="username" />
				<input type="password" name="password" />
				<select name="role"><option>admin</option></select>
				<textarea name="bio"></textarea>
			</form>
		</body></html>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	params := s.discoverParams(ts.URL, s.client)
	expected := map[string]bool{"username": true, "password": true, "role": true, "bio": true}
	for name := range expected {
		found := false
		for _, p := range params {
			if p == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected param %q not found in discovered params: %v", name, params)
		}
	}
}

func TestDiscoverParamsFromQueryString(t *testing.T) {
	s := New(1, 5*time.Second)
	params := s.discoverParams("http://example.com/search?q=test&page=1", s.client)
	expected := map[string]bool{"q": true, "page": true}
	for name := range expected {
		found := false
		for _, p := range params {
			if p == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected param %q not found in discovered params: %v", name, params)
		}
	}
}

func TestDiscoverParamsFromJSONBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"user_id": 1, "email": "test@test.com", "status": "active"}`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	params := s.discoverParams(ts.URL, s.client)
	expected := map[string]bool{"user_id": true, "email": true, "status": true}
	for name := range expected {
		found := false
		for _, p := range params {
			if p == name {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected param %q not found in discovered params: %v", name, params)
		}
	}
}

func TestDiscoverParamsEmptyResponse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	params := s.discoverParams(ts.URL, s.client)
	if len(params) != 0 {
		t.Errorf("expected no params from empty response, got %v", params)
	}
}

func TestExtractOrDiscoverParamsFallback(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<form><input name="email" /><input name="token" /></form>`)
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	params := extractOrDiscoverParams(s, ts.URL, s.client)
	found := false
	for _, p := range params {
		if p == "email" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected 'email' in fallback discovered params, got %v", params)
	}
}

func TestExtractOrDiscoverParamsQueryPriority(t *testing.T) {
	s := New(1, 5*time.Second)
	params := extractOrDiscoverParams(s, "http://example.com?foo=bar&baz=qux", s.client)
	if len(params) != 2 {
		t.Fatalf("expected 2 params from query string, got %d: %v", len(params), params)
	}
}

func TestSetAuthInjectsHeaders(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.SetAuth(&AuthConfig{
		Headers: map[string]string{"Authorization": "Bearer test-token-123"},
	})
	s.Checks = []Check{{
		Name: "auth-test", Category: "test",
		Run: func(target string, client *http.Client) []Finding {
			doGet(client, target)
			return nil
		},
	}}
	s.Scan(ts.URL)
	if gotAuth != "Bearer test-token-123" {
		t.Errorf("Authorization header = %q, want 'Bearer test-token-123'", gotAuth)
	}
}

func TestSetAuthNilIsNoop(t *testing.T) {
	s := New(1, 5*time.Second)
	s.SetAuth(nil)
	if s.Auth != nil {
		t.Error("SetAuth(nil) should not set Auth field")
	}
}

func TestSetAuthEmptyHeadersIsNoop(t *testing.T) {
	s := New(1, 5*time.Second)
	s.SetAuth(&AuthConfig{Headers: map[string]string{}})
	if s.Auth != nil {
		t.Error("SetAuth with empty headers should not set Auth field")
	}
}

func TestSetAuthMultipleHeaders(t *testing.T) {
	var gotCookie, gotCustom string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotCustom = r.Header.Get("X-Custom-Auth")
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.SetAuth(&AuthConfig{
		Headers: map[string]string{
			"Cookie":        "session=abc123",
			"X-Custom-Auth": "token456",
		},
	})
	s.Checks = []Check{{
		Name: "multi-auth-test", Category: "test",
		Run: func(target string, client *http.Client) []Finding {
			doGet(client, target)
			return nil
		},
	}}
	s.Scan(ts.URL)
	if gotCookie != "session=abc123" {
		t.Errorf("Cookie = %q, want 'session=abc123'", gotCookie)
	}
	if gotCustom != "token456" {
		t.Errorf("X-Custom-Auth = %q, want 'token456'", gotCustom)
	}
}

func TestAuthTransportRoundTrip(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer secret" {
			fmt.Fprint(w, "authenticated")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()

	at := &authTransport{
		base:    http.DefaultTransport,
		headers: map[string]string{"Authorization": "Bearer secret"},
	}
	client := &http.Client{Transport: at}
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestProgressCallback(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.Checks = []Check{
		{Name: "check-a", Category: "test", Run: func(target string, client *http.Client) []Finding {
			return nil
		}},
		{Name: "check-b", Category: "test", Run: func(target string, client *http.Client) []Finding {
			return []Finding{{CheckName: "check-b", Severity: SeverityLow, URL: target}}
		}},
	}

	var progUpdates []ScanProgress
	s.OnProgress = func(p ScanProgress) {
		progUpdates = append(progUpdates, p)
	}

	findings := s.Scan(ts.URL)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if len(progUpdates) != 2 {
		t.Fatalf("expected 2 progress updates, got %d", len(progUpdates))
	}
	last := progUpdates[len(progUpdates)-1]
	if last.ChecksTotal != 2 {
		t.Errorf("ChecksTotal = %d, want 2", last.ChecksTotal)
	}
	if last.ChecksCompleted != 2 {
		t.Errorf("ChecksCompleted = %d, want 2", last.ChecksCompleted)
	}
	if last.ElapsedMs < 0 {
		t.Errorf("ElapsedMs = %d, should be >= 0", last.ElapsedMs)
	}
}

func TestProgressCallbackNilIsOK(t *testing.T) {
	s := New(1, 5*time.Second)
	s.Checks = []Check{{Name: "noop", Category: "test", Run: func(target string, client *http.Client) []Finding {
		return nil
	}}}
	s.Scan("http://localhost:0")
}

func TestScopeAllowsInScopeRequests(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "in-scope-response")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.SetScopePatterns([]string{`127\.0\.0\.1`})
	var gotBody string
	s.Checks = []Check{{
		Name: "scope-in-test", Category: "test",
		Run: func(target string, client *http.Client) []Finding {
			body, _, _ := doGet(client, target)
			gotBody = body
			return nil
		},
	}}
	s.Scan(ts.URL)
	if gotBody != "in-scope-response" {
		t.Errorf("body = %q, want 'in-scope-response'", gotBody)
	}
}

func TestScopeBlocksOutOfScopeRequests(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "should-not-see-this")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	s.SetScopePatterns([]string{`^https://allowed\.example\.com`})
	var gotBody string
	s.Checks = []Check{{
		Name: "scope-out-test", Category: "test",
		Run: func(target string, client *http.Client) []Finding {
			body, _, _ := doGet(client, target)
			gotBody = body
			return nil
		},
	}}
	s.Scan(ts.URL)
	if gotBody == "should-not-see-this" {
		t.Error("out-of-scope request should have been blocked")
	}
	if gotBody != "" {
		t.Errorf("expected empty body for out-of-scope, got %q", gotBody)
	}
}

func TestScopeNoPatternsAllowsAll(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "open")
	}))
	defer ts.Close()

	s := New(1, 5*time.Second)
	var gotBody string
	s.Checks = []Check{{
		Name: "no-scope-test", Category: "test",
		Run: func(target string, client *http.Client) []Finding {
			body, _, _ := doGet(client, target)
			gotBody = body
			return nil
		},
	}}
	s.Scan(ts.URL)
	if gotBody != "open" {
		t.Errorf("body = %q, want 'open'", gotBody)
	}
}

func TestIsInScope(t *testing.T) {
	s := New(1, 5*time.Second)
	if !s.isInScope("http://example.com") {
		t.Error("no patterns should mean everything is in scope")
	}
	s.SetScopePatterns([]string{`^https://target\.com`})
	if !s.isInScope("https://target.com/path") {
		t.Error("matching URL should be in scope")
	}
	if s.isInScope("http://other.com") {
		t.Error("non-matching URL should be out of scope")
	}
}

func TestScanQueueAddAndJobs(t *testing.T) {
	q := NewScanQueue(2)
	id1 := q.Add("http://example.com", ScanConfig{})
	id2 := q.Add("http://example.org", ScanConfig{})
	if id1 == id2 {
		t.Error("IDs should be unique")
	}
	jobs := q.Jobs()
	if len(jobs) != 2 {
		t.Fatalf("expected 2 jobs, got %d", len(jobs))
	}
	if jobs[0].Status != "pending" || jobs[1].Status != "pending" {
		t.Error("new jobs should be pending")
	}
}

func TestScanQueueRunsAndCompletes(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	q := NewScanQueue(2)
	id := q.Add(ts.URL, ScanConfig{
		CheckNames:  []string{"security-headers"},
		Concurrency: 1,
		Timeout:     5 * time.Second,
	})
	q.Start()

	select {
	case res := <-q.Results():
		if res.JobID != id {
			t.Errorf("JobID = %q, want %q", res.JobID, id)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for scan result")
	}

	prog, ok := q.Progress(id)
	if !ok {
		t.Fatal("expected to find job progress")
	}
	if prog.ChecksCompleted == 0 {
		t.Error("expected at least one check to be completed")
	}
}

func TestScanQueueDefaultMaxConc(t *testing.T) {
	q := NewScanQueue(0)
	if q.maxConc != 2 {
		t.Errorf("maxConc = %d, want 2 (default)", q.maxConc)
	}
}

func TestScanQueueProgressNotFound(t *testing.T) {
	q := NewScanQueue(1)
	_, ok := q.Progress("nonexistent")
	if ok {
		t.Error("Progress for nonexistent job should return false")
	}
}

func TestScanQueuePauseResumeOnPending(t *testing.T) {
	q := NewScanQueue(1)
	q.Add("http://localhost:0", ScanConfig{CheckNames: []string{"security-headers"}})
	if q.Pause("scan-1") {
		t.Error("should not be able to pause a pending job")
	}
	if q.Resume("scan-1") {
		t.Error("should not be able to resume a non-paused job")
	}
}

func TestScanQueueStopNonexistent(t *testing.T) {
	q := NewScanQueue(1)
	if q.Stop("nonexistent") {
		t.Error("should not be able to stop a nonexistent job")
	}
}

func TestScanQueueWithAuth(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	q := NewScanQueue(1)
	q.Add(ts.URL, ScanConfig{
		CheckNames:  []string{"security-headers"},
		Concurrency: 1,
		Timeout:     5 * time.Second,
		Auth:        &AuthConfig{Headers: map[string]string{"Authorization": "Bearer queue-token"}},
	})
	q.Start()

	select {
	case <-q.Results():
	case <-time.After(15 * time.Second):
		t.Fatal("timed out")
	}

	if gotAuth != "Bearer queue-token" {
		t.Errorf("Authorization = %q, want 'Bearer queue-token'", gotAuth)
	}
}

func TestScanProgressStruct(t *testing.T) {
	p := ScanProgress{
		ChecksTotal:     10,
		ChecksCompleted: 5,
		FindingsCount:   3,
		CurrentCheck:    "xss-reflected",
		ElapsedMs:       1500,
	}
	if p.ChecksTotal != 10 || p.ChecksCompleted != 5 || p.FindingsCount != 3 {
		t.Error("ScanProgress fields not set correctly")
	}
	if p.CurrentCheck != "xss-reflected" {
		t.Errorf("CurrentCheck = %q, want 'xss-reflected'", p.CurrentCheck)
	}
	if p.ElapsedMs != 1500 {
		t.Errorf("ElapsedMs = %d, want 1500", p.ElapsedMs)
	}
}
