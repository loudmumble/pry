package proxy

import (
	"net/http"
	"testing"
)

func TestPerformPassiveAnalysisNil(t *testing.T) {
	result := PerformPassiveAnalysis(nil)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestPerformPassiveAnalysisServerHeader(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{
			"Server": {"nginx/1.21"},
		},
	}
	result := PerformPassiveAnalysis(entry)
	if len(result.Technologies) == 0 {
		t.Fatal("expected technology detection")
	}
	if result.Technologies[0].Name != "nginx/1.21" {
		t.Errorf("expected nginx/1.21, got %s", result.Technologies[0].Name)
	}
}

func TestPerformPassiveAnalysisPoweredBy(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{
			"X-Powered-By": {"Express"},
		},
	}
	result := PerformPassiveAnalysis(entry)
	found := false
	for _, tech := range result.Technologies {
		if tech.Name == "Express" {
			found = true
		}
	}
	if !found {
		t.Error("expected Express in technologies")
	}
}

func TestPerformPassiveAnalysisMissingSecurityHeaders(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{},
	}
	result := PerformPassiveAnalysis(entry)
	if len(result.Findings) == 0 {
		t.Error("expected findings for missing headers")
	}
	// Should have findings for each missing header
	missingCount := 0
	for _, f := range result.Findings {
		if f.Category == "missing_security_header" {
			missingCount++
		}
	}
	if missingCount < 5 {
		t.Errorf("expected at least 5 missing header findings, got %d", missingCount)
	}
}

func TestPerformPassiveAnalysisWithHSTS(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{
			"Strict-Transport-Security": {"max-age=31536000"},
		},
	}
	result := PerformPassiveAnalysis(entry)
	hsts := result.SecurityHeaders["HSTS"]
	if !hsts.Present {
		t.Error("expected HSTS to be present")
	}
	if hsts.Value != "max-age=31536000" {
		t.Errorf("expected HSTS value, got %s", hsts.Value)
	}
}

func TestPerformPassiveAnalysisInsecureCookie(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{
			"Set-Cookie": {"session=abc123; Path=/"},
		},
	}
	result := PerformPassiveAnalysis(entry)
	if len(result.Cookies) == 0 {
		t.Fatal("expected cookie analysis")
	}
	if result.Cookies[0].Secure {
		t.Error("expected cookie to not be Secure")
	}
	if result.Cookies[0].HttpOnly {
		t.Error("expected cookie to not be HttpOnly")
	}
	// Should have a finding
	found := false
	for _, f := range result.Findings {
		if f.Category == "insecure_cookie" {
			found = true
		}
	}
	if !found {
		t.Error("expected insecure_cookie finding")
	}
}

func TestPerformPassiveAnalysisSecureCookie(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{
			"Set-Cookie": {"session=abc; Secure; HttpOnly; SameSite=Strict"},
		},
	}
	result := PerformPassiveAnalysis(entry)
	if len(result.Cookies) == 0 {
		t.Fatal("expected cookie")
	}
	if !result.Cookies[0].Secure {
		t.Error("expected Secure flag")
	}
	if !result.Cookies[0].HttpOnly {
		t.Error("expected HttpOnly flag")
	}
}

func TestPerformPassiveAnalysisCORS(t *testing.T) {
	entry := &RequestEntry{
		ResponseHeaders: http.Header{
			"Access-Control-Allow-Origin":      {"*"},
			"Access-Control-Allow-Credentials": {"true"},
		},
	}
	result := PerformPassiveAnalysis(entry)
	if result.CORS == nil {
		t.Fatal("expected CORS analysis")
	}
	if result.CORS.AllowOrigin != "*" {
		t.Errorf("expected *, got %s", result.CORS.AllowOrigin)
	}
	// Dangerous CORS finding
	found := false
	for _, f := range result.Findings {
		if f.Category == "cors_misconfiguration" {
			found = true
		}
	}
	if !found {
		t.Error("expected cors_misconfiguration finding")
	}
}

func TestPerformPassiveAnalysisSensitiveData(t *testing.T) {
	entry := &RequestEntry{
		ResponseBody:    []byte(`{"api_key":"sk_live_abcdefghijklmnopqrstuvwxyz123456"}`),
		ResponseHeaders: http.Header{},
	}
	result := PerformPassiveAnalysis(entry)
	if len(result.SensitiveData) == 0 {
		t.Error("expected sensitive data detection")
	}
}

func TestPerformPassiveAnalysisEmailDetection(t *testing.T) {
	entry := &RequestEntry{
		ResponseBody:    []byte(`Contact: admin@example.com for support`),
		ResponseHeaders: http.Header{},
	}
	result := PerformPassiveAnalysis(entry)
	found := false
	for _, sd := range result.SensitiveData {
		if sd.Type == "Email" {
			found = true
		}
	}
	if !found {
		t.Error("expected email detection")
	}
}
