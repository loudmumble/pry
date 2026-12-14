package proxy

import (
	"reflect"
	"strings"
	"testing"
)

func findingTitles(r *AnalysisResult) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Severity+" "+f.Title)
	}
	return out
}

func TestAnalysisCookieSameSite(t *testing.T) {
	r := PerformPassiveAnalysis(&RequestEntry{
		URL: "https://a.example/",
		ResponseHeaders: map[string][]string{"Set-Cookie": {
			"plain=1; Secure; HttpOnly",
			"strict=1; Secure; HttpOnly; SameSite=Strict",
		}},
	})
	if r.Cookies[0].SameSite {
		t.Error("cookie without a SameSite attribute reported as having one")
	}
	if !r.Cookies[1].SameSite {
		t.Error("SameSite=Strict not detected")
	}
	n := 0
	for _, f := range r.Findings {
		if f.Category == "insecure_cookie" {
			n++
			if !strings.Contains(f.Description, "SameSite") {
				t.Errorf("finding does not name the missing attribute: %s", f.Description)
			}
		}
	}
	if n != 1 {
		t.Errorf("got %d cookie findings, want 1", n)
	}
}

func TestAnalysisCORS(t *testing.T) {
	cases := []struct {
		origin, allow, creds, want string
	}{
		{CORSProbeOrigin, CORSProbeOrigin, "true", "high CORS Reflects the Request Origin"},
		{"https://evil.example", "https://evil.example", "true", "medium CORS Reflects the Request Origin"},
		{"https://app.target.example", "https://app.target.example", "true", ""}, // same site
		{CORSProbeOrigin, "null", "true", "high CORS Trusts the null Origin"},
		{CORSProbeOrigin, "*", "true", "low Invalid CORS Configuration"},
		{CORSProbeOrigin, CORSProbeOrigin, "", ""}, // no credentials
	}
	for _, c := range cases {
		r := PerformPassiveAnalysis(&RequestEntry{
			URL:            "https://api.target.example/x",
			RequestHeaders: map[string][]string{"Origin": {c.origin}},
			ResponseHeaders: map[string][]string{
				"Access-Control-Allow-Origin":      {c.allow},
				"Access-Control-Allow-Credentials": {c.creds},
			},
		})
		got := ""
		for _, f := range r.Findings {
			if f.Category == "cors_misconfiguration" {
				got = f.Severity + " " + f.Title
			}
		}
		if got != c.want {
			t.Errorf("origin %s allow %s creds %q: got %q, want %q", c.origin, c.allow, c.creds, got, c.want)
		}
	}
}

func TestAnalysisHeadersStableAndRelevant(t *testing.T) {
	entry := &RequestEntry{URL: "http://plain.example/", ResponseHeaders: map[string][]string{}}
	first := findingTitles(PerformPassiveAnalysis(entry))
	for i := 0; i < 20; i++ {
		if got := findingTitles(PerformPassiveAnalysis(entry)); !reflect.DeepEqual(got, first) {
			t.Fatalf("finding order changed between runs:\n%v\n%v", first, got)
		}
	}
	for _, title := range first {
		if strings.Contains(title, "X-XSS-Protection") || strings.Contains(title, "HSTS") {
			t.Errorf("unexpected finding over plain HTTP: %s", title)
		}
	}
	https := findingTitles(PerformPassiveAnalysis(&RequestEntry{URL: "https://s.example/", ResponseHeaders: map[string][]string{}}))
	if !strings.Contains(strings.Join(https, "|"), "Missing HSTS") {
		t.Errorf("missing HSTS not reported over HTTPS: %v", https)
	}
}

func TestAnalysisDetectsCloudSecrets(t *testing.T) {
	r := PerformPassiveAnalysis(&RequestEntry{
		URL:          "https://a.example/app.js",
		ResponseBody: []byte(`var k="AKIAIOSFODNN7EXAMPLE"; // -----BEGIN RSA PRIVATE KEY-----`),
	})
	types := map[string]bool{}
	for _, d := range r.SensitiveData {
		types[d.Type] = true
	}
	if !types["AWS Access Key"] || !types["Private Key"] {
		t.Fatalf("secrets not detected: %+v", r.SensitiveData)
	}
}
