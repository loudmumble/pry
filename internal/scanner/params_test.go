package scanner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scanWith(t *testing.T, target string, checks ...string) []Finding {
	t.Helper()
	s := New(1, 5*time.Second)
	if unknown := s.UnknownChecks(checks); len(unknown) > 0 {
		t.Fatalf("unknown checks %v", unknown)
	}
	s.FilterChecks(checks)
	return s.Scan(target)
}

// The injection checks test the parameters the URL already has, not only the
// names they would guess (file, cmd, id ...).
func TestChecksUseTheTargetsOwnParameters(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if strings.Contains(q.Get("doc"), "etc/passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		if h := q.Get("host"); strings.ContainsAny(h, "|;`") {
			fmt.Fprint(w, "uid=33(www-data) gid=33(www-data)")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()

	got := scanWith(t, ts.URL+"/view?doc=readme.txt", "traversal-linux")
	if len(got) != 1 || got[0].Parameter != "doc" {
		t.Fatalf("traversal on ?doc=: got %+v", got)
	}
	got = scanWith(t, ts.URL+"/ping?host=127.0.0.1", "cmdi-pipe")
	if len(got) != 1 || got[0].Parameter != "host" {
		t.Fatalf("command injection on ?host=: got %+v", got)
	}
	// Without query parameters the checks still try their usual names.
	if got := paramsOr(ts.URL+"/x", "file"); len(got) != 1 || got[0] != "file" {
		t.Fatalf("paramsOr fallback = %v", got)
	}
}

// Path probes go below the target's path, not after its query string.
func TestPathProbesDropTheQueryString(t *testing.T) {
	cases := map[string]string{
		"http://h/app/?id=1":  "http://h/app",
		"http://h/?a=b#frag":  "http://h",
		"http://h:8080/x/y/":  "http://h:8080/x/y",
		"https://h/p%20q?z=1": "https://h/p%20q",
	}
	for in, want := range cases {
		if got := targetBase(in); got != want {
			t.Errorf("targetBase(%q) = %q, want %q", in, got, want)
		}
	}

	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		http.NotFound(w, r)
	}))
	defer ts.Close()
	scanWith(t, ts.URL+"/?q=1", "oauth-csrf")
	for _, u := range seen {
		if strings.Contains(u, "q=1/") {
			t.Errorf("probe appended to the query string: %s", u)
		}
	}
}

// An application that only echoes the URL back is not SSRF.
func TestSSRFIgnoresReflection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "you asked for %s", r.URL.Query().Get("url"))
	}))
	defer ts.Close()
	if got := scanWith(t, ts.URL+"/?url=x", "ssrf"); len(got) != 0 {
		t.Fatalf("reflection reported as SSRF: %+v", got)
	}
}

// One reflected-XSS finding per parameter, and a javascript: URI printed as
// text is not XSS.
func TestReflectedXSSReportsOncePerParameter(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>Results for %s</p>", r.URL.Query().Get("q"))
	}))
	defer ts.Close()
	got := scanWith(t, ts.URL+"/search?q=a", "xss-reflected")
	perType := map[string]int{}
	for _, f := range got {
		perType[f.Description[:strings.Index(f.Description, ":")]]++
		if strings.HasPrefix(f.Payload, "javascript:") {
			t.Errorf("javascript: reflected as text reported: %+v", f)
		}
	}
	if len(got) == 0 {
		t.Fatal("expected a reflected XSS finding")
	}
	for k, n := range perType {
		if n != 1 {
			t.Errorf("%s reported %d times, want 1", k, n)
		}
	}

	if !xssReflected(`<a href="javascript:alert(1)">x</a>`, "javascript:alert(1)") {
		t.Error("javascript: in href should count")
	}
	if xssReflected(`<p>javascript:alert(1)</p>`, "javascript:alert(1)") {
		t.Error("javascript: as text should not count")
	}
}

// A hardened server that refuses odd methods and paths gives no findings.
func TestNoFalsePositivesOnRefusals(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Not Implemented", http.StatusNotImplemented)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, "<html>home</html>")
	}))
	defer ts.Close()
	if got := scanWith(t, ts.URL, "http-method-override", "backslash-powered"); len(got) != 0 {
		t.Fatalf("refusals reported as findings: %+v", got)
	}
}

func TestUnknownChecks(t *testing.T) {
	s := New(1, time.Second)
	got := s.UnknownChecks([]string{"SSRF", "cmdi", "traversal-linux", "path-traversal"})
	if strings.Join(got, ",") != "cmdi,path-traversal" {
		t.Fatalf("UnknownChecks = %v", got)
	}
}

// Every check a profile names exists, so a profile never silently skips one.
func TestProfilesNameRealChecks(t *testing.T) {
	s := New(1, time.Second)
	for _, p := range GetProfiles() {
		if unknown := s.UnknownChecks(p.Checks); len(unknown) > 0 {
			t.Errorf("profile %s names unknown checks %v", p.Name, unknown)
		}
	}
	if n := len(s.Checks); n != 126 {
		t.Errorf("registry has %d checks; update the README count (126) if this is intended", n)
	}
}

// A page that echoes every parameter, header and payload back must not be
// reported by checks that look for an effect of the payload.
func TestReflectionIsNotEvidence(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>item %s</p><p>ua %s</p>", r.URL.Query().Get("id"), r.UserAgent())
	}))
	defer ts.Close()
	for _, check := range []string{"log4shell", "nosql-injection", "redirect-advanced", "esi-injection", "ssrf", "cmdi-windows", "sqli-union"} {
		if got := scanWith(t, ts.URL+"/item?id=1", check); len(got) != 0 {
			t.Errorf("%s reported an echo: %+v", check, got)
		}
	}
	if !dangerousRedirect("//evil.com/%2f..") || !dangerousRedirect("/\\evil.com") || !dangerousRedirect("javascript:alert(1)") {
		t.Error("dangerousRedirect missed an off-site Location")
	}
	if dangerousRedirect("/home") || dangerousRedirect("") {
		t.Error("dangerousRedirect flagged an on-site Location")
	}
}

// Markup echoed in a text/plain or JSON response does not run in a browser.
func TestXSSNeedsAnHTMLResponse(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "file %s", r.URL.Query().Get("name"))
	}))
	defer ts.Close()
	for _, check := range []string{"xss-reflected", "xss-tag-injection", "xss-polyglot", "html-injection"} {
		if got := scanWith(t, ts.URL+"/file?name=x", check); len(got) != 0 {
			t.Errorf("%s reported markup in a text/plain response: %+v", check, got)
		}
	}
}
