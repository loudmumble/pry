package extensions

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// exerciseTarget stands in for every host an extension contacts, so the test
// never reaches the internet. It answers the way a slightly misconfigured site
// would: reflects Origin with credentials, 403 on /admin, JSON on /api.
func exerciseTarget() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		switch {
		case strings.Contains(r.URL.Path, "admin"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "Forbidden")
		case strings.Contains(r.URL.Path, "graphql"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"user","args":[{"name":"id"}]}]}]}}}`)
		case strings.HasPrefix(r.URL.Path, "/api"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":5,"email":"alice@example.com","q":%q}`, r.URL.RawQuery)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, "<html><body><a href=\"/api/v1/users?id=5\">u</a><script src=\"/static/jquery-1.8.3.min.js\"></script>%s</body></html>", r.URL.RawQuery)
		}
	}))
}

// redirectAll sends every request, whatever its host, to the test server.
type redirectAll struct{ target *url.URL }

func (rt redirectAll) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.URL.Scheme = rt.target.Scheme
	r2.URL.Host = rt.target.Host
	r2.Host = r.URL.Host
	return http.DefaultTransport.RoundTrip(r2)
}

var validSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true,
	"info": true, "information": true, "informational": true,
}

const exerciseJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6InVzZXIifQ.c2lnbmF0dXJl"

// TestBundledExtensionsExercise runs every hook each bundled extension
// registers — proxy listeners, passive checks, every context-menu action and
// any modifiers — inside the real goja runtime, against representative
// traffic. It fails on script errors, on issues pry would drop or mis-rank,
// on menu items without a handler, and on actions that never return.
func TestBundledExtensionsExercise(t *testing.T) {
	srv := exerciseTarget()
	defer srv.Close()
	target, _ := url.Parse(srv.URL)
	base := srv.URL

	traffic := []struct {
		req  RequestInfo
		resp ResponseInfo
	}{
		{
			RequestInfo{Method: "GET", URL: base + "/", Host: target.Host, Path: "/", Headers: map[string]string{"User-Agent": "Mozilla/5.0"}},
			ResponseInfo{Status: 200, Headers: map[string]string{"Content-Type": "text/html", "Server": "Apache/2.4.29", "X-Powered-By": "PHP/7.2.24", "Set-Cookie": "PHPSESSID=abc; path=/"},
				Body: `<html><head><meta name="generator" content="WordPress 5.2.1"></head><body><!-- TODO --><form action="/login" method="post"><input type="hidden" name="csrf" value="x"><input type="password" name="pass"></form><script>var apiKey="AKIAIOSFODNN7EXAMPLE";</script></body></html>`},
		},
		{
			RequestInfo{Method: "GET", URL: base + "/api/v1/users?id=5&redirect=https://evil.test&url=http://x", Host: target.Host, Path: "/api/v1/users?id=5&redirect=https://evil.test&url=http://x",
				Headers: map[string]string{"Authorization": "Bearer " + exerciseJWT, "Cookie": "session=abc", "Origin": "https://evil.test"}},
			ResponseInfo{Status: 200, Headers: map[string]string{"Content-Type": "application/json", "Access-Control-Allow-Origin": "https://evil.test", "Access-Control-Allow-Credentials": "true"},
				Body: `{"id":5,"email":"alice@example.com","ssn":"123-45-6789","card":"4111111111111111","token":"` + exerciseJWT + `"}`},
		},
		{
			RequestInfo{Method: "POST", URL: base + "/graphql", Host: target.Host, Path: "/graphql",
				Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"query":"query { user(id: 1) { id } }"}`},
			ResponseInfo{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"data":{"user":{"id":1}}}`},
		},
		{
			RequestInfo{Method: "POST", URL: base + "/Default.aspx", Host: target.Host, Path: "/Default.aspx",
				Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "__VIEWSTATE=%2FwEPDwUKLTEyMw%3D%3D&txtName=x"},
			ResponseInfo{Status: 500, Headers: map[string]string{"Content-Type": "text/html", "X-AspNet-Version": "4.0.30319", "Server": "Microsoft-IIS/8.5"},
				Body: "Server Error in '/' Application. System.Data.SqlClient.SqlException"},
		},
		{
			// What pry passes when it scans a URL it could not fetch.
			RequestInfo{Method: "GET", URL: base + "/", Host: target.Host, Path: "/"},
			ResponseInfo{Status: 0},
		},
	}

	actionData := map[string]interface{}{
		"url": base + "/api/v1/users?id=5", "method": "GET", "host": target.Host, "path": "/api/v1/users?id=5", "status": 200,
		"headers": map[string]string{"Authorization": "Bearer " + exerciseJWT, "Cookie": "session=abc"}, "body": "",
		"request_headers": map[string]string{"Authorization": "Bearer " + exerciseJWT, "Cookie": "session=abc"}, "request_body": "",
		"response_headers": map[string]string{"Content-Type": "application/json"}, "response_body": `{"id":5}`,
	}

	entries, err := fs.ReadDir(DefaultExtensions, "defaults")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".js") {
			continue
		}
		name := entry.Name()
		t.Run(strings.TrimSuffix(name, ".js"), func(t *testing.T) {
			api := NewExtensionAPI()
			api.httpClient = &http.Client{Timeout: 5 * time.Second, Transport: redirectAll{target}}
			src, _ := fs.ReadFile(DefaultExtensions, "defaults/"+name)
			ext, err := LoadExtensionFromSource(name, src, api)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if ext.Name == name || ext.Version == "" || ext.Description == "" {
				t.Errorf("metadata incomplete: name=%q version=%q description=%q", ext.Name, ext.Version, ext.Description)
			}
			registered := len(ext.proxyListeners) + len(ext.scannerChecks) + len(ext.ContextMenuItems) + len(ext.requestModifiers) + len(ext.responseModifiers)
			if registered == 0 {
				t.Error("registers no hooks, so it can never run")
			}
			for _, item := range ext.ContextMenuItems {
				if _, ok := ext.contextMenuHandlers[item.Action]; !ok {
					t.Errorf("menu item %q has no handler for %q", item.Label, item.Action)
				}
			}

			// A script that never returns would hang the proxy; interrupt it.
			guard := func(what string, fn func()) {
				timer := time.AfterFunc(60*time.Second, func() { ext.runtime.Interrupt("exercise timeout: " + what) })
				defer timer.Stop()
				fn()
			}
			checkIssues := func(where string, issues []Issue) {
				for _, is := range issues {
					if !validSeverities[strings.ToLower(is.Severity)] {
						t.Errorf("%s: issue %q has severity %q", where, is.Name, is.Severity)
					}
				}
			}
			for i, tr := range traffic {
				guard("traffic", func() {
					checkIssues(fmt.Sprintf("traffic %d listener", i), ext.CallProxyListeners(tr.req, tr.resp))
					checkIssues(fmt.Sprintf("traffic %d passive", i), ext.CallScannerChecks(tr.req, tr.resp))
				})
			}
			for _, item := range ext.ContextMenuItems {
				for _, data := range []map[string]interface{}{actionData, {"url": base + "/page?q=1"}} {
					guard(item.Action, func() {
						if _, err := ext.InvokeContextMenuAction(item.Action, data["url"].(string), data); err != nil {
							t.Errorf("action %q: %v", item.Action, err)
						}
					})
				}
			}
			for _, mod := range api.RequestModifiersForEnabled(map[string]bool{ext.ID: true}) {
				mod(&RequestModEntry{Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: []byte(`{"a":1}`)})
			}
			for _, mod := range api.ResponseModifiersForEnabled(map[string]bool{ext.ID: true}) {
				mod(&ResponseModEntry{Headers: map[string][]string{"Content-Type": {"text/html"}}, Body: []byte("<html></html>")})
			}

			// Script errors from hooks are reported through the output panel.
			for _, out := range api.DrainOutputs() {
				if out.Level != "error" {
					continue
				}
				if strings.Contains(out.Message, "requestReceived error") || strings.Contains(out.Message, "responseReceived error") ||
					strings.Contains(out.Message, "passiveAuditRequest error") || strings.Contains(out.Message, "Modifier error") ||
					strings.Contains(out.Message, "requires 4 arguments") {
					t.Errorf("script error: %s", out.Message)
				}
			}
		})
	}
}
