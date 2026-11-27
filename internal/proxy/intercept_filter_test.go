package proxy

import (
	"net/http"
	"net/url"
	"testing"
)

func filterReq(method, raw, contentType string) *http.Request {
	u, _ := url.Parse(raw)
	r := &http.Request{Method: method, URL: u, Host: u.Host, Header: http.Header{}}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return r
}

func compiled(filters ...InterceptFilter) []InterceptFilter {
	for i := range filters {
		filters[i].compile()
	}
	return filters
}

func TestInterceptDecision(t *testing.T) {
	static := InterceptFilter{Extensions: "js, .CSS,png", Skip: true}
	cases := []struct {
		name    string
		filters []InterceptFilter
		method  string
		url     string
		want    bool
	}{
		{"no rules holds everything", nil, "GET", "https://a.test/x", true},
		{"substring host", compiled(InterceptFilter{Host: "API."}), "GET", "https://api.a.test/x", true},
		{"substring host miss", compiled(InterceptFilter{Host: "api."}), "GET", "https://www.a.test/x", false},
		{"fields are ANDed", compiled(InterceptFilter{Method: "POST", Path: "/login"}), "GET", "https://a.test/login", false},
		{"rules are ORed", compiled(InterceptFilter{Method: "POST"}, InterceptFilter{Path: "/login"}), "GET", "https://a.test/login", true},
		{"regex path", compiled(InterceptFilter{Path: `^/api/v\d+/users/\d+$`, Regex: true}), "GET", "https://a.test/api/v2/users/41", true},
		{"regex path miss", compiled(InterceptFilter{Path: `^/api/v\d+/users/\d+$`, Regex: true}), "GET", "https://a.test/api/v2/users/me", false},
		{"regex is case-insensitive", compiled(InterceptFilter{Host: `^API\.`, Regex: true}), "GET", "https://api.a.test/", true},
		{"invalid regex matches nothing", compiled(InterceptFilter{Path: `(`, Regex: true}), "GET", "https://a.test/(", false},
		{"skip only: static not held", compiled(static), "GET", "https://a.test/app.js?v=3", false},
		{"skip only: the rest is held", compiled(static), "GET", "https://a.test/api", true},
		{"skip wins over hold", compiled(InterceptFilter{Host: "a.test"}, static), "GET", "https://a.test/site.css", false},
		{"extension list normalised", compiled(static), "GET", "https://a.test/SITE.CSS", false},
		{"dot in directory is not an extension", compiled(static), "GET", "https://a.test/v1.js/users", true},
		{"extension as hold rule", compiled(InterceptFilter{Extensions: "php"}), "GET", "https://a.test/index.php", true},
		{"extension as hold rule miss", compiled(InterceptFilter{Extensions: "php"}), "GET", "https://a.test/index.html", false},
	}
	for _, c := range cases {
		if got := interceptDecision(c.filters, filterReq(c.method, c.url, ""), c.url); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
