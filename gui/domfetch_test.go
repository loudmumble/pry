package main

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRewriteCSSURLs(t *testing.T) {
	base := mustURL(t, "https://cdn.test/css/site.css")
	p := "/__pry/dom/tok/fetch?u="
	in := `a{background:url(../img/a.png)} b{background:url("https://x.test/b.png")} c{background:url('data:image/png;base64,AA')} @import 'more.css'; d{mask:url(#m)}`
	out := rewriteCSSURLs(in, base, p)
	for _, want := range []string{
		`url("` + p + url.QueryEscape("https://cdn.test/img/a.png") + `")`,
		`url("` + p + url.QueryEscape("https://x.test/b.png") + `")`,
		`url('data:image/png;base64,AA')`,
		`@import "` + p + url.QueryEscape("https://cdn.test/css/more.css") + `"`,
		`url(#m)`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
}

func TestDomTargetAllowed(t *testing.T) {
	resolve := func(h string) []net.IP {
		switch h {
		case "intranet.corp":
			return []net.IP{net.ParseIP("10.0.0.5")}
		default:
			return []net.IP{net.ParseIP("93.184.216.34")}
		}
	}
	pub := mustURL(t, "https://example.com/")
	cases := []struct {
		page *url.URL
		to   string
		ok   bool
	}{
		{pub, "https://cdn.example.net/a.js", true},
		{pub, "http://127.0.0.1:9305/api", false},
		{pub, "http://localhost:8080/", false},
		{pub, "http://[::1]/", false},
		{pub, "http://169.254.169.254/latest/meta-data", false},
		{pub, "http://intranet.corp/", false},
		{mustURL(t, "http://localhost:3000/"), "http://127.0.0.1:3000/app.js", true},
	}
	for _, c := range cases {
		if got := domTargetAllowed(c.page, mustURL(t, c.to), resolve); got != c.ok {
			t.Errorf("%s -> %s: got %v want %v", c.page, c.to, got, c.ok)
		}
	}
}

func TestDomAssetToken(t *testing.T) {
	tok := strings.Repeat("ab", 16)
	if got, ok := domAssetToken("/__pry/dom/" + tok + "/fetch"); !ok || got != tok {
		t.Fatalf("valid path rejected")
	}
	for _, p := range []string{"/__pry/dom/" + tok + "/other", "/__pry/dom/zz/fetch", "/index.html", "/__pry/dom/" + tok} {
		if _, ok := domAssetToken(p); ok {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestDomSessionsEvict(t *testing.T) {
	s := &domSessionStore{pages: map[string]*url.URL{}}
	first := s.open(mustURL(t, "https://a.test/"))
	for i := 0; i < domMaxSessions; i++ {
		s.open(mustURL(t, "https://b.test/"))
	}
	if _, ok := s.page(first); ok {
		t.Fatal("oldest session not evicted")
	}
}

func TestDomHeaderFilters(t *testing.T) {
	src := http.Header{"Cookie": {"a=1"}, "Accept": {"*/*"}, "X-Requested-With": {"XMLHttpRequest"}, "Accept-Encoding": {"br"}}
	dst := http.Header{}
	copyDomRequestHeaders(dst, src)
	if dst.Get("Cookie") != "" || dst.Get("Accept-Encoding") != "" || dst.Get("X-Requested-With") == "" || dst.Get("Accept") == "" {
		t.Fatalf("request headers: %v", dst)
	}
	resp := http.Header{"Set-Cookie": {"s=1"}, "Content-Security-Policy": {"default-src 'none'"}, "Content-Type": {"text/css"}, "X-Frame-Options": {"DENY"}}
	out := http.Header{}
	copyDomResponseHeaders(out, resp)
	if out.Get("Set-Cookie") != "" || out.Get("Content-Security-Policy") != "" || out.Get("X-Frame-Options") != "" || out.Get("Content-Type") != "text/css" {
		t.Fatalf("response headers: %v", out)
	}
}
