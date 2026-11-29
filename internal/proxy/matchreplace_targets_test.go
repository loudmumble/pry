package proxy

import (
	"strings"
	"testing"
)

func TestMatchReplaceRejectsUnknownTarget(t *testing.T) {
	e := NewMatchReplaceEngine()
	// "request" is what the GUI used to send: it matched no target, so the
	// rule silently did nothing.
	if _, err := e.AddRuleFull(MatchReplaceRule{Target: "request", Match: "a", Replace: "b", Enabled: true}); err == nil {
		t.Fatal("unknown target accepted")
	}
}

func TestMatchReplaceNewTargets(t *testing.T) {
	e := NewMatchReplaceEngine()
	add := func(r MatchReplaceRule) {
		t.Helper()
		r.Enabled = true
		if _, err := e.AddRuleFull(r); err != nil {
			t.Fatal(err)
		}
	}
	add(MatchReplaceRule{Target: TargetRequestFirstLine, Match: `^GET (.*)/v1/`, Replace: "POST $1/v2/", IsRegex: true})
	add(MatchReplaceRule{Target: TargetRequestHeaderAdd, Replace: "X-Pry: 1"})
	add(MatchReplaceRule{Target: TargetRequestHeaderRemove, Match: "user-agent"})
	add(MatchReplaceRule{Target: TargetRequestHeader, HeaderName: "Cookie", Match: "role=user", Replace: "role=admin"})
	add(MatchReplaceRule{Target: TargetResponseHeaderRemove, Match: `^(Content-Security-Policy|X-Frame-Options)$`, IsRegex: true})
	add(MatchReplaceRule{Target: TargetResponseHeaderAdd, Replace: "Access-Control-Allow-Origin: *"})

	entry := &RequestEntry{
		Method: "GET",
		URL:    "https://a.test/api/v1/users",
		RequestHeaders: map[string][]string{
			"User-Agent": {"x"},
			"Cookie":     {"sid=1; role=user"},
		},
		ResponseHeaders: map[string][]string{
			"Content-Security-Policy": {"default-src 'none'"},
			"X-Frame-Options":         {"DENY"},
			"Content-Type":            {"text/html"},
		},
	}
	if !e.ApplyRequestRules(entry) || !e.ApplyResponseRules(entry) {
		t.Fatal("rules reported no change")
	}
	if entry.Method != "POST" || entry.URL != "https://a.test/api/v2/users" {
		t.Errorf("first line: %s %s", entry.Method, entry.URL)
	}
	if entry.RequestHeaders["X-Pry"][0] != "1" {
		t.Errorf("header not added: %v", entry.RequestHeaders)
	}
	if _, ok := entry.RequestHeaders["User-Agent"]; ok {
		t.Error("User-Agent not removed")
	}
	if !strings.Contains(entry.RequestHeaders["Cookie"][0], "role=admin") {
		t.Errorf("cookie: %v", entry.RequestHeaders["Cookie"])
	}
	if _, ok := entry.ResponseHeaders["Content-Security-Policy"]; ok {
		t.Error("CSP not removed")
	}
	if entry.ResponseHeaders["Content-Type"][0] != "text/html" || entry.ResponseHeaders["Access-Control-Allow-Origin"][0] != "*" {
		t.Errorf("response headers: %v", entry.ResponseHeaders)
	}
}

func TestMatchReplaceInScopeOnly(t *testing.T) {
	e := NewMatchReplaceEngine()
	e.SetScope(func(u string) bool { return strings.Contains(u, "in.test") })
	if _, err := e.AddRuleFull(MatchReplaceRule{Target: TargetRequestHeaderAdd, Replace: "X-Scoped: 1", InScopeOnly: true, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	in := &RequestEntry{URL: "https://in.test/", RequestHeaders: map[string][]string{}}
	out := &RequestEntry{URL: "https://out.test/", RequestHeaders: map[string][]string{}}
	e.ApplyRequestRules(in)
	e.ApplyRequestRules(out)
	if len(in.RequestHeaders["X-Scoped"]) != 1 || len(out.RequestHeaders["X-Scoped"]) != 0 {
		t.Fatalf("in=%v out=%v", in.RequestHeaders, out.RequestHeaders)
	}
}

func TestMatchReplaceRestoredIDsDoNotCollide(t *testing.T) {
	e := NewMatchReplaceEngine()
	if _, err := e.AddRuleFull(MatchReplaceRule{ID: "mr-7", Target: TargetRequestBody, Match: "a", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r, err := e.AddRuleFull(MatchReplaceRule{Target: TargetRequestBody, Match: "b", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "mr-8" {
		t.Fatalf("new rule id %s, want mr-8", r.ID)
	}
}
