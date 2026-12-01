package main

import (
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/loudmumble/pry/pkg/proxy"
)

// TriageSuggestion is a non-intrusive, high-signal passive observation on
// proxied traffic paired with a 1-click recommended action in Pry.
type TriageSuggestion struct {
	ID         string `json:"id"`
	EntryID    string `json:"entry_id"`
	URL        string `json:"url"`
	Method     string `json:"method"`
	Category   string `json:"category"` // idor | jwt | graphql | csrf | admin | secret
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	ActionTool string `json:"action_tool"` // authz | jwt | repeater | intruder | scanner
	Severity   string `json:"severity"`    // info | low | medium | high
}

// passiveTriageEngine deduplicates and caps passive triage suggestions so the
// UI rail stays high-signal and never spams repeated endpoints.
type passiveTriageEngine struct {
	mu          sync.Mutex
	seen        map[string]bool
	suggestions []TriageSuggestion
	maxItems    int
}

func newPassiveTriageEngine(maxItems int) *passiveTriageEngine {
	if maxItems <= 0 {
		maxItems = 200
	}
	return &passiveTriageEngine{
		seen:     make(map[string]bool),
		maxItems: maxItems,
	}
}

var (
	triageJWTRe     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*`)
	triageIDPathRe  = regexp.MustCompile(`/(?:users?|accounts?|orders?|invoices?|projects?|orgs?|items?|profiles?|records?|files?)/(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b`)
	triageAdminRe   = regexp.MustCompile(`(?i)/(?:admin|internal|debug|actuator|metrics|swagger|openapi|console|manage)(?:/|$)`)
	triageGraphQLRe = regexp.MustCompile(`(?i)/graphql\b`)
)

// Analyze inspects a captured request/response pair and returns any new
// deduplicated suggestions. It performs zero network I/O.
func (e *passiveTriageEngine) Analyze(entry *proxy.RequestEntry) []TriageSuggestion {
	if entry == nil || entry.URL == "" {
		return nil
	}
	u, err := url.Parse(entry.URL)
	if err != nil {
		return nil
	}
	hostPath := strings.ToLower(u.Host + u.Path)
	var found []TriageSuggestion

	add := func(cat, title, detail, tool, sev string) {
		key := cat + "|" + entry.Method + "|" + hostPath
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.seen[key] {
			return
		}
		e.seen[key] = true
		s := TriageSuggestion{
			ID:         key,
			EntryID:    entry.ID,
			URL:        entry.URL,
			Method:     entry.Method,
			Category:   cat,
			Title:      title,
			Detail:     detail,
			ActionTool: tool,
			Severity:   sev,
		}
		if len(e.suggestions) >= e.maxItems {
			copy(e.suggestions, e.suggestions[1:])
			e.suggestions[len(e.suggestions)-1] = s
		} else {
			e.suggestions = append(e.suggestions, s)
		}
		found = append(found, s)
	}

	// 1. Object-ID endpoint (IDOR / BOLA candidate)
	if triageIDPathRe.MatchString(u.Path) {
		add("idor", "Object-ID endpoint detected",
			"Path contains a numeric or UUID resource identifier — strong BOLA/IDOR candidate.",
			"authz", "medium")
	}

	// 2. GraphQL endpoint
	if triageGraphQLRe.MatchString(u.Path) {
		add("graphql", "GraphQL API endpoint",
			"Inspect schema/introspection and test batching, depth limits, or field authorization.",
			"repeater", "info")
	}

	// 3. Admin / internal / debug surface
	if triageAdminRe.MatchString(u.Path) && entry.ResponseStatus >= 200 && entry.ResponseStatus < 400 {
		add("admin", "Accessible admin/debug endpoint",
			"Privileged-looking path returned a 2xx/3xx response — verify access controls.",
			"authz", "medium")
	}

	// 4. JWT present in Authorization header or Cookie
	for k, vals := range entry.RequestHeaders {
		kl := strings.ToLower(k)
		if kl == "authorization" || kl == "cookie" {
			for _, v := range vals {
				if triageJWTRe.MatchString(v) {
					add("jwt", "JWT bearer/cookie token observed",
						"Inspect claims, expiry, and test signature verification in the JWT tab.",
						"repeater", "info")
					break
				}
			}
		}
	}

	// 5. State-changing request with cookies and no apparent CSRF header/token
	if (entry.Method == "POST" || entry.Method == "PUT" || entry.Method == "DELETE") &&
		entry.ResponseStatus >= 200 && entry.ResponseStatus < 400 {
		hasCookie := false
		hasCSRF := false
		for k := range entry.RequestHeaders {
			kl := strings.ToLower(k)
			if kl == "cookie" {
				hasCookie = true
			}
			if strings.Contains(kl, "csrf") || strings.Contains(kl, "xsrf") || kl == "authorization" {
				hasCSRF = true
			}
		}
		if hasCookie && !hasCSRF {
			bodyLower := strings.ToLower(string(entry.RequestBody))
			if !strings.Contains(bodyLower, "csrf") && !strings.Contains(bodyLower, "xsrf") {
				add("csrf", "Cookie-authenticated state change without CSRF token",
					"No CSRF header or body parameter observed on cookie-authenticated "+entry.Method+" request.",
					"repeater", "low")
			}
		}
	}

	return found
}

// List returns a snapshot of all current triage suggestions.
func (e *passiveTriageEngine) List() []TriageSuggestion {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]TriageSuggestion, len(e.suggestions))
	copy(out, e.suggestions)
	return out
}

// Clear resets all stored suggestions and deduplication state.
func (e *passiveTriageEngine) Clear() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen = make(map[string]bool)
	e.suggestions = nil
}

// GetTriageSuggestions returns passive triage suggestions accumulated during the session.
func (a *App) GetTriageSuggestions() []TriageSuggestion {
	a.mu.RLock()
	eng := a.triageEngine
	a.mu.RUnlock()
	if eng == nil {
		return []TriageSuggestion{}
	}
	return eng.List()
}

// ClearTriageSuggestions clears the passive triage rail.
func (a *App) ClearTriageSuggestions() {
	a.mu.RLock()
	eng := a.triageEngine
	a.mu.RUnlock()
	if eng != nil {
		eng.Clear()
	}
}
