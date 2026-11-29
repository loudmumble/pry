package proxy

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
)

// MatchReplaceTarget specifies what part of the request/response to match against.
type MatchReplaceTarget string

const (
	TargetRequestHeader  MatchReplaceTarget = "request_header"
	TargetRequestBody    MatchReplaceTarget = "request_body"
	TargetRequestURL     MatchReplaceTarget = "request_url"
	TargetResponseHeader MatchReplaceTarget = "response_header"
	TargetResponseBody   MatchReplaceTarget = "response_body"

	// TargetRequestFirstLine matches "METHOD URL" (change the method or the
	// path in one rule).
	TargetRequestFirstLine MatchReplaceTarget = "request_first_line"
	// The *_header_add targets add the header in Replace ("Name: value");
	// Match is not used.
	TargetRequestHeaderAdd  MatchReplaceTarget = "request_header_add"
	TargetResponseHeaderAdd MatchReplaceTarget = "response_header_add"
	// The *_header_remove targets remove every header whose name matches
	// Match (case-insensitive; a regex when IsRegex).
	TargetRequestHeaderRemove  MatchReplaceTarget = "request_header_remove"
	TargetResponseHeaderRemove MatchReplaceTarget = "response_header_remove"
)

// ValidTarget reports whether t is a target the engine applies.
func ValidTarget(t MatchReplaceTarget) bool {
	switch t {
	case TargetRequestHeader, TargetRequestBody, TargetRequestURL, TargetResponseHeader, TargetResponseBody,
		TargetRequestFirstLine, TargetRequestHeaderAdd, TargetResponseHeaderAdd,
		TargetRequestHeaderRemove, TargetResponseHeaderRemove:
		return true
	}
	return false
}

// MatchReplaceRule defines a single match/replace transformation rule.
type MatchReplaceRule struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Target     MatchReplaceTarget `json:"target"`
	Match      string             `json:"match"`
	Replace    string             `json:"replace"`
	IsRegex    bool               `json:"is_regex"`
	Enabled    bool               `json:"enabled"`
	Comment    string             `json:"comment,omitempty"`
	HeaderName string             `json:"header_name,omitempty"`
	// InScopeOnly applies the rule only to requests in the target scope.
	InScopeOnly bool `json:"in_scope_only,omitempty"`
	compiled    *regexp.Regexp
}

// MatchReplaceEngine manages and applies match/replace rules.
type MatchReplaceEngine struct {
	mu      sync.RWMutex
	inScope func(url string) bool
	rules   []*MatchReplaceRule
	nextID  int
}

// NewMatchReplaceEngine creates a new match/replace engine.
func NewMatchReplaceEngine() *MatchReplaceEngine {
	return &MatchReplaceEngine{}
}

// AddRule adds a new match/replace rule.
func (e *MatchReplaceEngine) AddRule(name string, target MatchReplaceTarget, match, replace string, isRegex bool) (*MatchReplaceRule, error) {
	rule := &MatchReplaceRule{
		Name:    name,
		Target:  target,
		Match:   match,
		Replace: replace,
		IsRegex: isRegex,
		Enabled: true,
	}

	if isRegex {
		re, err := regexp.Compile(match)
		if err != nil {
			return nil, fmt.Errorf("invalid regex pattern %q: %w", match, err)
		}
		rule.compiled = re
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	e.nextID++
	rule.ID = fmt.Sprintf("mr-%d", e.nextID)
	e.rules = append(e.rules, rule)
	return rule, nil
}

// RemoveRule removes a rule by ID.
func (e *MatchReplaceEngine) RemoveRule(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	for i, r := range e.rules {
		if r.ID == id {
			e.rules = append(e.rules[:i], e.rules[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule %s not found", id)
}

// ToggleRule enables or disables a rule by ID.
func (e *MatchReplaceEngine) ToggleRule(id string, enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, r := range e.rules {
		if r.ID == id {
			r.Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("rule %s not found", id)
}

// ListRules returns all rules.
func (e *MatchReplaceEngine) ListRules() []*MatchReplaceRule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	result := make([]*MatchReplaceRule, len(e.rules))
	copy(result, e.rules)
	return result
}

// UpdateRule updates an existing rule in-place, preserving its ID, position, and enabled state.
func (e *MatchReplaceEngine) UpdateRule(id string, name string, target MatchReplaceTarget, match, replace string, isRegex bool) error {
	var compiled *regexp.Regexp
	if isRegex {
		var err error
		compiled, err = regexp.Compile(match)
		if err != nil {
			return fmt.Errorf("invalid regex pattern %q: %w", match, err)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.rules {
		if r.ID == id {
			r.Name = name
			r.Target = target
			r.Match = match
			r.Replace = replace
			r.IsRegex = isRegex
			r.compiled = compiled
			return nil
		}
	}
	return fmt.Errorf("rule %s not found", id)
}

// GetRule returns a rule by ID.
func (e *MatchReplaceEngine) GetRule(id string) *MatchReplaceRule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, r := range e.rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// ClearRules removes all rules.
func (e *MatchReplaceEngine) ClearRules() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = nil
}

// ApplyRequestRules applies all enabled request-targeting rules to a request entry.
// Returns true if any modifications were made.
func (e *MatchReplaceEngine) ApplyRequestRules(entry *RequestEntry) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	modified := false
	for _, rule := range e.rules {
		if !e.applies(rule, entry) {
			continue
		}

		switch rule.Target {
		case TargetRequestFirstLine:
			line := entry.Method + " " + entry.URL
			if next := e.applyReplace(rule, line); next != line {
				if m, u, ok := strings.Cut(strings.TrimSpace(next), " "); ok && m != "" && strings.TrimSpace(u) != "" {
					entry.Method, entry.URL = m, strings.TrimSpace(u)
					modified = true
				}
			}

		case TargetRequestHeaderAdd:
			if addHeader(&entry.RequestHeaders, rule.Replace) {
				modified = true
			}

		case TargetRequestHeaderRemove:
			if removeHeaders(entry.RequestHeaders, rule) {
				modified = true
			}

		case TargetRequestURL:
			newURL := e.applyReplace(rule, entry.URL)
			if newURL != entry.URL {
				entry.URL = newURL
				modified = true
			}

		case TargetRequestBody:
			body := string(entry.RequestBody)
			newBody := e.applyReplace(rule, body)
			if newBody != body {
				entry.RequestBody = []byte(newBody)
				modified = true
			}

		case TargetRequestHeader:
			if rule.HeaderName != "" {
				if vals, ok := entry.RequestHeaders[rule.HeaderName]; ok {
					for i, v := range vals {
						newVal := e.applyReplace(rule, v)
						if newVal != v {
							entry.RequestHeaders[rule.HeaderName][i] = newVal
							modified = true
						}
					}
				}
			} else {
				for headerName, vals := range entry.RequestHeaders {
					for i, v := range vals {
						newVal := e.applyReplace(rule, v)
						if newVal != v {
							entry.RequestHeaders[headerName][i] = newVal
							modified = true
						}
					}
				}
			}
		}
	}

	return modified
}

// ApplyResponseRules applies all enabled response-targeting rules.
// Returns true if any modifications were made.
func (e *MatchReplaceEngine) ApplyResponseRules(entry *RequestEntry) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	modified := false
	for _, rule := range e.rules {
		if !e.applies(rule, entry) {
			continue
		}

		switch rule.Target {
		case TargetResponseHeaderAdd:
			if addHeader(&entry.ResponseHeaders, rule.Replace) {
				modified = true
			}

		case TargetResponseHeaderRemove:
			if removeHeaders(entry.ResponseHeaders, rule) {
				modified = true
			}

		case TargetResponseBody:
			body := string(entry.ResponseBody)
			newBody := e.applyReplace(rule, body)
			if newBody != body {
				entry.ResponseBody = []byte(newBody)
				modified = true
			}

		case TargetResponseHeader:
			if rule.HeaderName != "" {
				if vals, ok := entry.ResponseHeaders[rule.HeaderName]; ok {
					for i, v := range vals {
						newVal := e.applyReplace(rule, v)
						if newVal != v {
							entry.ResponseHeaders[rule.HeaderName][i] = newVal
							modified = true
						}
					}
				}
			} else {
				for headerName, vals := range entry.ResponseHeaders {
					for i, v := range vals {
						newVal := e.applyReplace(rule, v)
						if newVal != v {
							entry.ResponseHeaders[headerName][i] = newVal
							modified = true
						}
					}
				}
			}
		}
	}

	return modified
}

// applyReplace performs the actual string replacement.
func (e *MatchReplaceEngine) applyReplace(rule *MatchReplaceRule, input string) string {
	if rule.IsRegex && rule.compiled != nil {
		return rule.compiled.ReplaceAllString(input, rule.Replace)
	}
	return strings.ReplaceAll(input, rule.Match, rule.Replace)
}

// TestRule tests a rule against sample input and returns the result.
func (e *MatchReplaceEngine) TestRule(match, replace, input string, isRegex bool) (string, error) {
	if isRegex {
		re, err := regexp.Compile(match)
		if err != nil {
			return "", fmt.Errorf("invalid regex: %w", err)
		}
		return re.ReplaceAllString(input, replace), nil
	}
	return strings.ReplaceAll(input, match, replace), nil
}

// SetScope tells the engine how to decide whether a URL is in the target
// scope, for rules marked InScopeOnly. With no scope function such rules apply
// everywhere.
func (e *MatchReplaceEngine) SetScope(inScope func(url string) bool) {
	e.mu.Lock()
	e.inScope = inScope
	e.mu.Unlock()
}

func (e *MatchReplaceEngine) applies(rule *MatchReplaceRule, entry *RequestEntry) bool {
	if !rule.Enabled {
		return false
	}
	if rule.InScopeOnly && e.inScope != nil && !e.inScope(entry.URL) {
		return false
	}
	return true
}

// AddRuleFull adds a rule with every field taken from r (name, target,
// match, replace, regex, header name, comment, scope, enabled) and returns
// the stored rule with its new ID.
func (e *MatchReplaceEngine) AddRuleFull(r MatchReplaceRule) (*MatchReplaceRule, error) {
	rule, err := prepareRule(r)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if rule.ID == "" {
		e.nextID++
		rule.ID = fmt.Sprintf("mr-%d", e.nextID)
	} else {
		// Restored rules keep their IDs; keep new IDs past them.
		var n int
		if _, err := fmt.Sscanf(rule.ID, "mr-%d", &n); err == nil && n > e.nextID {
			e.nextID = n
		}
	}
	e.rules = append(e.rules, rule)
	return rule, nil
}

// UpdateRuleFull replaces the rule with r.ID, keeping its position.
func (e *MatchReplaceEngine) UpdateRuleFull(r MatchReplaceRule) error {
	rule, err := prepareRule(r)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, existing := range e.rules {
		if existing.ID == r.ID {
			e.rules[i] = rule
			return nil
		}
	}
	return fmt.Errorf("rule %s not found", r.ID)
}

func prepareRule(r MatchReplaceRule) (*MatchReplaceRule, error) {
	if !ValidTarget(r.Target) {
		return nil, fmt.Errorf("unknown match/replace target %q", r.Target)
	}
	switch r.Target {
	case TargetRequestHeaderAdd, TargetResponseHeaderAdd:
		if name, _, ok := strings.Cut(r.Replace, ":"); !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("header to add must be written as \"Name: value\"")
		}
	default:
		if r.Match == "" {
			return nil, fmt.Errorf("a rule needs something to match")
		}
	}
	rule := r
	rule.compiled = nil
	if r.IsRegex && r.Match != "" {
		re, err := regexp.Compile(r.Match)
		if err != nil {
			return nil, fmt.Errorf("invalid regex pattern %q: %w", r.Match, err)
		}
		rule.compiled = re
	}
	return &rule, nil
}

// addHeader appends "Name: value" to h.
func addHeader(h *map[string][]string, line string) bool {
	name, value, ok := strings.Cut(line, ":")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return false
	}
	if *h == nil {
		*h = map[string][]string{}
	}
	(*h)[name] = append((*h)[name], strings.TrimSpace(value))
	return true
}

// removeHeaders deletes the headers whose name matches the rule.
func removeHeaders(h map[string][]string, rule *MatchReplaceRule) bool {
	removed := false
	for name := range h {
		var hit bool
		if rule.IsRegex && rule.compiled != nil {
			hit = rule.compiled.MatchString(name)
		} else {
			hit = strings.EqualFold(name, rule.Match)
		}
		if hit {
			delete(h, name)
			removed = true
		}
	}
	return removed
}
