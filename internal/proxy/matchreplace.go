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
)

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
	compiled   *regexp.Regexp
}

// MatchReplaceEngine manages and applies match/replace rules.
type MatchReplaceEngine struct {
	mu     sync.RWMutex
	rules  []*MatchReplaceRule
	nextID int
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
	if isRegex {
		if _, err := regexp.Compile(match); err != nil {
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
			if isRegex {
				r.compiled, _ = regexp.Compile(match)
			} else {
				r.compiled = nil
			}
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
		if !rule.Enabled {
			continue
		}

		switch rule.Target {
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
		if !rule.Enabled {
			continue
		}

		switch rule.Target {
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
