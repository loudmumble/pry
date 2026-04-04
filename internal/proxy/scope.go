package proxy

import (
	"fmt"
	"regexp"
	"sync"
)

// Scope manages URL include/exclude patterns for proxy filtering.
type Scope struct {
	mu       sync.RWMutex
	includes []*regexp.Regexp
	excludes []*regexp.Regexp
}

// NewScope creates a new empty scope filter.
// With no includes defined, all URLs are in scope (exclude-only mode).
func NewScope() *Scope {
	return &Scope{}
}

// AddInclude adds an include regex pattern. URLs must match at least one
// include pattern to be in scope.
func (s *Scope) AddInclude(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid include pattern %q: %w", pattern, err)
	}
	s.mu.Lock()
	s.includes = append(s.includes, re)
	s.mu.Unlock()
	return nil
}

// AddExclude adds an exclude regex pattern. Matching URLs are excluded
// even if they match an include pattern.
func (s *Scope) AddExclude(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid exclude pattern %q: %w", pattern, err)
	}
	s.mu.Lock()
	s.excludes = append(s.excludes, re)
	s.mu.Unlock()
	return nil
}

// InScope returns true if the URL is within the defined scope.
// If no include patterns are defined, all URLs are in scope (exclude-only mode).
// Exclude patterns always take precedence.
func (s *Scope) InScope(url string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	// Check excludes first — they always win
	for _, re := range s.excludes {
		if re.MatchString(url) {
			return false
		}
	}

	// If no includes defined, everything is in scope
	if len(s.includes) == 0 {
		return true
	}

	// Must match at least one include
	for _, re := range s.includes {
		if re.MatchString(url) {
			return true
		}
	}

	return false
}

// HasIncludes returns true if any include patterns are defined.
func (s *Scope) HasIncludes() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.includes) > 0
}

// Patterns returns all include and exclude patterns as strings,
// with exclude patterns prefixed by "!".
func (s *Scope) Patterns() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	patterns := make([]string, 0, len(s.includes)+len(s.excludes))
	for _, re := range s.includes {
		patterns = append(patterns, re.String())
	}
	for _, re := range s.excludes {
		patterns = append(patterns, "!"+re.String())
	}
	return patterns
}
