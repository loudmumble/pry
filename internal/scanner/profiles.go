package scanner

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type ScanProfile struct {
	Name        string
	Description string
	Checks      []string
	Concurrency int
	Timeout     time.Duration
}

var builtinProfiles = []ScanProfile{
	{
		Name:        "quick",
		Description: "Fast, least intrusive — basic injection, redirect, CORS, headers, info disclosure",
		Checks: []string{
			"xss-reflected", "sqli-error", "redirect-param", "cors-misconfiguration",
			"security-misconfig", "info-disclosure", "csrf-missing", "security-headers",
		},
		Concurrency: 10,
		Timeout:     5 * time.Second,
	},
	{
		Name:        "normal",
		Description: "Balanced — Quick checks plus XXE, host injection, method override, SSRF, JWT, IDOR",
		Checks: []string{
			"xss-reflected", "sqli-error", "sqli-boolean", "redirect-param",
			"cors-misconfiguration", "security-misconfig", "info-disclosure",
			"csrf-missing", "xxe", "host-header-injection", "http-method-override",
			"ssrf", "jwt-weakness", "crlf-injection", "idor", "security-headers",
			"shellshock", "log4shell", "nosql-injection",
		},
		Concurrency: 5,
		Timeout:     10 * time.Second,
	},
	{
		Name:        "deep",
		Description: "Comprehensive — all checks including rate limiting, smuggling, cache poisoning, IDOR",
		Checks:      nil, // nil = all registered checks
		Concurrency: 3,
		Timeout:     15 * time.Second,
	},
	{
		Name:        "api",
		Description: "API-focused — injection, SSRF, JWT, IDOR, CORS, method override, GraphQL",
		Checks: []string{
			"sqli-error", "sqli-boolean", "ssrf", "jwt-weakness", "idor",
			"cors-misconfiguration", "security-misconfig", "http-method-override",
			"graphql-introspection", "graphql-batching", "graphql-depth-limit",
			"graphql-field-suggestions", "nosql-injection", "log4shell", "blind-ssrf",
		},
		Concurrency: 5,
		Timeout:     10 * time.Second,
	},
	{
		Name:        "passive",
		Description: "Response-only analysis — headers, CORS, info disclosure, CSP, SRI (no active requests)",
		Checks: []string{
			"security-headers", "security-misconfig", "info-disclosure",
			"cors-misconfiguration", "csrf-missing", "sri-check",
			"html5-audit", "client-path-traversal",
		},
		Concurrency: 1,
		Timeout:     5 * time.Second,
	},
}

func GetProfiles() []ScanProfile {
	profiles := make([]ScanProfile, len(builtinProfiles))
	copy(profiles, builtinProfiles)
	return profiles
}

func GetProfile(name string) *ScanProfile {
	lower := strings.ToLower(name)
	for _, p := range builtinProfiles {
		if strings.ToLower(p.Name) == lower {
			profile := p
			return &profile
		}
	}
	return nil
}

func (s *Scanner) ScanWithProfile(targetURL string, profileName string) ([]Finding, error) {
	profile := GetProfile(profileName)
	if profile == nil {
		return nil, fmt.Errorf("unknown scan profile: %q", profileName)
	}

	client := &http.Client{
		Timeout: profile.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	checkNames := profile.Checks
	if checkNames == nil {
		checkNames = s.CheckNames()
	}

	return s.runChecks(targetURL, checkNames, profile.Concurrency, client), nil
}
