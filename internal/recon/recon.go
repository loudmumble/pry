// Package recon provides pre-scan reconnaissance: subdomain enumeration,
// live host probing, and technology fingerprinting.
package recon

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
)

// Config controls which recon phases run.
type Config struct {
	Domain           string
	SubdomainEnum    bool
	TechDetect       bool
	Concurrency      int
	Timeout          time.Duration
	OnSubdomainFound func(string)      // Optional callback for real-time subdomain events
	ScopeCheck       func(string) bool // Optional scope filter; out-of-scope URLs are not probed
}

// Result is the output of a recon run.
type Result struct {
	Subdomains []string      `json:"subdomains"`
	LiveHosts  []LiveHost    `json:"live_hosts"`
	Duration   time.Duration `json:"duration"`
	// Warnings lists steps that could not run, such as subdomain
	// enumeration without subfinder installed.
	Warnings []string `json:"warnings,omitempty"`
}

// LiveHost is a probed host with metadata.
type LiveHost struct {
	URL        string   `json:"url"`
	StatusCode int      `json:"status_code"`
	Title      string   `json:"title"`
	Tech       []string `json:"technologies"`
	Server     string   `json:"server"`
}

var titleRe = regexp.MustCompile(`(?i)<title[^>]*>(.*?)</title>`)

// Run executes the recon pipeline.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.Domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 10
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}

	start := time.Now()
	result := &Result{}

	// Phase 1: subdomain enumeration
	subs := []string{cfg.Domain}
	if cfg.SubdomainEnum {
		found, err := runSubfinder(ctx, cfg.Domain, cfg.OnSubdomainFound)
		if err != nil {
			result.Warnings = append(result.Warnings, "subdomain enumeration skipped: "+err.Error())
		} else if len(found) > 0 {
			subs = append(subs, found...)
		}
	}
	result.Subdomains = dedupe(subs)

	// Phase 2: probe live hosts
	var mu sync.Mutex
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup

	client := &http.Client{
		Timeout: cfg.Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			if cfg.ScopeCheck != nil && !cfg.ScopeCheck(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	for _, sub := range result.Subdomains {
		for _, scheme := range []string{"https", "http"} {
			targetURL := fmt.Sprintf("%s://%s", scheme, sub)
			if cfg.ScopeCheck != nil && !cfg.ScopeCheck(targetURL) {
				continue
			}
			wg.Add(1)
			go func(u string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}

				host := probeHost(ctx, client, u, cfg.TechDetect)
				if host != nil {
					mu.Lock()
					result.LiveHosts = append(result.LiveHosts, *host)
					mu.Unlock()
				}
			}(targetURL)
		}
	}
	wg.Wait()

	result.Duration = time.Since(start)
	return result, nil
}

func probeHost(ctx context.Context, client *http.Client, targetURL string, detectTech bool) *LiveHost {
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Pry-Recon/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	body := string(bodyBytes)

	host := &LiveHost{
		URL:        targetURL,
		StatusCode: resp.StatusCode,
		Server:     resp.Header.Get("Server"),
	}

	// Extract title
	if m := titleRe.FindStringSubmatch(body); len(m) > 1 {
		host.Title = strings.TrimSpace(html.UnescapeString(m[1]))
	}

	// Technology fingerprinting
	if detectTech {
		host.Tech = detectTechnologies(resp.Header, body)
	}

	return host
}

func detectTechnologies(headers http.Header, body string) []string {
	var techs []string
	seen := map[string]bool{}

	add := func(t string) {
		if !seen[t] {
			seen[t] = true
			techs = append(techs, t)
		}
	}

	// Header-based detection
	powered := strings.ToLower(headers.Get("X-Powered-By"))
	server := strings.ToLower(headers.Get("Server"))

	if strings.Contains(powered, "express") {
		add("Express.js")
	}
	if strings.Contains(powered, "php") {
		add("PHP")
	}
	if strings.Contains(powered, "asp.net") {
		add("ASP.NET")
	}
	if strings.Contains(server, "nginx") {
		add("Nginx")
	}
	if strings.Contains(server, "apache") {
		add("Apache")
	}
	if strings.Contains(server, "iis") {
		add("IIS")
	}
	if strings.Contains(server, "cloudflare") {
		add("Cloudflare")
	}
	if headers.Get("X-Drupal-Cache") != "" || headers.Get("X-Generator") == "Drupal" {
		add("Drupal")
	}
	if headers.Get("X-Redirect-By") == "WordPress" {
		add("WordPress")
	}

	// Body-based detection
	bodyLower := strings.ToLower(body)
	if strings.Contains(bodyLower, "wp-content") || strings.Contains(bodyLower, "wp-includes") {
		add("WordPress")
	}
	if strings.Contains(bodyLower, "drupal.js") || strings.Contains(bodyLower, "drupal.settings") {
		add("Drupal")
	}
	if strings.Contains(bodyLower, "/administrator/") && strings.Contains(bodyLower, "joomla") {
		add("Joomla")
	}
	if strings.Contains(body, "csrfmiddlewaretoken") {
		add("Django")
	}
	if strings.Contains(body, "__next") || strings.Contains(body, "_next/static") {
		add("Next.js")
	}
	if strings.Contains(body, "ng-app") || strings.Contains(body, "ng-controller") {
		add("AngularJS")
	}
	if strings.Contains(body, "__nuxt") || strings.Contains(body, "_nuxt/") {
		add("Nuxt.js")
	}
	if strings.Contains(body, "react") && strings.Contains(body, "root") {
		add("React")
	}
	if strings.Contains(bodyLower, "laravel") || strings.Contains(body, "XSRF-TOKEN") {
		add("Laravel")
	}
	if strings.Contains(body, "rails") || strings.Contains(body, "csrf-token") {
		add("Ruby on Rails")
	}
	if strings.Contains(body, "blazor") || strings.Contains(body, "_blazor") {
		add("Blazor")
	}
	if strings.Contains(bodyLower, "spring") || headers.Get("X-Application-Context") != "" {
		add("Spring")
	}
	if strings.Contains(body, "flask") || strings.Contains(powered, "werkzeug") {
		add("Flask")
	}

	return techs
}

var validDomainRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

func runSubfinder(ctx context.Context, domain string, onFound func(string)) ([]string, error) {
	domain = strings.TrimSpace(domain)
	if !validDomainRe.MatchString(domain) {
		return nil, fmt.Errorf("invalid domain for subfinder: %q", domain)
	}
	path, err := exec.LookPath("subfinder")
	if err != nil {
		return nil, fmt.Errorf("subfinder not found on PATH")
	}

	cmd := exec.CommandContext(ctx, path, "-d", domain, "-silent")

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var subs []string
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			subs = append(subs, line)
			if onFound != nil {
				onFound(line)
			}
		}
	}

	if err := cmd.Wait(); err != nil {
		// Ignore exit status errors if we got some subdomains
		if len(subs) == 0 {
			return nil, err
		}
	}

	return subs, nil
}

func dedupe(items []string) []string {
	seen := map[string]bool{}
	var result []string
	for _, item := range items {
		lower := strings.ToLower(item)
		if !seen[lower] {
			seen[lower] = true
			result = append(result, item)
		}
	}
	return result
}
