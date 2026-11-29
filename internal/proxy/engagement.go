// Package proxy — engagement tools for analyzing proxy history.
// These are Burp Suite Pro's "Engagement Tools" equivalent:
// search captured responses for comments, scripts, emails, forms, etc.
package proxy

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// EngagementFinding represents an interesting item found in proxy history.
type EngagementFinding struct {
	Type     string `json:"type"` // "comment", "script", "email", "form", "hidden_field", "password_field", "external_link", "server_error"
	URL      string `json:"url"`
	Evidence string `json:"evidence"`
	Context  string `json:"context,omitempty"`
}

var (
	reHTMLComment   = regexp.MustCompile(`<!--([\s\S]*?)-->`)
	reScript        = regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`)
	reEmail         = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reHiddenField   = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?hidden["']?[^>]*>`)
	rePasswordField = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password["']?[^>]*>`)
	reHref          = regexp.MustCompile(`(?i)href\s*=\s*["']?(https?://[^"'\s>]+)["']?`)
	reServerError   = regexp.MustCompile(`(?i)(internal server error|stack trace|exception|traceback|fatal error|syntax error|undefined variable|mysql_|pg_query|ORA-\d+|SQLSTATE\[)`)
)

// FindHTMLComments extracts HTML comments from response bodies.
func FindHTMLComments(entries []*RequestEntry) []EngagementFinding {
	var findings []EngagementFinding
	for _, e := range entries {
		if len(e.ResponseBody) == 0 {
			continue
		}
		body := string(e.ResponseBody)
		matches := reHTMLComment.FindAllStringSubmatch(body, -1)
		for _, m := range matches {
			content := strings.TrimSpace(m[1])
			if content == "" || len(content) < 3 {
				continue
			}
			findings = append(findings, EngagementFinding{
				Type:     "comment",
				URL:      e.URL,
				Evidence: truncateStr(content, 500),
			})
		}
	}
	return findings
}

// FindInlineScripts extracts inline <script> blocks from response bodies.
func FindInlineScripts(entries []*RequestEntry) []EngagementFinding {
	var findings []EngagementFinding
	for _, e := range entries {
		if len(e.ResponseBody) == 0 {
			continue
		}
		body := string(e.ResponseBody)
		matches := reScript.FindAllStringSubmatch(body, -1)
		for _, m := range matches {
			content := strings.TrimSpace(m[1])
			if content == "" {
				continue
			}
			findings = append(findings, EngagementFinding{
				Type:     "script",
				URL:      e.URL,
				Evidence: truncateStr(content, 500),
			})
		}
	}
	return findings
}

// FindEmailAddresses extracts email addresses from response bodies.
func FindEmailAddresses(entries []*RequestEntry) []EngagementFinding {
	seen := make(map[string]bool)
	var findings []EngagementFinding
	for _, e := range entries {
		if len(e.ResponseBody) == 0 {
			continue
		}
		body := string(e.ResponseBody)
		matches := reEmail.FindAllString(body, -1)
		for _, email := range matches {
			key := e.URL + "|" + email
			if seen[key] {
				continue
			}
			seen[key] = true
			findings = append(findings, EngagementFinding{
				Type:     "email",
				URL:      e.URL,
				Evidence: email,
			})
		}
	}
	return findings
}

// FindHiddenFields finds <input type="hidden"> elements in response bodies.
func FindHiddenFields(entries []*RequestEntry) []EngagementFinding {
	var findings []EngagementFinding
	for _, e := range entries {
		if len(e.ResponseBody) == 0 {
			continue
		}
		body := string(e.ResponseBody)
		matches := reHiddenField.FindAllString(body, -1)
		for _, m := range matches {
			findings = append(findings, EngagementFinding{
				Type:     "hidden_field",
				URL:      e.URL,
				Evidence: truncateStr(m, 300),
			})
		}
	}
	return findings
}

// FindPasswordFields finds <input type="password"> elements in response bodies.
func FindPasswordFields(entries []*RequestEntry) []EngagementFinding {
	var findings []EngagementFinding
	for _, e := range entries {
		if len(e.ResponseBody) == 0 {
			continue
		}
		body := string(e.ResponseBody)
		matches := rePasswordField.FindAllString(body, -1)
		for _, m := range matches {
			findings = append(findings, EngagementFinding{
				Type:     "password_field",
				URL:      e.URL,
				Evidence: truncateStr(m, 300),
			})
		}
	}
	return findings
}

// FindExternalLinks finds links pointing to external domains.
func FindExternalLinks(entries []*RequestEntry) []EngagementFinding {
	var findings []EngagementFinding
	for _, e := range entries {
		if len(e.ResponseBody) == 0 {
			continue
		}
		entryHost := ""
		if u, err := url.Parse(e.URL); err == nil {
			entryHost = u.Hostname()
		}
		body := string(e.ResponseBody)
		matches := reHref.FindAllStringSubmatch(body, -1)
		for _, m := range matches {
			href := m[1]
			if u, err := url.Parse(href); err == nil {
				if entryHost != "" && u.Hostname() != entryHost {
					findings = append(findings, EngagementFinding{
						Type:     "external_link",
						URL:      e.URL,
						Evidence: href,
					})
				}
			}
		}
	}
	return findings
}

// FindServerErrors finds responses with 500+ status codes or error messages.
func FindServerErrors(entries []*RequestEntry) []EngagementFinding {
	var findings []EngagementFinding
	for _, e := range entries {
		if e.ResponseStatus >= 500 {
			findings = append(findings, EngagementFinding{
				Type:     "server_error",
				URL:      e.URL,
				Evidence: fmt.Sprintf("HTTP %d", e.ResponseStatus),
			})
			continue
		}
		if len(e.ResponseBody) == 0 {
			continue
		}
		body := string(e.ResponseBody)
		match := reServerError.FindString(body)
		if match != "" {
			findings = append(findings, EngagementFinding{
				Type:     "server_error",
				URL:      e.URL,
				Evidence: truncateStr(match, 200),
			})
		}
	}
	return findings
}

// FindAllEngagement runs all engagement analysis tools and returns combined results.
func FindAllEngagement(entries []*RequestEntry) []EngagementFinding {
	var all []EngagementFinding
	all = append(all, FindHTMLComments(entries)...)
	all = append(all, FindInlineScripts(entries)...)
	all = append(all, FindEmailAddresses(entries)...)
	all = append(all, FindHiddenFields(entries)...)
	all = append(all, FindPasswordFields(entries)...)
	all = append(all, FindExternalLinks(entries)...)
	all = append(all, FindServerErrors(entries)...)
	return all
}

func truncateStr(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "..."
}
