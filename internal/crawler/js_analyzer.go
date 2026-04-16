package crawler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type JSAnalyzer struct {
	Client    *http.Client
	Timeout   int
	findings  []JSFinding
}

type JSFinding struct {
	Type        string `json:"type"`
	Severity    string `json:"severity"`
	URL         string `json:"url"`
	Evidence    string `json:"evidence"`
	Description string `json:"description"`
}

type SecretPattern struct {
	Name    string
	Pattern *regexp.Regexp
	Entropy float64
}

type DataSource string
type DataSink string

const (
	SourceLocationHash   DataSource = "location.hash"
	SourceLocationSearch DataSource = "location.search"
	SourceCookie         DataSource = "document.cookie"
	SourcePostMessage    DataSource = "postMessage"
	SourceLocalStorage   DataSource = "localStorage"

	SinkInnerHTML       DataSink = "innerHTML"
	SinkEval            DataSink = "eval"
	SinkDocumentWrite   DataSink = "document.write"
	SinkJQueryHTML      DataSink = "$.html"
	SinkSetAttribute    DataSink = "setAttribute"
)

func NewJSAnalyzer() *JSAnalyzer {
	return &JSAnalyzer{
		Client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (a *JSAnalyzer) Analyze(ctx context.Context, jsURL string, content string) []JSFinding {
	a.findings = nil

	a.extractSecrets(jsURL, content)
	a.extractRoutes(jsURL, content)
	a.detectPrototypePollution(jsURL, content)
	a.detectDOMXSSPatterns(jsURL, content)
	a.detectSensitivePatterns(jsURL, content)

	return a.findings
}

func (a *JSAnalyzer) extractSecrets(url, content string) {
	patterns := []SecretPattern{
		{Name: "AWS Access Key", Pattern: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), Entropy: 3.5},
		{Name: "AWS Secret Key", Pattern: regexp.MustCompile(`(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]`), Entropy: 4.0},
		{Name: "Stripe API Key", Pattern: regexp.MustCompile(`(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}`), Entropy: 4.0},
		{Name: "Twilio API Key", Pattern: regexp.MustCompile(`SK[0-9a-fA-F]{32}`), Entropy: 3.5},
		{Name: "Twilio Account SID", Pattern: regexp.MustCompile(`AC[a-f0-9]{32}`), Entropy: 3.5},
		{Name: "GitHub Token", Pattern: regexp.MustCompile(`gh[ps]_[0-9a-zA-Z]{36,}`), Entropy: 4.0},
		{Name: "Slack Token", Pattern: regexp.MustCompile(`xox[bpors]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*`), Entropy: 4.0},
		{Name: "Google API Key", Pattern: regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), Entropy: 3.5},
		{Name: "JWT Token", Pattern: regexp.MustCompile(`eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]*`), Entropy: 4.5},
		{Name: "Private Key", Pattern: regexp.MustCompile(`-----BEGIN (?:RSA|DSA|EC|PGP) PRIVATE KEY-----`), Entropy: 5.0},
		{Name: "Password in URL", Pattern: regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret|token|key|api_key|apikey)=([^&\s"']+)`), Entropy: 3.0},
		{Name: "Internal URL", Pattern: regexp.MustCompile(`https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)(?::\d+)?(?:/|$)`), Entropy: 2.0},
		{Name: "Firebase URL", Pattern: regexp.MustCompile(`https://[a-z0-9-]+\.firebaseio\.com`), Entropy: 2.5},
		{Name: "S3 Bucket", Pattern: regexp.MustCompile(`https?://[a-z0-9][a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com`), Entropy: 2.0},
	}

	for _, sp := range patterns {
		matches := sp.Pattern.FindAllString(content, -1)
		for _, match := range matches {
			if a.calculateEntropy(match) >= sp.Entropy {
				a.findings = append(a.findings, JSFinding{
					Type:        "secret_exposure",
					Severity:    "high",
					URL:         url,
					Evidence:    truncateString(match, 100),
					Description: fmt.Sprintf("%s exposed in JavaScript bundle. This can be used for unauthorized API access.", sp.Name),
				})
			}
		}
	}
}

func (a *JSAnalyzer) extractRoutes(url, content string) {
	routePatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?:path|route|url)\s*:\s*['"](/[^'"]+)['"]`),
		regexp.MustCompile(`(?:get|post|put|delete|patch)\s*\(\s*['"](/[^'"]+)['"]`),
		regexp.MustCompile(`router\.(?:get|post|put|delete|patch)\s*\(\s*['"](/[^'"]+)['"]`),
		regexp.MustCompile(`app\.(?:get|post|put|delete|patch)\s*\(\s*['"](/[^'"]+)['"]`),
		regexp.MustCompile(`(?:admin|dashboard|internal|debug|test|dev)[^'"]*\.(?:html|htm|php|asp|jsp|do)`),
	}

	adminIndicators := []string{
		"admin", "dashboard", "internal", "debug", "test", "dev",
		"manage", "settings", "config", "setup", "install",
	}

	for _, pattern := range routePatterns {
		matches := pattern.FindAllStringSubmatch(content, -1)
		for _, match := range matches {
			if len(match) > 1 {
				route := match[1]
				isAdmin := false
				for _, indicator := range adminIndicators {
					if strings.Contains(strings.ToLower(route), indicator) {
						isAdmin = true
						break
					}
				}
				if isAdmin {
					a.findings = append(a.findings, JSFinding{
						Type:        "hidden_route",
						Severity:    "medium",
						URL:         url,
						Evidence:    route,
						Description: "Admin/debug route discovered in JavaScript bundle. This may expose administrative functionality.",
					})
				}
			}
		}
	}
}

func (a *JSAnalyzer) detectPrototypePollution(url, content string) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?:__proto__|constructor\.prototype|Object\.prototype)\s*=`),
		regexp.MustCompile(`(?:merge|extend|assign|defaultsDeep)\s*\([^)]*(?:__proto__|constructor)`),
		regexp.MustCompile(`JSON\.parse\s*\([^)]*\)\s*\[`),
	}

	for _, pattern := range patterns {
		if pattern.MatchString(content) {
			a.findings = append(a.findings, JSFinding{
				Type:        "prototype_pollution_risk",
				Severity:    "medium",
				URL:         url,
				Evidence:    "Prototype pollution pattern detected in JavaScript",
				Description: "Potential prototype pollution vulnerability. Attacker-controlled object properties may affect Object.prototype.",
			})
			break
		}
	}
}

func (a *JSAnalyzer) detectDOMXSSPatterns(url, content string) {
	for _, source := range []DataSource{SourceLocationHash, SourceLocationSearch, SourceCookie, SourcePostMessage, SourceLocalStorage} {
		for _, sink := range []DataSink{SinkInnerHTML, SinkEval, SinkDocumentWrite, SinkJQueryHTML, SinkSetAttribute} {
			sourcePattern := regexp.MustCompile(string(source))
			sinkPattern := regexp.MustCompile(string(sink))

			if sourcePattern.MatchString(content) && sinkPattern.MatchString(content) {
				a.findings = append(a.findings, JSFinding{
					Type:        "dom_xss_pattern",
					Severity:    "high",
					URL:         url,
					Evidence:    fmt.Sprintf("Source %q and sink %q both present", source, sink),
					Description: fmt.Sprintf("Potential DOM XSS: user input from %s reaches %s without sanitization.", source, sink),
				})
			}
		}
	}
}

func (a *JSAnalyzer) detectSensitivePatterns(url, content string) {
	patterns := []struct {
		Name     string
		Regex    *regexp.Regexp
		Severity string
	}{
		{Name: "Debug Mode", Regex: regexp.MustCompile(`(?i)(?:debug|DEBUG)\s*[:=]\s*true`), Severity: "medium"},
		{Name: "CORS Wildcard", Regex: regexp.MustCompile(`(?:Access-Control-Allow-Origin|cors)\s*[:=]\s*['"]?\*['"]?`), Severity: "low"},
		{Name: "SQL Query", Regex: regexp.MustCompile(`(?i)(?:SELECT|INSERT|UPDATE|DELETE|DROP)\s+.*FROM\s+`), Severity: "high"},
		{Name: "Shell Command", Regex: regexp.MustCompile(`(?:exec|system|passthru|shell_exec|popen)\s*\(`), Severity: "high"},
		{Name: "File Path Disclosure", Regex: regexp.MustCompile(`(?:/home/|/var/|/etc/|C:\\\\|D:\\\\)[^\s'"]+`), Severity: "low"},
	}

	for _, p := range patterns {
		if p.Regex.MatchString(content) {
			a.findings = append(a.findings, JSFinding{
				Type:        "sensitive_pattern",
				Severity:    p.Severity,
				URL:         url,
				Evidence:    fmt.Sprintf("%s pattern detected", p.Name),
				Description: fmt.Sprintf("Sensitive pattern found: %s. This may expose internal implementation details.", p.Name),
			})
		}
	}
}

func (a *JSAnalyzer) calculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	freq := make(map[rune]int)
	for _, r := range s {
		freq[r]++
	}

	entropy := 0.0
	length := float64(len(s))
	for _, count := range freq {
		p := float64(count) / length
		if p > 0 {
			entropy -= p * log2(p)
		}
	}

	return entropy
}

func log2(x float64) float64 {
	if x <= 0 {
		return 0
	}
	result := 0.0
	for x > 1 {
		x /= 2
		result++
	}
	return result + x - 1
}

func hashContent(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

func fetchURL(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", err
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return "", err
	}

	return string(body), nil
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
