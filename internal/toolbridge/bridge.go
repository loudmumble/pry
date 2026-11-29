// Package toolbridge integrates external security tools as first-class pry scan steps.
// Each bridge: (1) probes binary availability, (2) runs the tool with a timeout,
// (3) parses stdout/stderr into []scanner.Finding structs.
//
// Supported tools: sqlmap, ghauri, commix, trufflehog, arjun.
// All bridges are safe to call when the tool is not installed — they return an
// info-level Finding explaining how to install the missing tool.
package toolbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

const defaultTimeout = 5 * time.Minute

// Bridge is the common interface for all external tool bridges.
type Bridge interface {
	// Name returns the tool identifier shown in findings.
	Name() string
	// Binary returns the executable name looked up in PATH.
	Binary() string
	// IsInstalled reports whether the binary is available in PATH.
	IsInstalled() bool
	// Run executes the tool against target and returns parsed findings.
	Run(ctx context.Context, target string, client *http.Client) []scanner.Finding
}

// Run executes all provided bridges against target and aggregates findings.
// Bridges that are not installed produce a single info-level "tool-not-available" finding.
func Run(ctx context.Context, target string, client *http.Client, bridges []Bridge) []scanner.Finding {
	var all []scanner.Finding
	for _, b := range bridges {
		findings := b.Run(ctx, target, client)
		all = append(all, findings...)
	}
	return all
}

// All returns a slice of all built-in bridges.
func All() []Bridge {
	return []Bridge{
		NewSQLMapBridge(),
		NewGhauriBridge(),
		NewCommixBridge(),
		NewTrufflehogBridge(),
		NewArjunBridge(),
		NewNucleiBridge(),
	}
}

// notInstalled returns a standardised info finding when a required binary is missing.
func notInstalled(toolName, binary, installHint string, target string) scanner.Finding {
	return scanner.Finding{
		CheckName:   "tool-not-available",
		Severity:    scanner.SeverityInfo,
		Confidence:  scanner.ConfidenceLow,
		URL:         target,
		Description: toolName + " is not installed or not in PATH. Install it to enable " + toolName + " integration.",
		Remediation: installHint,
		PoC:         "which " + binary + " || echo 'not found'",
		References:  []string{"https://github.com/"},
	}
}

// runCommand executes a command with a timeout and returns combined stdout+stderr.
func runCommand(ctx context.Context, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var buf bytes.Buffer
	var stderrBuf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	return buf.String(), err
}

// validHTTPTarget ensures target is a valid http:// or https:// URL and cannot
// be interpreted as a CLI flag (e.g. starting with '-').
func validHTTPTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" || strings.HasPrefix(t, "-") {
		return false
	}
	u, err := url.Parse(t)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// isInstalled checks if a binary exists in PATH.
func isInstalled(binary string) bool {
	_, err := exec.LookPath(binary)
	return err == nil
}

// ============================================================
//  sqlmap Bridge
// ============================================================

// SQLMapBridge wraps sqlmap for automated SQL injection detection.
type SQLMapBridge struct {
	Level int // sqlmap --level (1-5, default 2)
	Risk  int // sqlmap --risk (1-3, default 1)
}

// NewSQLMapBridge creates a bridge with the existing defaults (level=2, risk=1).
func NewSQLMapBridge() *SQLMapBridge { return &SQLMapBridge{Level: 2, Risk: 1} }

func (b *SQLMapBridge) Name() string      { return "sqlmap" }
func (b *SQLMapBridge) Binary() string    { return "sqlmap" }
func (b *SQLMapBridge) IsInstalled() bool { return isInstalled("sqlmap") }

func (b *SQLMapBridge) Run(ctx context.Context, target string, client *http.Client) []scanner.Finding {
	if !validHTTPTarget(target) {
		return nil
	}
	if !b.IsInstalled() {
		return []scanner.Finding{notInstalled("sqlmap", "sqlmap",
			"pip install sqlmap  OR  sudo apt install sqlmap  OR  brew install sqlmap", target)}
	}

	tmpDir, err := os.MkdirTemp("", "pry-sqlmap-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)

	level := b.Level
	if level < 1 || level > 5 {
		level = 2
	}
	risk := b.Risk
	if risk < 1 || risk > 3 {
		risk = 1
	}

	out, _ := runCommand(ctx, defaultTimeout,
		"sqlmap", "-u", target,
		"--batch",
		fmt.Sprintf("--level=%d", level),
		fmt.Sprintf("--risk=%d", risk),
		"--output-dir="+tmpDir,
		"--forms",
		"--crawl=2",
		"--random-agent",
	)

	return parseSQLMapOutput(out, target)
}

func parseSQLMapOutput(out, target string) []scanner.Finding {
	var findings []scanner.Finding
	lines := strings.Split(out, "\n")

	for _, line := range lines {
		lower := strings.ToLower(line)

		// Injection point confirmed
		if strings.Contains(lower, "is vulnerable") || strings.Contains(lower, "injection point") {
			findings = append(findings, scanner.Finding{
				CheckName:   "sqlmap-sqli",
				Severity:    scanner.SeverityCritical,
				CVSS:        9.8,
				Confidence:  scanner.ConfidenceHigh,
				URL:         target,
				Evidence:    strings.TrimSpace(line),
				Description: "SQL injection confirmed by sqlmap: " + strings.TrimSpace(line),
				Remediation: "Use parameterised queries / prepared statements. Never concatenate user input into SQL. " +
					"Apply least-privilege database user.",
				PoC: fmt.Sprintf("sqlmap -u '%s' --batch --dbs", target),
				ExploitSteps: []string{
					"1. List databases: sqlmap -u '" + target + "' --batch --dbs",
					"2. Dump target DB: sqlmap -u '" + target + "' --batch -D <db> --tables",
					"3. Dump credentials: sqlmap -u '" + target + "' --batch -D <db> -T users --dump",
					"4. OS shell (if stacked queries available): sqlmap --os-shell",
				},
				References: []string{"https://sqlmap.org", "https://portswigger.net/web-security/sql-injection"},
			})
			continue
		}

		// DBMS identified
		if strings.Contains(lower, "the back-end dbms is") {
			dbms := extractAfter(line, "is ")
			findings = append(findings, scanner.Finding{
				CheckName:   "sqlmap-dbms-info",
				Severity:    scanner.SeverityInfo,
				Confidence:  scanner.ConfidenceHigh,
				URL:         target,
				Evidence:    strings.TrimSpace(line),
				Description: "Database technology identified by sqlmap: " + dbms,
				References:  []string{"https://sqlmap.org"},
			})
		}

		// WAF detected
		if strings.Contains(lower, "waf/ids") || strings.Contains(lower, "appears to be protected") {
			findings = append(findings, scanner.Finding{
				CheckName:   "sqlmap-waf",
				Severity:    scanner.SeverityInfo,
				Confidence:  scanner.ConfidenceMedium,
				URL:         target,
				Evidence:    strings.TrimSpace(line),
				Description: "WAF/IDS detected by sqlmap. Tamper scripts may be needed for accurate results.",
				References:  []string{"https://sqlmap.org/tamper"},
			})
		}
	}

	return findings
}

// ============================================================
//  ghauri Bridge
// ============================================================

// GhauriBridge wraps ghauri — a modern sqlmap alternative with improved detection.
type GhauriBridge struct{}

func NewGhauriBridge() *GhauriBridge { return &GhauriBridge{} }

func (b *GhauriBridge) Name() string      { return "ghauri" }
func (b *GhauriBridge) Binary() string    { return "ghauri" }
func (b *GhauriBridge) IsInstalled() bool { return isInstalled("ghauri") }

func (b *GhauriBridge) Run(ctx context.Context, target string, client *http.Client) []scanner.Finding {
	if !validHTTPTarget(target) {
		return nil
	}
	if !b.IsInstalled() {
		return []scanner.Finding{notInstalled("ghauri", "ghauri",
			"pip install ghauri  OR  git clone https://github.com/r0oth3x49/ghauri && pip install .", target)}
	}

	out, _ := runCommand(ctx, defaultTimeout,
		"ghauri", "-u", target,
		"--batch",
		"--level=2",
		"--dbs",
	)

	return parseGhauriOutput(out, target)
}

func parseGhauriOutput(out, target string) []scanner.Finding {
	var findings []scanner.Finding
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "injectable") || strings.Contains(lower, "is vulnerable") ||
			strings.Contains(lower, "[critical]") {
			findings = append(findings, scanner.Finding{
				CheckName:   "ghauri-sqli",
				Severity:    scanner.SeverityCritical,
				CVSS:        9.8,
				Confidence:  scanner.ConfidenceHigh,
				URL:         target,
				Evidence:    strings.TrimSpace(line),
				Description: "SQL injection confirmed by ghauri: " + strings.TrimSpace(line),
				Remediation: "Use parameterised queries. See ghauri output for specific injection point details.",
				PoC:         fmt.Sprintf("ghauri -u '%s' --batch --dbs", target),
				ExploitSteps: []string{
					"1. List databases: ghauri -u '" + target + "' --batch --dbs",
					"2. Enumerate tables: ghauri -u '" + target + "' --batch -D <db> --tables",
					"3. Dump data: ghauri -u '" + target + "' --batch -D <db> -T <table> --dump",
				},
				References: []string{"https://github.com/r0oth3x49/ghauri"},
			})
		}
	}
	return findings
}

// ============================================================
//  commix Bridge
// ============================================================

// CommixBridge wraps commix for automated command injection detection.
type CommixBridge struct{}

func NewCommixBridge() *CommixBridge { return &CommixBridge{} }

func (b *CommixBridge) Name() string      { return "commix" }
func (b *CommixBridge) Binary() string    { return "commix" }
func (b *CommixBridge) IsInstalled() bool { return isInstalled("commix") }

func (b *CommixBridge) Run(ctx context.Context, target string, client *http.Client) []scanner.Finding {
	if !validHTTPTarget(target) {
		return nil
	}
	if !b.IsInstalled() {
		return []scanner.Finding{notInstalled("commix", "commix",
			"pip install commix  OR  sudo apt install commix  OR  git clone https://github.com/commixproject/commix", target)}
	}

	tmpDir, err := os.MkdirTemp("", "pry-commix-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)

	out, _ := runCommand(ctx, defaultTimeout,
		"commix",
		"--url="+target,
		"--batch",
		"--all", // test all injection techniques
		"--output-dir="+tmpDir,
	)

	return parseCommixOutput(out, target)
}

func parseCommixOutput(out, target string) []scanner.Finding {
	var findings []scanner.Finding
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "is vulnerable") || strings.Contains(lower, "[+]") ||
			strings.Contains(lower, "appears to be injectable") ||
			strings.Contains(lower, "injection point") {
			findings = append(findings, scanner.Finding{
				CheckName:   "commix-cmdi",
				Severity:    scanner.SeverityCritical,
				CVSS:        9.8,
				Confidence:  scanner.ConfidenceHigh,
				URL:         target,
				Evidence:    strings.TrimSpace(line),
				Description: "Command injection confirmed by commix: " + strings.TrimSpace(line),
				Remediation: "Eliminate shell invocations from request handlers. Use exec arrays, never sh -c with user input.",
				PoC:         fmt.Sprintf("commix --url='%s' --batch", target),
				ExploitSteps: []string{
					"1. Commix confirmed injection — see evidence for parameter details",
					"2. Interactive shell: commix --url='" + target + "' --os-shell",
					"3. File read: commix --url='" + target + "' --file-read=/etc/passwd",
					"4. File write: commix --url='" + target + "' --file-write=webshell.php --file-dest=/var/www/html/",
				},
				References: []string{"https://commixproject.com", "https://github.com/commixproject/commix"},
			})
		}
	}
	return findings
}

// ============================================================
//  trufflehog Bridge
// ============================================================

// TrufflehogBridge wraps trufflehog for secret detection in HTTP responses and URLs.
type TrufflehogBridge struct{}

func NewTrufflehogBridge() *TrufflehogBridge { return &TrufflehogBridge{} }

func (b *TrufflehogBridge) Name() string      { return "trufflehog" }
func (b *TrufflehogBridge) Binary() string    { return "trufflehog" }
func (b *TrufflehogBridge) IsInstalled() bool { return isInstalled("trufflehog") }

// trufflehogResult represents a single JSON output line from trufflehog --json
type trufflehogResult struct {
	DetectorName   string `json:"DetectorName"`
	DecoderName    string `json:"DecoderName"`
	Verified       bool   `json:"Verified"`
	Raw            string `json:"Raw"`
	RawV2          string `json:"RawV2"`
	Redacted       string `json:"Redacted"`
	SourceMetadata struct {
		Data struct {
			Filesystem struct {
				File string `json:"file"`
				Line int64  `json:"line"`
			} `json:"Filesystem"`
			Git struct {
				Commit     string `json:"commit"`
				File       string `json:"file"`
				Repository string `json:"repository"`
			} `json:"Git"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
}

func (b *TrufflehogBridge) Run(ctx context.Context, target string, client *http.Client) []scanner.Finding {
	if !validHTTPTarget(target) {
		return nil
	}
	if !b.IsInstalled() {
		return []scanner.Finding{notInstalled("trufflehog", "trufflehog",
			"brew install trufflesecurity/trufflehog/trufflehog  OR\n"+
				"curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin", target)}
	}

	// Scan the target URL for exposed secrets in HTTP responses
	out, _ := runCommand(ctx, defaultTimeout,
		"trufflehog", "url", target,
		"--json",
		"--no-update",
	)

	return parseTrufflehogOutput(out, target)
}

func parseTrufflehogOutput(out, target string) []scanner.Finding {
	var findings []scanner.Finding
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var result trufflehogResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			continue
		}

		severity := scanner.SeverityHigh
		if result.Verified {
			severity = scanner.SeverityCritical
		}
		evidence := result.Redacted
		if evidence == "" {
			evidence = result.DetectorName + " secret detected"
		}

		findings = append(findings, scanner.Finding{
			CheckName: "trufflehog-secret",
			Severity:  severity,
			CVSS: func() float64 {
				if result.Verified {
					return 9.8
				}
				return 7.5
			}(),
			Confidence: func() scanner.Confidence {
				if result.Verified {
					return scanner.ConfidenceHigh
				}
				return scanner.ConfidenceMedium
			}(),
			URL:      target,
			Evidence: evidence,
			Description: fmt.Sprintf("Secret detected by trufflehog (%s): %s. "+
				"Verified: %v. Credential exposure allows direct API/service access.",
				result.DetectorName, evidence, result.Verified),
			Remediation: "Revoke and rotate the exposed credential immediately. " +
				"Remove the secret from source/responses. Use a secrets manager (Vault, AWS Secrets Manager). " +
				"Implement pre-commit hooks with trufflehog or gitleaks to prevent future exposure.",
			PoC: fmt.Sprintf("trufflehog url '%s' --json", target),
			ExploitSteps: []string{
				"1. Secret type: " + result.DetectorName,
				"2. If verified=true: credential is live and accepted by the service",
				"3. Use credential to authenticate: curl -H 'Authorization: Bearer <token>' <service-api>",
				"4. Enumerate accessible resources with the leaked credential",
				"5. Rotate immediately: revoke in the issuing service dashboard",
			},
			References: []string{
				"https://trufflesecurity.com/trufflehog",
				"https://owasp.org/www-project-top-ten/",
			},
		})
	}
	return findings
}

// ============================================================
//  arjun Bridge
// ============================================================

// ArjunBridge wraps arjun for HTTP parameter discovery.
type ArjunBridge struct{}

func NewArjunBridge() *ArjunBridge { return &ArjunBridge{} }

func (b *ArjunBridge) Name() string      { return "arjun" }
func (b *ArjunBridge) Binary() string    { return "arjun" }
func (b *ArjunBridge) IsInstalled() bool { return isInstalled("arjun") }

func (b *ArjunBridge) Run(ctx context.Context, target string, client *http.Client) []scanner.Finding {
	if !validHTTPTarget(target) {
		return nil
	}
	if !b.IsInstalled() {
		return []scanner.Finding{notInstalled("arjun", "arjun",
			"pip install arjun  OR  pip3 install arjun", target)}
	}

	tmpDir, err := os.MkdirTemp("", "pry-arjun-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmpDir)

	jsonPath := tmpDir + "/output.json"
	runCommand(ctx, defaultTimeout, //nolint:errcheck
		"arjun",
		"-u", target,
		"-oJ", jsonPath,
		"-t", "10",
		"-d", "2",
	)

	return parseArjunJSONFile(jsonPath, target)
}

// arjunJSONOutput represents arjun's JSON output format.
// Arjun writes a JSON array of objects with url and params fields.
type arjunJSONOutput struct {
	URL    string   `json:"url"`
	Method string   `json:"method"`
	Params []string `json:"params"`
}

// parseArjunJSONFile reads arjun's -oJ output file and converts to findings.
func parseArjunJSONFile(path, target string) []scanner.Finding {
	data, err := os.ReadFile(path)
	if err != nil {
		// Fall back: no output file produced (arjun found nothing or errored)
		return nil
	}

	var results []arjunJSONOutput
	if err := json.Unmarshal(data, &results); err != nil {
		return nil
	}

	var findings []scanner.Finding
	for _, r := range results {
		if len(r.Params) == 0 {
			continue
		}
		paramList := strings.Join(r.Params, ", ")
		findings = append(findings, scanner.Finding{
			CheckName:  "arjun-params",
			Severity:   scanner.SeverityInfo,
			Confidence: scanner.ConfidenceHigh,
			URL:        r.URL,
			Evidence:   fmt.Sprintf("method=%s params=[%s]", r.Method, paramList),
			Description: fmt.Sprintf("arjun discovered %d hidden parameter(s) on %s: %s. "+
				"Each parameter should be tested for injection vulnerabilities.",
				len(r.Params), r.URL, paramList),
			Remediation: "Audit all discovered parameters for injection vulnerabilities. " +
				"Remove debug/test parameters from production endpoints. " +
				"Document all accepted parameters in API specification.",
			PoC:        fmt.Sprintf("arjun -u '%s' --stable", target),
			References: []string{"https://github.com/s0md3v/Arjun"},
		})
	}

	return findings
}

// ============================================================
//  Helpers
// ============================================================

// extractAfter returns the substring after the first occurrence of sep in s.
func extractAfter(s, sep string) string {
	idx := strings.Index(strings.ToLower(s), strings.ToLower(sep))
	if idx < 0 {
		return s
	}
	return strings.TrimSpace(s[idx+len(sep):])
}
