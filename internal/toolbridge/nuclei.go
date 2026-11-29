package toolbridge

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// NucleiBridge wraps the Nuclei vulnerability scanner for template-based detection.
type NucleiBridge struct {
	BinaryPath string        // custom binary path; empty = "nuclei" in PATH
	Templates  string        // template filter: -t cves/ or -tags sqli
	Severity   string        // severity filter: -s critical,high
	Timeout    time.Duration // per-run timeout; 0 = defaultTimeout
}

// NewNucleiBridge creates a NucleiBridge with sensible defaults.
func NewNucleiBridge() *NucleiBridge {
	return &NucleiBridge{}
}

func (b *NucleiBridge) Name() string { return "nuclei" }

func (b *NucleiBridge) Binary() string {
	if b.BinaryPath != "" {
		return b.BinaryPath
	}
	return "nuclei"
}

func (b *NucleiBridge) IsInstalled() bool { return isInstalled(b.Binary()) }

func (b *NucleiBridge) Run(ctx context.Context, target string, client *http.Client) []scanner.Finding {
	if !validHTTPTarget(target) {
		return nil
	}
	if !b.IsInstalled() {
		return []scanner.Finding{notInstalled("nuclei", b.Binary(),
			"go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest  OR\n"+
				"brew install nuclei  OR\n"+
				"sudo apt install nuclei", target)}
	}

	timeout := b.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}

	args := []string{b.Binary(), "-u", target, "-jsonl", "-silent", "-no-color"}

	if tpl := strings.TrimSpace(b.Templates); tpl != "" {
		// Allow safe "-t <path>" or "-tags <tags>" forms only (block arbitrary flags like -code/-o/-l).
		if strings.HasPrefix(tpl, "-") {
			fields := strings.Fields(tpl)
			if len(fields) == 2 && (fields[0] == "-t" || fields[0] == "-tags") && !strings.HasPrefix(fields[1], "-") {
				args = append(args, fields[0], fields[1])
			}
		} else {
			args = append(args, "-t", tpl)
		}
	}
	if sev := strings.TrimSpace(b.Severity); sev != "" && !strings.HasPrefix(sev, "-") {
		args = append(args, "-s", sev)
	}

	out, _ := runCommand(ctx, timeout, args...)
	return parseNucleiOutput(out, target)
}

// nucleiResult represents a single Nuclei JSONL output line.
type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
		Reference   []string `json:"reference"`
	} `json:"info"`
	MatchedAt        string   `json:"matched-at"`
	Type             string   `json:"type"`
	Host             string   `json:"host"`
	MatcherName      string   `json:"matcher-name"`
	ExtractedResults []string `json:"extracted-results"`
}

// nucleiSeverityMap maps Nuclei severity strings to scanner.Severity values.
var nucleiSeverityMap = map[string]scanner.Severity{
	"critical": scanner.SeverityCritical,
	"high":     scanner.SeverityHigh,
	"medium":   scanner.SeverityMedium,
	"low":      scanner.SeverityLow,
	"info":     scanner.SeverityInfo,
}

// nucleiSeverityCVSS maps Nuclei severity to approximate CVSS scores.
var nucleiSeverityCVSS = map[string]float64{
	"critical": 9.8,
	"high":     7.5,
	"medium":   5.0,
	"low":      3.0,
	"info":     0.0,
}

// parseNucleiOutput parses Nuclei JSONL output into scanner findings.
func parseNucleiOutput(out, target string) []scanner.Finding {
	var findings []scanner.Finding
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}

		var result nucleiResult
		if err := json.Unmarshal([]byte(line), &result); err != nil {
			continue
		}

		severity := nucleiSeverityMap[strings.ToLower(result.Info.Severity)]
		if severity == "" {
			severity = scanner.SeverityInfo
		}
		cvss := nucleiSeverityCVSS[strings.ToLower(result.Info.Severity)]

		// Derive host and path from matched-at URL
		host := target
		path := ""
		if result.MatchedAt != "" {
			if u, err := url.Parse(result.MatchedAt); err == nil && u.Host != "" {
				host = u.Scheme + "://" + u.Host
				path = u.Path
				if u.RawQuery != "" {
					path += "?" + u.RawQuery
				}
			}
		}

		description := result.Info.Name
		if result.Info.Description != "" {
			description = result.Info.Description
		}

		// Build evidence string
		var evidence []string
		evidence = append(evidence, "template: "+result.TemplateID)
		if result.MatcherName != "" {
			evidence = append(evidence, "matcher: "+result.MatcherName)
		}
		if result.Type != "" {
			evidence = append(evidence, "type: "+result.Type)
		}
		if len(result.ExtractedResults) > 0 {
			evidence = append(evidence, "extracted: "+strings.Join(result.ExtractedResults, ", "))
		}

		f := scanner.Finding{
			CheckName:   "nuclei-" + result.TemplateID,
			Severity:    severity,
			CVSS:        cvss,
			Confidence:  scanner.ConfidenceHigh,
			URL:         host + path,
			Evidence:    strings.Join(evidence, "; "),
			Description: description,
			Remediation: "Review the Nuclei template " + result.TemplateID + " for specific remediation guidance.",
			PoC:         "nuclei -u '" + target + "' -t " + result.TemplateID + " -jsonl",
			References:  result.Info.Reference,
		}

		if len(result.Info.Tags) > 0 {
			f.Description += " [tags: " + strings.Join(result.Info.Tags, ", ") + "]"
		}

		findings = append(findings, f)
	}
	return findings
}
