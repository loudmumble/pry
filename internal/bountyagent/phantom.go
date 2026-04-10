package bountyagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// PhantomBridge calls the Phantom static analysis tool as a subprocess.
// Follows the same pattern as toolbridge.Bridge for external tool execution.
type PhantomBridge struct {
	BinaryPath string // Path to phantom binary. Empty = look in PATH.
}

// IsInstalled checks if Phantom is available.
func (p *PhantomBridge) IsInstalled() bool {
	path := p.BinaryPath
	if path == "" {
		path = "phantom"
	}
	_, err := exec.LookPath(path)
	return err == nil
}

// Scan runs Phantom static analysis on a target directory and returns findings.
func (p *PhantomBridge) Scan(ctx context.Context, targetPath string) ([]scanner.Finding, error) {
	if !p.IsInstalled() {
		return nil, fmt.Errorf("phantom binary not found (path: %q)", p.BinaryPath)
	}

	binary := p.BinaryPath
	if binary == "" {
		binary = "phantom"
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	cmd := exec.CommandContext(ctx, binary, "scan", "--json", targetPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Phantom may return non-zero exit if it found issues — check output
		if len(out) == 0 {
			return nil, fmt.Errorf("phantom scan failed: %w", err)
		}
	}

	return parsePhantomOutput(string(out), targetPath), nil
}

// Hunt runs Phantom's AI-driven vulnerability hunting on a target.
func (p *PhantomBridge) Hunt(ctx context.Context, targetPath, model string) ([]scanner.Finding, error) {
	if !p.IsInstalled() {
		return nil, fmt.Errorf("phantom binary not found")
	}

	binary := p.BinaryPath
	if binary == "" {
		binary = "phantom"
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()

	args := []string{"hunt", "--json", targetPath}
	if model != "" {
		args = append(args, "--model", model)
	}

	cmd := exec.CommandContext(ctx, binary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("phantom hunt failed: %w", err)
	}

	return parsePhantomOutput(string(out), targetPath), nil
}

// phantomFinding represents Phantom's JSON output format.
type phantomFinding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Category    string `json:"category"`
	CWE         string `json:"cwe"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

func parsePhantomOutput(output, targetPath string) []scanner.Finding {
	var findings []scanner.Finding

	// Try parsing as JSON array
	var phantomFindings []phantomFinding
	if err := json.Unmarshal([]byte(output), &phantomFindings); err != nil {
		// Try JSONL (one JSON per line)
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !strings.HasPrefix(line, "{") {
				continue
			}
			var pf phantomFinding
			if json.Unmarshal([]byte(line), &pf) == nil && pf.Title != "" {
				phantomFindings = append(phantomFindings, pf)
			}
		}
	}

	for _, pf := range phantomFindings {
		f := scanner.Finding{
			CheckName:   fmt.Sprintf("phantom:%s", pf.Category),
			Severity:    scanner.Severity(pf.Severity),
			Description: pf.Description,
			Evidence:    pf.Evidence,
			Remediation: pf.Remediation,
			URL:         fmt.Sprintf("file://%s/%s#L%d", targetPath, pf.File, pf.Line),
			Path:        pf.File,
		}
		if pf.CWE != "" {
			f.CVEs = []scanner.CVERef{{ID: pf.CWE, Description: pf.Title}}
		}
		findings = append(findings, f)
	}

	return findings
}
