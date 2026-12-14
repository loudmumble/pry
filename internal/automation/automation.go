// Package automation implements a declarative, YAML-defined automation
// framework (ZAP Automation Framework / Caido Workflow parity): a Plan is a
// sequence of typed Jobs (crawl, scan, report) executed in order over a shared
// RunContext, so a full assessment can be driven headlessly from one file.
package automation

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/report"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/tracker"
	"gopkg.in/yaml.v3"
)

// Plan is a declarative automation plan.
type Plan struct {
	Name string            `yaml:"name" json:"name"`
	Vars map[string]string `yaml:"vars" json:"vars"`
	Jobs []Job             `yaml:"jobs" json:"jobs"`
}

// Job is a single typed step. With holds type-specific parameters.
type Job struct {
	Type string                 `yaml:"type" json:"type"`
	Name string                 `yaml:"name" json:"name"`
	With map[string]interface{} `yaml:"with" json:"with"`
}

// RunContext is threaded through jobs: discovered URLs and findings accumulate.
type RunContext struct {
	Vars     map[string]string
	URLs     []string
	Findings []scanner.Finding
}

// JobResult records the outcome of one job.
type JobResult struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	OK      bool   `json:"ok"`
	Summary string `json:"summary"`
	Error   string `json:"error,omitempty"`
}

// PlanResult is the aggregate output of a plan run.
type PlanResult struct {
	Plan     string            `json:"plan"`
	Jobs     []JobResult       `json:"jobs"`
	URLs     []string          `json:"urls"`
	Findings []scanner.Finding `json:"findings"`
	Duration time.Duration     `json:"duration"`
}

var validJobTypes = map[string]bool{"crawl": true, "scan": true, "report": true}

// jobKeys lists the "with" parameters each job type reads. Anything else is
// a typo that would otherwise be ignored without a word.
var jobKeys = map[string][]string{
	"crawl":  {"target", "max_depth", "max_pages", "concurrency", "timeout_sec", "scope", "exclude"},
	"scan":   {"target", "profile", "checks", "concurrency", "timeout_sec"},
	"report": {"format", "path"},
}

// validateJob checks a job's parameters before anything runs.
func validateJob(j Job) error {
	allowed := map[string]bool{}
	for _, k := range jobKeys[j.Type] {
		allowed[k] = true
	}
	for k := range j.With {
		if !allowed[k] {
			return fmt.Errorf("unknown parameter %q for a %s job (use %s)", k, j.Type, strings.Join(jobKeys[j.Type], ", "))
		}
	}
	switch j.Type {
	case "crawl":
		for _, p := range append(strList(j.With, "scope"), strList(j.With, "exclude")...) {
			if _, err := regexp.Compile(p); err != nil {
				return fmt.Errorf("invalid scope/exclude pattern %q: %w", p, err)
			}
		}
	case "scan":
		if p := str(j.With, "profile", ""); p != "" && scanner.GetProfile(p) == nil {
			return fmt.Errorf("unknown scan profile %q", p)
		}
		if checks := strList(j.With, "checks"); len(checks) > 0 {
			if unknown := scanner.New(1, time.Second).UnknownChecks(checks); len(unknown) > 0 {
				return fmt.Errorf("unknown check(s): %s", strings.Join(unknown, ", "))
			}
			if str(j.With, "profile", "") != "" {
				return fmt.Errorf("profile and checks are mutually exclusive")
			}
		}
	case "report":
		switch strings.ToLower(str(j.With, "format", "json")) {
		case "json", "html", "csv":
		default:
			return fmt.Errorf("unknown report format %q (want json|html|csv)", str(j.With, "format", ""))
		}
		if str(j.With, "path", "") == "" {
			return fmt.Errorf("report needs 'path'")
		}
	}
	return nil
}

// ParsePlan parses + validates a YAML plan.
func ParsePlan(data []byte) (*Plan, error) {
	var p Plan
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse plan: %w", err)
	}
	if len(p.Jobs) == 0 {
		return nil, fmt.Errorf("plan has no jobs")
	}
	for i, j := range p.Jobs {
		if !validJobTypes[j.Type] {
			return nil, fmt.Errorf("job %d: unknown type %q (want crawl|scan|report)", i+1, j.Type)
		}
		if err := validateJob(j); err != nil {
			return nil, fmt.Errorf("job %d (%s): %w", i+1, jobName(j), err)
		}
	}
	return &p, nil
}

// Run executes the plan's jobs in order. A job error stops the plan.
func (p *Plan) Run(ctx context.Context) (*PlanResult, error) {
	start := time.Now()
	rc := &RunContext{Vars: p.Vars}
	if rc.Vars == nil {
		rc.Vars = map[string]string{}
	}
	res := &PlanResult{Plan: p.Name}

	for _, job := range p.Jobs {
		if ctx.Err() != nil {
			break
		}
		jr := JobResult{Name: jobName(job), Type: job.Type}
		var err error
		var summary string
		switch job.Type {
		case "crawl":
			summary, err = runCrawl(ctx, job, rc)
		case "scan":
			summary, err = runScan(ctx, job, rc)
		case "report":
			summary, err = runReport(job, rc)
		}
		if err != nil {
			jr.OK = false
			jr.Error = err.Error()
			res.Jobs = append(res.Jobs, jr)
			res.URLs = rc.URLs
			res.Findings = rc.Findings
			res.Duration = time.Since(start)
			return res, fmt.Errorf("job %q (%s): %w", jr.Name, job.Type, err)
		}
		jr.OK = true
		jr.Summary = summary
		res.Jobs = append(res.Jobs, jr)
	}

	res.URLs = rc.URLs
	res.Findings = rc.Findings
	res.Duration = time.Since(start)
	return res, nil
}

func jobName(j Job) string {
	if j.Name != "" {
		return j.Name
	}
	return j.Type
}

func runCrawl(ctx context.Context, job Job, rc *RunContext) (string, error) {
	seed := str(job.With, "target", rc.Vars["target"])
	if seed == "" {
		return "", fmt.Errorf("crawl needs 'target' (job param or vars.target)")
	}
	cfg := crawler.CrawlConfig{
		Seeds:       []string{seed},
		MaxDepth:    intOr(job.With, "max_depth", 2),
		MaxPages:    intOr(job.With, "max_pages", 50),
		Concurrency: intOr(job.With, "concurrency", 5),
		Timeout:     time.Duration(intOr(job.With, "timeout_sec", 10)) * time.Second,

		ScopePatterns:   strList(job.With, "scope"),
		ExcludePatterns: strList(job.With, "exclude"),
	}
	graph, err := crawler.New(cfg).Start(ctx)
	if err != nil && ctx.Err() == nil {
		return "", err
	}
	found := map[string]bool{}
	for _, u := range rc.URLs {
		found[u] = true
	}
	if !found[seed] {
		rc.URLs = append(rc.URLs, seed)
		found[seed] = true
	}
	if graph != nil {
		for u := range graph.Nodes {
			if !found[u] {
				rc.URLs = append(rc.URLs, u)
				found[u] = true
			}
		}
	}
	return fmt.Sprintf("%d URLs discovered", len(rc.URLs)), nil
}

func runScan(ctx context.Context, job Job, rc *RunContext) (string, error) {
	targets := rc.URLs
	if t := str(job.With, "target", ""); t != "" {
		targets = []string{t}
	} else if len(targets) == 0 && rc.Vars["target"] != "" {
		targets = []string{rc.Vars["target"]}
	}
	if len(targets) == 0 {
		return "", fmt.Errorf("scan has no targets (run a crawl first or set a target)")
	}
	profile := str(job.With, "profile", "")
	s := scanner.New(intOr(job.With, "concurrency", 10), time.Duration(intOr(job.With, "timeout_sec", 10))*time.Second)
	if checks := strList(job.With, "checks"); len(checks) > 0 {
		s.FilterChecks(checks)
	}

	before := len(rc.Findings)
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		if profile != "" {
			f, err := s.ScanWithProfile(target, profile)
			if err != nil {
				return "", fmt.Errorf("scan %s: %w", target, err)
			}
			rc.Findings = append(rc.Findings, f...)
		} else {
			rc.Findings = append(rc.Findings, s.Scan(target)...)
		}
	}
	return fmt.Sprintf("%d findings from %d targets", len(rc.Findings)-before, len(targets)), nil
}

func runReport(job Job, rc *RunContext) (string, error) {
	format := strings.ToLower(str(job.With, "format", "json"))
	path := str(job.With, "path", "")
	if path == "" {
		return "", fmt.Errorf("report needs 'path'")
	}

	var out []byte
	var err error
	switch format {
	case "json":
		out, err = json.MarshalIndent(rc.Findings, "", "  ")
	case "html", "csv":
		data := report.ReportData{
			Issues:   findingsToIssues(rc.Findings),
			ScanDate: time.Now(),
		}
		data.Statistics = report.ComputeStats(data.Issues)
		if format == "html" {
			out, err = report.GenerateHTML(data)
		} else {
			out, err = report.GenerateCSV(data.Issues)
		}
	default:
		return "", fmt.Errorf("unknown report format %q (want json|html|csv)", format)
	}
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, out, 0600); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}
	return fmt.Sprintf("%s report → %s (%d findings)", format, path, len(rc.Findings)), nil
}

// findingsToIssues maps scanner findings to tracker issues for report rendering.
func findingsToIssues(findings []scanner.Finding) []tracker.Issue {
	issues := make([]tracker.Issue, 0, len(findings))
	for i, f := range findings {
		issues = append(issues, tracker.Issue{
			ID:          fmt.Sprintf("AF-%d", i+1),
			CheckName:   f.CheckName,
			Severity:    strings.ToLower(string(f.Severity)),
			Confidence:  strings.ToLower(string(f.Confidence)),
			URL:         f.URL,
			Parameter:   f.Parameter,
			Payload:     f.Payload,
			Evidence:    f.Evidence,
			Description: f.Description,
			CVSS:        f.CVSS,
			Remediation: f.Remediation,
			PoC:         f.PoC,
		})
	}
	return issues
}

// ---------- param helpers ----------
func str(with map[string]interface{}, key, def string) string {
	if with == nil {
		return def
	}
	if v, ok := with[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprintf("%v", v)
	}
	return def
}

// strList reads a parameter given either as one string or as a list.
func strList(with map[string]interface{}, key string) []string {
	switch v := with[key].(type) {
	case string:
		return []string{v}
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, x := range v {
			out = append(out, fmt.Sprintf("%v", x))
		}
		return out
	}
	return nil
}

func intOr(with map[string]interface{}, key string, def int) int {
	if with == nil {
		return def
	}
	if v, ok := with[key]; ok {
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		}
	}
	return def
}
