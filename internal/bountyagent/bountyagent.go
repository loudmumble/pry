// Package bountyagent implements the XBOW+Carlini hybrid autonomous bounty
// hunting loop: recon → hypothesis → explore → scan → validate → critique →
// report → submit. Zero false positives via deterministic validation.
package bountyagent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/bounty"
	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/interactsh"
	"github.com/loudmumble/pry/internal/recon"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/targets"
	"github.com/loudmumble/pry/internal/toolbridge"
	"github.com/loudmumble/pry/internal/validator"
)

// BountyAgent orchestrates autonomous bug bounty hunting.
type BountyAgent struct {
	aiRegistry *ai.Registry
	scanner    *scanner.Scanner
	validators *validator.Registry
	platforms  *bounty.Registry
	targets    *targets.TargetStore
	interactsh *interactsh.Client
	config     Config
	toolDeps   ai.ToolDeps

	mu     sync.Mutex
	status HuntStatus
	cancel context.CancelFunc
}

// Config controls agent behavior.
type Config struct {
	MaxExplorationSteps int    `json:"max_exploration_steps"` // Default 30
	ValidationRequired  bool   `json:"validation_required"`   // Default true
	AutoSubmit          bool   `json:"auto_submit"`           // Default false
	CritiqueEnabled     bool   `json:"critique_enabled"`      // Default true
	ScanProfile         string `json:"scan_profile"`          // Scanner profile
	CrawlDepth          int    `json:"crawl_depth"`           // Default 3
	MaxCrawlPages       int    `json:"max_crawl_pages"`       // Default 200
	RateLimit           int    `json:"rate_limit"`            // Requests/sec, 0=1/sec default
	PhantomPath         string `json:"phantom_path"`          // Path to phantom binary
	NucleiEnabled       bool   `json:"nuclei_enabled"`        // Run Nuclei CVE templates
	NucleiSeverity      string `json:"nuclei_severity"`       // "critical,high" (default)
	SubdomainEnum       bool   `json:"subdomain_enum"`        // Enable subdomain enumeration in recon
	DuplicateCheck      bool   `json:"duplicate_check"`       // Check for duplicates before submitting
	ProxyURL            string `json:"proxy_url"`             // Optional proxy for all offensive traffic

	// Multi-model role assignments — each role can use a different provider+model.
	// The critique agent MUST use a different model than the orchestrator (Carlini insight:
	// same model for critique creates correlated errors).
	Roles ModelRoles `json:"roles"`
}

// ModelRoles maps each agent role to a specific provider + model.
// This enables using specialized models for each task:
//   - Orchestrator: strong reasoning for planning attacks (qwen3.5:35b)
//   - Coder: payload/exploit generation (qwen3-coder:30b)
//   - Oracle: fast validation decisions (qwen3.5:9b)
//   - Security: domain-specific vulnerability reasoning (fine-tuned or qwen3:14b)
//   - Critique: independent reproduction — MUST differ from orchestrator
type ModelRoles struct {
	Orchestrator RoleConfig `json:"orchestrator"` // Plans attacks, generates hypotheses
	Coder        RoleConfig `json:"coder"`        // Writes payloads, generates exploits
	Oracle       RoleConfig `json:"oracle"`        // Fast validation decisions, structured output
	Security     RoleConfig `json:"security"`      // Vulnerability analysis, exploit reasoning
	Critique     RoleConfig `json:"critique"`       // Independent reproduction (different model!)
}

// RoleConfig specifies which provider and model to use for a role.
type RoleConfig struct {
	Provider string `json:"provider"` // "ollama", "anthropic", "openai"
	Model    string `json:"model"`    // Model name/ID
}

// DefaultConfig returns sensible defaults optimized for local Ollama on RTX 4090.
func DefaultConfig() Config {
	return Config{
		MaxExplorationSteps: 30,
		ValidationRequired:  true,
		AutoSubmit:          false,
		CritiqueEnabled:     true,
		ScanProfile:         "deep",
		CrawlDepth:          3,
		MaxCrawlPages:       200,
		RateLimit:           1,
		NucleiEnabled:       true,
		NucleiSeverity:      "critical,high",
		SubdomainEnum:       true,
		DuplicateCheck:      true,
		Roles: DefaultModelRoles(),
	}
}

// DefaultModelRoles returns role assignments optimized for local Ollama (RTX 4090).
// Uses different models for orchestrator vs critique (Carlini requirement).
func DefaultModelRoles() ModelRoles {
	return ModelRoles{
		Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
		Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
		Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
		Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
		Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
	}
}

// RoleProvider returns the provider name for a given role, with fallback.
func (c *Config) RoleProvider(role string) string {
	switch role {
	case "orchestrator":
		if c.Roles.Orchestrator.Provider != "" { return c.Roles.Orchestrator.Provider }
	case "coder":
		if c.Roles.Coder.Provider != "" { return c.Roles.Coder.Provider }
	case "oracle":
		if c.Roles.Oracle.Provider != "" { return c.Roles.Oracle.Provider }
	case "security":
		if c.Roles.Security.Provider != "" { return c.Roles.Security.Provider }
	case "critique":
		if c.Roles.Critique.Provider != "" { return c.Roles.Critique.Provider }
	}
	return "ollama"
}

// RoleModel returns the model name for a given role, with fallback.
func (c *Config) RoleModel(role string) string {
	switch role {
	case "orchestrator":
		if c.Roles.Orchestrator.Model != "" { return c.Roles.Orchestrator.Model }
	case "coder":
		if c.Roles.Coder.Model != "" { return c.Roles.Coder.Model }
	case "oracle":
		if c.Roles.Oracle.Model != "" { return c.Roles.Oracle.Model }
	case "security":
		if c.Roles.Security.Model != "" { return c.Roles.Security.Model }
	case "critique":
		if c.Roles.Critique.Model != "" { return c.Roles.Critique.Model }
	}
	return "qwen3.5:9b"
}

// HuntStatus tracks the current state of a bounty hunt.
type HuntStatus string

const (
	StatusIdle       HuntStatus = "idle"
	StatusRecon      HuntStatus = "recon"
	StatusHypothesis HuntStatus = "hypothesis"
	StatusExplore    HuntStatus = "explore"
	StatusScan       HuntStatus = "scan"
	StatusValidate   HuntStatus = "validate"
	StatusCritique   HuntStatus = "critique"
	StatusReport     HuntStatus = "report"
	StatusDone       HuntStatus = "done"
	StatusError      HuntStatus = "error"
	StatusStopped    HuntStatus = "stopped"
)

// HuntResult contains the full results of an autonomous bounty hunt.
type HuntResult struct {
	Target             targets.Target                `json:"target"`
	CrawledURLs        []string                      `json:"crawled_urls"`
	Endpoints          []string                      `json:"endpoints"`
	RawFindings        []scanner.Finding             `json:"raw_findings"`
	ValidatedFindings  []ValidatedFinding            `json:"validated_findings"`
	CritiquedFindings  []CritiquedFinding            `json:"critiqued_findings"`
	Reports            []bounty.Report               `json:"reports"`
	Submissions        []bounty.SubmissionResult     `json:"submissions,omitempty"`
	Duration           time.Duration                 `json:"duration"`
	Status             HuntStatus                    `json:"status"`
	Error              string                        `json:"error,omitempty"`
	Steps              []HuntStep                    `json:"steps"`
}

// ValidatedFinding pairs a finding with its validation result.
type ValidatedFinding struct {
	Finding    scanner.Finding            `json:"finding"`
	Validation validator.ValidationResult `json:"validation"`
}

// CritiquedFinding pairs a validated finding with critique results.
type CritiquedFinding struct {
	Finding    scanner.Finding            `json:"finding"`
	Validation validator.ValidationResult `json:"validation"`
	Critique   CritiqueResult             `json:"critique"`
}

// HuntStep logs a phase of the hunt for UI streaming.
type HuntStep struct {
	Phase     HuntStatus `json:"phase"`
	Message   string     `json:"message"`
	Timestamp time.Time  `json:"timestamp"`
	Data      string     `json:"data,omitempty"` // JSON payload for UI
}

// StepCallback is called for each phase transition during a hunt.
type StepCallback func(step HuntStep)

// New creates a bounty agent with all dependencies.
func New(
	aiRegistry *ai.Registry,
	scan *scanner.Scanner,
	vals *validator.Registry,
	platforms *bounty.Registry,
	tgts *targets.TargetStore,
	oob *interactsh.Client,
	toolDeps ai.ToolDeps,
	cfg Config,
) *BountyAgent {
	if cfg.ProxyURL != "" && scan != nil {
		scan.SetProxy(cfg.ProxyURL)
	}

	return &BountyAgent{
		aiRegistry: aiRegistry,
		scanner:    scan,
		validators: vals,
		platforms:  platforms,
		targets:    tgts,
		interactsh: oob,
		toolDeps:   toolDeps,
		config:     cfg,
		status:     StatusIdle,
	}
}

// Status returns the current hunt status.
func (a *BountyAgent) Status() HuntStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

// Stop cancels a running hunt.
func (a *BountyAgent) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
	a.status = StatusStopped
}

// Hunt runs the full autonomous bounty hunting loop against a target.
func (a *BountyAgent) Hunt(ctx context.Context, target targets.Target, onStep StepCallback) (*HuntResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	a.mu.Lock()
	a.cancel = cancel
	a.status = StatusRecon
	a.mu.Unlock()
	defer cancel()

	start := time.Now()
	result := &HuntResult{Target: target}
	emit := func(phase HuntStatus, msg string) {
		a.mu.Lock()
		a.status = phase
		a.mu.Unlock()
		step := HuntStep{Phase: phase, Message: msg, Timestamp: time.Now()}
		result.Steps = append(result.Steps, step)
		if onStep != nil {
			onStep(step)
		}
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 1: RECON — Crawl target, discover endpoints
	// ═══════════════════════════════════════════════════════════
	emit(StatusRecon, fmt.Sprintf("Starting recon on %s (%d seed URLs)", target.Name, len(target.URLs)))

	var allURLs []string
	inScopeSeeds := make([]string, 0)
	for _, seedURL := range target.URLs {
		if !target.Scope.IsInScope(seedURL) {
			emit(StatusRecon, fmt.Sprintf("Skipping out-of-scope seed: %s", seedURL))
			continue
		}
		inScopeSeeds = append(inScopeSeeds, seedURL)
	}
	if len(inScopeSeeds) > 0 {
		crawlCfg := crawler.CrawlConfig{
			Seeds:       inScopeSeeds,
			MaxDepth:    a.config.CrawlDepth,
			MaxPages:    a.config.MaxCrawlPages,
			Concurrency: 5,
			Timeout:     10 * time.Second,
		}
		c := crawler.New(crawlCfg)
		graph, crawlErr := c.Start(ctx)
		if crawlErr == nil && graph != nil {
			for url := range graph.Nodes {
				if target.Scope.IsInScope(url) {
					allURLs = append(allURLs, url)
				}
			}
		}
	}
	// PHASE 1.5: SUBDOMAIN ENUMERATION
	if a.config.SubdomainEnum && len(target.URLs) > 0 {
		baseDomain := ExtractBaseDomain(target.URLs[0])
		if baseDomain != "" {
			emit(StatusRecon, fmt.Sprintf("Enumerating subdomains for %s...", baseDomain))
			reconCfg := recon.Config{
				Domain:        baseDomain,
				SubdomainEnum: true,
				TechDetect:    false,
				Concurrency:   10,
				Timeout:       30 * time.Second,
				OnSubdomainFound: func(sub string) {
					// We pass the raw subdomain as Data so the UI can process it
					step := HuntStep{
						Phase:     StatusRecon,
						Message:   fmt.Sprintf("Discovered subdomain: %s", sub),
						Timestamp: time.Now(),
						Data:      sub,
					}
					result.Steps = append(result.Steps, step)
					if onStep != nil {
						onStep(step)
					}
				},
			}
			reconResult, reconErr := recon.Run(ctx, reconCfg)
			if reconErr == nil && reconResult != nil {
				for _, sub := range reconResult.Subdomains {
					subURL := "https://" + sub
					if target.Scope.IsInScope(subURL) && !contains(allURLs, subURL) {
						allURLs = append(allURLs, subURL)
					}
				}
				for _, host := range reconResult.LiveHosts {
					if target.Scope.IsInScope(host.URL) && !contains(allURLs, host.URL) {
						allURLs = append(allURLs, host.URL)
					}
				}
				emit(StatusRecon, fmt.Sprintf("Subdomain enum: %d subdomains, %d live hosts",
					len(reconResult.Subdomains), len(reconResult.LiveHosts)))
			}
		}
	}

	result.CrawledURLs = allURLs
	emit(StatusRecon, fmt.Sprintf("Recon complete: %d in-scope URLs discovered", len(allURLs)))

	if len(allURLs) == 0 {
		result.Status = StatusDone
		result.Duration = time.Since(start)
		emit(StatusDone, "No in-scope URLs found — hunt complete")
		return result, nil
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 2: HYPOTHESIS — LLM generates attack hypotheses
	// ═══════════════════════════════════════════════════════════
	emit(StatusHypothesis, "Generating attack hypotheses from discovered endpoints...")

	endpointSummary := summarizeEndpoints(allURLs, 50)
	result.Endpoints = endpointSummary

	// If AI registry is available, use the orchestrator model to generate hypotheses
	var aiHypotheses string
	if a.aiRegistry != nil {
		provider := a.aiRegistry.Get(a.config.RoleProvider("orchestrator"))
		if provider != nil {
			emit(StatusHypothesis, fmt.Sprintf("Invoking AI orchestrator (%s/%s) for hypothesis generation...",
				a.config.RoleProvider("orchestrator"), a.config.RoleModel("orchestrator")))

			endpointJSON, _ := json.Marshal(map[string]interface{}{
				"target":    target.Name,
				"urls":      endpointSummary,
				"url_count": len(allURLs),
				"scope":     target.Scope.InScope,
				"rules":     target.Scope.Rules,
			})

			// Create a focused AI agent for hypothesis generation
			hypothesisPrompt := string(endpointJSON)
			tools := ai.BuildTools(a.toolDeps)
			agent := ai.NewAgent(a.aiRegistry, tools, 5) // 5 steps for hypothesis

			hypothesisResult := agent.Investigate(ctx, hypothesisPrompt,
				a.config.RoleProvider("orchestrator"),
				a.config.RoleModel("orchestrator"),
				func(step ai.InvestigationStep) {
					emit(StatusHypothesis, fmt.Sprintf("[AI] Step %d: %s", step.StepNum, step.Action))
				},
				func(chunk ai.StreamChunk) {}, // no-op thinking callback
			)

			if hypothesisResult.Summary != "" {
				aiHypotheses = hypothesisResult.Summary
				emit(StatusHypothesis, "AI hypothesis generation complete: "+aiHypotheses[:min(200, len(aiHypotheses))])
			}
		} else {
			emit(StatusHypothesis, "AI provider not available — proceeding with scanner-only mode")
		}
	} else {
		emit(StatusHypothesis, "No AI registry — proceeding with scanner-only mode")
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 3: EXPLORE — AI-driven probing (if available)
	// ═══════════════════════════════════════════════════════════
	var aiFindings []scanner.Finding

	if a.aiRegistry != nil && aiHypotheses != "" {
		emit(StatusExplore, "AI coder generating targeted payloads based on hypotheses...")

		coderProvider := a.aiRegistry.Get(a.config.RoleProvider("coder"))
		if coderProvider != nil {
			explorationPrompt, _ := json.Marshal(map[string]interface{}{
				"target":      target.Name,
				"hypotheses":  aiHypotheses,
				"endpoints":   endpointSummary[:min(10, len(endpointSummary))],
				"rules":       target.Scope.Rules,
				"instruction": "Generate and test specific security payloads for the top hypotheses. Use send_request and try_payloads tools. ADHERE STRICTLY TO THE PROVIDED RULES AND SCOPE.",
			})

			tools := ai.BuildTools(a.toolDeps)
			coderAgent := ai.NewAgent(a.aiRegistry, tools, a.config.MaxExplorationSteps)

			exploreResult := coderAgent.Investigate(ctx, string(explorationPrompt),
				a.config.RoleProvider("coder"),
				a.config.RoleModel("coder"),
				func(step ai.InvestigationStep) {
					emit(StatusExplore, fmt.Sprintf("[AI Coder] Step %d: %s", step.StepNum, step.Action))
				},
				func(chunk ai.StreamChunk) {},
			)

			emit(StatusExplore, fmt.Sprintf("AI exploration complete: %d steps, summary: %s",
				len(exploreResult.Steps), truncate(exploreResult.Summary, 200)))

			// Immediate validation of AI-discovered findings
			if len(aiFindings) > 0 {
				emit(StatusValidate, fmt.Sprintf("Validating %d AI-discovered findings...", len(aiFindings)))
				for _, f := range aiFindings {
					valRes := a.validators.ValidateFirst(ctx, f)
					if valRes != nil && valRes.Validated {
						result.ValidatedFindings = append(result.ValidatedFindings, ValidatedFinding{
							Finding:    f,
							Validation: *valRes,
						})
						emit(StatusValidate, fmt.Sprintf("VALIDATED (AI): %s at %s", f.CheckName, f.URL))
					}
				}
			}
		}
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 4: SCAN — Active scanner on all endpoints
	// ═══════════════════════════════════════════════════════════
	emit(StatusScan, fmt.Sprintf("Scanning %d endpoints with profile %q...", len(allURLs), a.config.ScanProfile))

	var allFindings []scanner.Finding
	allFindings = append(allFindings, aiFindings...) // Include AI-discovered findings

	// Skip broad scan on URLs already exploited/validated by AI
	validatedURLs := make(map[string]bool)
	for _, vf := range result.ValidatedFindings {
		validatedURLs[vf.Finding.URL] = true
	}

	scanLimit := 50
	if len(allURLs) < scanLimit {
		scanLimit = len(allURLs)
	}

	for i, targetURL := range allURLs[:scanLimit] {
		if validatedURLs[targetURL] {
			emit(StatusScan, fmt.Sprintf("[%d/%d] Skipping %s (already validated by AI)", i+1, scanLimit, targetURL))
			continue
		}
		select {
		case <-ctx.Done():
			result.Status = StatusStopped
			result.Duration = time.Since(start)
			return result, ctx.Err()
		default:
		}

		emit(StatusScan, fmt.Sprintf("[%d/%d] Scanning %s...", i+1, scanLimit, targetURL))
		findings, err := a.scanner.ScanWithProfile(targetURL, a.config.ScanProfile)
		if err != nil {
			continue
		}
		allFindings = append(allFindings, findings...)
	}
	// PHASE 4.5: NUCLEI CVE SCANNING
	nucleiCount := 0
	if a.config.NucleiEnabled {
		nucleiBridge := toolbridge.NewNucleiBridge()
		if nucleiBridge.IsInstalled() {
			emit(StatusScan, "Running Nuclei CVE templates (critical+high)...")
			if a.config.NucleiSeverity != "" {
				nucleiBridge.Severity = a.config.NucleiSeverity
			}
			nucLimit := 10
			if len(allURLs) < nucLimit {
				nucLimit = len(allURLs)
			}
			for _, targetURL := range allURLs[:nucLimit] {
				nucFindings := nucleiBridge.Run(ctx, targetURL, nil)
				allFindings = append(allFindings, nucFindings...)
				nucleiCount += len(nucFindings)
			}
			emit(StatusScan, fmt.Sprintf("Nuclei: %d CVE findings", nucleiCount))
		} else {
			emit(StatusScan, "Nuclei not installed — skipping CVE scan (install: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)")
		}
	}

	result.RawFindings = allFindings
	emit(StatusScan, fmt.Sprintf("Scan complete: %d raw findings (%d AI, %d scanner, %d Nuclei)",
		len(allFindings), len(aiFindings), len(allFindings)-len(aiFindings)-nucleiCount, nucleiCount))

	if len(allFindings) == 0 {
		result.Status = StatusDone
		result.Duration = time.Since(start)
		emit(StatusDone, "No findings from scanning — hunt complete")
		return result, nil
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 5: VALIDATE — Deterministic proof for every finding
	// ═══════════════════════════════════════════════════════════
	// Only validate findings that haven't been validated yet
	newFindings := make([]scanner.Finding, 0)
	for _, f := range allFindings {
		isNew := true
		for _, vf := range result.ValidatedFindings {
			if f.URL == vf.Finding.URL && f.CheckName == vf.Finding.CheckName {
				isNew = false
				break
			}
		}
		if isNew {
			newFindings = append(newFindings, f)
		}
	}

	if len(newFindings) > 0 {
		emit(StatusValidate, fmt.Sprintf("Validating %d active scan findings...", len(newFindings)))
		for _, f := range newFindings {
			select {
			case <-ctx.Done():
				result.Status = StatusStopped
				result.Duration = time.Since(start)
				return result, ctx.Err()
			default:
			}

			validationResult := a.validators.ValidateFirst(ctx, f)
			if validationResult != nil && validationResult.Validated {
				result.ValidatedFindings = append(result.ValidatedFindings, ValidatedFinding{
					Finding:    f,
					Validation: *validationResult,
				})
				emit(StatusValidate, fmt.Sprintf("VALIDATED: %s at %s (confidence: %.0f%%)",
					f.CheckName, f.URL, validationResult.Confidence*100))
			}
		}
	}
	emit(StatusValidate, fmt.Sprintf("Validation complete: %d/%d findings confirmed",
		len(result.ValidatedFindings), len(allFindings)))

	if len(result.ValidatedFindings) == 0 && a.config.ValidationRequired {
		result.Status = StatusDone
		result.Duration = time.Since(start)
		emit(StatusDone, "No findings passed deterministic validation — hunt complete (zero false positives)")
		return result, nil
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 6: CRITIQUE — Independent AI reproduction
	// ═══════════════════════════════════════════════════════════
	if a.config.CritiqueEnabled {
		emit(StatusCritique, fmt.Sprintf("Running independent critique on %d validated findings...",
			len(result.ValidatedFindings)))

		for _, vf := range result.ValidatedFindings {
			select {
			case <-ctx.Done():
				result.Status = StatusStopped
				result.Duration = time.Since(start)
				return result, ctx.Err()
			default:
			}

			critique := a.critiqueFinding(ctx, vf.Finding)
			result.CritiquedFindings = append(result.CritiquedFindings, CritiquedFinding{
				Finding:    vf.Finding,
				Validation: vf.Validation,
				Critique:   critique,
			})

			if critique.Reproduced {
				emit(StatusCritique, fmt.Sprintf("CRITIQUE PASSED: %s independently reproduced",
					vf.Finding.CheckName))
			} else {
				emit(StatusCritique, fmt.Sprintf("CRITIQUE FAILED: %s could not be independently reproduced — dropping",
					vf.Finding.CheckName))
			}
		}
	} else {
		// No critique — all validated findings pass through
		for _, vf := range result.ValidatedFindings {
			result.CritiquedFindings = append(result.CritiquedFindings, CritiquedFinding{
				Finding:    vf.Finding,
				Validation: vf.Validation,
				Critique:   CritiqueResult{Reproduced: true, Notes: "critique disabled"},
			})
		}
	}

	// Filter to only findings that passed both validation AND critique
	var confirmedFindings []CritiquedFinding
	for _, cf := range result.CritiquedFindings {
		if cf.Critique.Reproduced {
			confirmedFindings = append(confirmedFindings, cf)
		}
	}

	emit(StatusCritique, fmt.Sprintf("Critique complete: %d/%d findings survived",
		len(confirmedFindings), len(result.ValidatedFindings)))

	// ═══════════════════════════════════════════════════════════
	// PHASE 7: REPORT — Generate platform-formatted reports
	// ═══════════════════════════════════════════════════════════
	emit(StatusReport, fmt.Sprintf("Generating %d reports...", len(confirmedFindings)))

	platformName := target.Platform.Platform
	if platformName == "" {
		platformName = "generic"
	}

	for _, cf := range confirmedFindings {
		report := generateReport(target, cf)
		result.Reports = append(result.Reports, report)

		// Generate platform-specific formatted output
		formatted := bounty.FormatReport(&report, platformName)
		if formatted != "" {
			emit(StatusReport, fmt.Sprintf("Report formatted for %s: %s", platformName, truncate(report.Title, 80)))
		}
	}

	// ═══════════════════════════════════════════════════════════
	// PHASE 8: DUPLICATE CHECK + SUBMIT
	// ═══════════════════════════════════════════════════════════
	if a.config.AutoSubmit && a.platforms != nil {
		platform, err := a.platforms.Default()
		if err == nil {
			for i := range result.Reports {
				// Check for duplicates before submitting
				if a.config.DuplicateCheck {
					dupCheck, dupErr := bounty.CheckDuplicate(ctx, platform, &result.Reports[i])
					if dupErr == nil && dupCheck.IsDuplicate {
						emit(StatusReport, fmt.Sprintf("DUPLICATE DETECTED: %s (confidence: %.0f%%) — skipping submission",
							result.Reports[i].Title, dupCheck.Confidence*100))
						if dupCheck.Reason != "" {
							emit(StatusReport, fmt.Sprintf("  Reason: %s", dupCheck.Reason))
						}
						continue
					}
					if dupErr == nil && len(dupCheck.SimilarReports) > 0 {
						emit(StatusReport, fmt.Sprintf("WARNING: %d similar reports found for %s — review before submitting",
							len(dupCheck.SimilarReports), result.Reports[i].Title))
					}
				}

				sub, submitErr := platform.SubmitReport(ctx, &result.Reports[i])
				if submitErr != nil {
					emit(StatusReport, fmt.Sprintf("Submit error: %v", submitErr))
					continue
				}
				result.Submissions = append(result.Submissions, *sub)
				emit(StatusReport, fmt.Sprintf("Submitted: %s → %s", result.Reports[i].Title, sub.URL))
			}
		}
	} else if len(result.Reports) > 0 {
		emit(StatusReport, fmt.Sprintf("%d reports ready for human review (formatted for %s)", len(result.Reports), platformName))
	}

	result.Status = StatusDone
	result.Duration = time.Since(start)
	emit(StatusDone, fmt.Sprintf("Hunt complete in %s: %d raw → %d validated → %d confirmed → %d reports",
		result.Duration.Round(time.Second), len(allFindings),
		len(result.ValidatedFindings), len(confirmedFindings), len(result.Reports)))

	return result, nil
}

// generateReport creates a bounty report from a confirmed finding.
func generateReport(target targets.Target, cf CritiquedFinding) bounty.Report {
	f := cf.Finding

	steps := f.ExploitSteps
	if len(steps) == 0 && f.PoC != "" {
		steps = []string{f.PoC}
	}

	return bounty.Report{
		ProgramID:        target.Platform.ProgramID,
		Title:            fmt.Sprintf("%s — %s", f.CheckName, f.URL),
		Severity:         string(f.Severity),
		VulnType:         f.CheckName,
		Description:      f.Description,
		StepsToReproduce: steps,
		Impact:           fmt.Sprintf("Severity: %s (CVSS: %.1f). %s", f.Severity, f.CVSS, f.Remediation),
		PoC:              f.PoC,
		ValidatorProof:   &cf.Validation,
	}
}

// summarizeEndpoints extracts the most interesting URLs for hypothesis generation.
func summarizeEndpoints(urls []string, limit int) []string {
	// Prioritize URLs with query parameters, API paths, auth endpoints
	interesting := make([]string, 0, limit)
	var rest []string

	for _, u := range urls {
		lower := strings.ToLower(u)
		if strings.Contains(u, "?") || strings.Contains(lower, "/api/") ||
			strings.Contains(lower, "/auth") || strings.Contains(lower, "/login") ||
			strings.Contains(lower, "/admin") || strings.Contains(lower, "/graphql") {
			interesting = append(interesting, u)
		} else {
			rest = append(rest, u)
		}
	}

	// Fill remaining slots with other URLs
	for _, u := range rest {
		if len(interesting) >= limit {
			break
		}
		interesting = append(interesting, u)
	}

	if len(interesting) > limit {
		interesting = interesting[:limit]
	}
	return interesting
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// findingToJSON helper for AI prompt
func findingToJSON(f scanner.Finding) string {
	data, _ := json.MarshalIndent(f, "", "  ")
	return string(data)
}
