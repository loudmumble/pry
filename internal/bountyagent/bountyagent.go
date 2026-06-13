// Package bountyagent implements the XBOW+Carlini hybrid autonomous bounty
// hunting loop: recon → hypothesis → explore → scan → validate → critique →
// report → submit. Zero false positives via deterministic validation.
package bountyagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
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
	knowledge  *KnowledgeBase

	providers *ProviderEndpointsConfig

	mu     sync.Mutex
	status HuntStatus
	cancel context.CancelFunc
}

// Config controls agent behavior.
type Config struct {
	MaxExplorationSteps int      `json:"max_exploration_steps"`
	ValidationRequired  bool     `json:"validation_required"`
	AutoSubmit          bool     `json:"auto_submit"`
	CritiqueEnabled     bool     `json:"critique_enabled"`
	ScanProfile         string   `json:"scan_profile"`
	CrawlDepth          int      `json:"crawl_depth"`
	MaxCrawlPages       int      `json:"max_crawl_pages"`
	RateLimit           int      `json:"rate_limit"`
	PhantomPath         string   `json:"phantom_path"`
	NucleiEnabled       bool     `json:"nuclei_enabled"`
	NucleiSeverity      string   `json:"nuclei_severity"`
	SubdomainEnum       bool     `json:"subdomain_enum"`
	DuplicateCheck      bool     `json:"duplicate_check"`
	ProxyURL            string   `json:"proxy_url"`

	ScanLimit           int  `json:"scan_limit"`
	NucleiLimit         int  `json:"nuclei_limit"`
	AuthLimit           int  `json:"auth_limit"`
	MaxStepsPerURL      int  `json:"max_steps_per_url"`
	JSDiscoveryEnabled  bool `json:"js_discovery_enabled"`
	ParamDiscovery      bool `json:"param_discovery"`
	CheckpointEnabled   bool `json:"checkpoint_enabled"`
	ParallelAgents      int  `json:"parallel_agents"`

	TieredModels        bool     `json:"tiered_models"`
	HuntTimeoutMinutes  int      `json:"hunt_timeout_minutes"`
	MinSeverity         string   `json:"min_severity"`
	ExcludeChecks       []string `json:"exclude_checks,omitempty"`
	ExcludeURLPatterns  []string `json:"exclude_url_patterns,omitempty"`
	WebhookURL          string   `json:"webhook_url,omitempty"`
	ProviderTimeout     int      `json:"provider_timeout"`
	ExternalToolRateLimit int    `json:"external_tool_rate_limit"`

	Roles ModelRoles `json:"roles"`
}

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
		ScanLimit:           100,
		NucleiLimit:         25,
		AuthLimit:           50,
		MaxStepsPerURL:      5,
		JSDiscoveryEnabled:  true,
		ParamDiscovery:      true,
		CheckpointEnabled:   true,
		ParallelAgents:      1,
		TieredModels:        false,
		HuntTimeoutMinutes:  180,
		MinSeverity:         "",
		ExcludeChecks:       nil,
		ExcludeURLPatterns:  nil,
		WebhookURL:          "",
		ProviderTimeout:     0,
		ExternalToolRateLimit: 3,
		Roles:               DefaultModelRoles(),
	}
}

func (c *Config) RoleProvider(role string) string {
	switch role {
	case "orchestrator":
		if c.Roles.Orchestrator.Provider != "" {
			return c.Roles.Orchestrator.Provider
		}
	case "coder":
		if c.Roles.Coder.Provider != "" {
			return c.Roles.Coder.Provider
		}
	case "oracle":
		if c.Roles.Oracle.Provider != "" {
			return c.Roles.Oracle.Provider
		}
	case "security":
		if c.Roles.Security.Provider != "" {
			return c.Roles.Security.Provider
		}
	case "critique":
		if c.Roles.Critique.Provider != "" {
			return c.Roles.Critique.Provider
		}
	}
	return "ollama"
}

func (c *Config) RoleModel(role string) string {
	switch role {
	case "orchestrator":
		if c.Roles.Orchestrator.Model != "" {
			return c.Roles.Orchestrator.Model
		}
	case "coder":
		if c.Roles.Coder.Model != "" {
			return c.Roles.Coder.Model
		}
	case "oracle":
		if c.Roles.Oracle.Model != "" {
			return c.Roles.Oracle.Model
		}
	case "security":
		if c.Roles.Security.Model != "" {
			return c.Roles.Security.Model
		}
	case "critique":
		if c.Roles.Critique.Model != "" {
			return c.Roles.Critique.Model
		}
	}
	return "qwen3.5:9b"
}

type HuntStatus string

const (
	StatusIdle             HuntStatus = "idle"
	StatusRecon            HuntStatus = "recon"
	StatusHypothesis       HuntStatus = "hypothesis"
	StatusExplore          HuntStatus = "explore"
	StatusScan             HuntStatus = "scan"
	StatusAuthDifferential HuntStatus = "auth_differential"
	StatusValidate         HuntStatus = "validate"
	StatusChainCompose     HuntStatus = "chain_compose"
	StatusCritique         HuntStatus = "critique"
	StatusReport           HuntStatus = "report"
	StatusDone             HuntStatus = "done"
	StatusError            HuntStatus = "error"
	StatusStopped          HuntStatus = "stopped"
)

type HuntResult struct {
	Target             targets.Target            `json:"target"`
	CrawledURLs        []string                  `json:"crawled_urls"`
	Endpoints          []string                  `json:"endpoints"`
	RawFindings        []scanner.Finding         `json:"raw_findings"`
	ValidatedFindings  []ValidatedFinding        `json:"validated_findings"`
	ChainedFindings    []ChainedFinding          `json:"chained_findings,omitempty"`
	CritiquedFindings  []CritiquedFinding        `json:"critiqued_findings"`
	Reports            []bounty.Report           `json:"reports"`
	Submissions        []bounty.SubmissionResult `json:"submissions,omitempty"`
	Duration           time.Duration             `json:"duration"`
	Status             HuntStatus                `json:"status"`
	Error              string                    `json:"error,omitempty"`
	Steps              []HuntStep                `json:"steps"`
	Metadata           map[string]string         `json:"metadata,omitempty"`
}

type ValidatedFinding struct {
	Finding    scanner.Finding            `json:"finding"`
	Validation validator.ValidationResult `json:"validation"`
}

type CritiquedFinding struct {
	Finding    scanner.Finding            `json:"finding"`
	Validation validator.ValidationResult `json:"validation"`
	Critique   CritiqueResult             `json:"critique"`
	POC        *ai.POCReport              `json:"poc,omitempty"`
}

type HuntStep struct {
	Phase     HuntStatus `json:"phase"`
	Message   string     `json:"message"`
	Timestamp time.Time  `json:"timestamp"`
	Data      string     `json:"data,omitempty"`
}

type StepCallback func(step HuntStep)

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

	kb, err := OpenKnowledgeBase("")
	if err != nil {
		kb = nil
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
		providers:  LoadProviderEndpoints(),
		knowledge:  kb,
		status:     StatusIdle,
	}
}

type ProviderStatus struct {
	Name    string `json:"name"`
	BaseURL string `json:"base_url"`
	Online  bool   `json:"online"`
	Error   string `json:"error,omitempty"`
}

func (a *BountyAgent) CheckProviders() []ProviderStatus {
	if a.providers == nil {
		return nil
	}
	var results []ProviderStatus
	for name, ep := range a.providers.Endpoints {
		if !ep.Enabled {
			continue
		}
		ps := ProviderStatus{
			Name:    name,
			BaseURL: ep.BaseURL,
			Online:  false,
		}
		if err := probeProvider(ep.BaseURL, ep.Type); err != nil {
			ps.Error = err.Error()
		} else {
			ps.Online = true
		}
		results = append(results, ps)
	}
	return results
}

func probeProvider(baseURL string, providerType ProviderType) error {
	client := &http.Client{Timeout: 5 * time.Second}
	var endpoint string
	switch providerType {
	case ProviderOllama:
		endpoint = baseURL + "/api/tags"
	case ProviderLlamaCpp:
		endpoint = baseURL + "/v1/models"
	default:
		return fmt.Errorf("unknown provider type: %s", providerType)
	}
	req, err := http.NewRequest("GET", endpoint, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("unreachable: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (a *BountyAgent) ResolveProviderForRole(role string) (string, string) {
	roles := a.config.Roles
	var rc RoleConfig
	switch role {
	case "orchestrator":
		rc = roles.Orchestrator
	case "coder":
		rc = roles.Coder
	case "oracle":
		rc = roles.Oracle
	case "security":
		rc = roles.Security
	case "critique":
		rc = roles.Critique
	default:
		return role, ""
	}

	baseURL, _ := ResolveRoleProviderURL(rc, a.providers.Endpoints)
	return rc.Provider, baseURL
}

type HuntNotification struct {
	Event       string `json:"event"`
	TargetID    string `json:"target_id"`
	TargetName  string `json:"target_name"`
	Status      string `json:"status"`
	Duration    string `json:"duration"`
	URLsCrawled int    `json:"urls_crawled"`
	Findings    int    `json:"findings"`
	Validated   int    `json:"validated"`
	Confirmed   int    `json:"confirmed"`
	Reports     int    `json:"reports"`
	Submitted   int    `json:"submitted"`
	Error       string `json:"error,omitempty"`
}

func (a *BountyAgent) sendWebhookNotification(result *HuntResult) {
	if a.config.WebhookURL == "" || result == nil {
		return
	}

	notification := HuntNotification{
		Event:       "hunt.complete",
		TargetID:    result.Target.ID,
		TargetName:  result.Target.Name,
		Status:      string(result.Status),
		Duration:    result.Duration.Round(time.Second).String(),
		URLsCrawled: len(result.CrawledURLs),
		Findings:    len(result.RawFindings),
		Validated:   len(result.ValidatedFindings),
		Confirmed:   len(result.CritiquedFindings),
		Reports:     len(result.Reports),
		Submitted:   len(result.Submissions),
	}
	if result.Error != "" {
		notification.Error = result.Error
	}

	payload, err := json.Marshal(notification)
	if err != nil {
		return
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(a.config.WebhookURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return
	}
	resp.Body.Close()
}

func (a *BountyAgent) huntContext(parent context.Context) (context.Context, context.CancelFunc) {
	if a.config.HuntTimeoutMinutes > 0 {
		return context.WithTimeout(parent, time.Duration(a.config.HuntTimeoutMinutes)*time.Minute)
	}
	return context.WithCancel(parent)
}

func (a *BountyAgent) Status() HuntStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

func (a *BountyAgent) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
	a.status = StatusStopped
}

func (a *BountyAgent) Hunt(ctx context.Context, target targets.Target, onStep StepCallback) (*HuntResult, error) {
	ctx, cancel := a.huntContext(ctx)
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

	rateLimiter := newRateLimiter(a.config.RateLimit)

	if a.config.HuntTimeoutMinutes > 0 {
		emit(StatusRecon, fmt.Sprintf("Hunt timeout: %d minutes", a.config.HuntTimeoutMinutes))
	}
	if a.config.TieredModels {
		providerStatus := a.CheckProviders()
		onlineCount := 0
		for _, ps := range providerStatus {
			if ps.Online {
				onlineCount++
				emit(StatusRecon, fmt.Sprintf("Provider %s online: %s", ps.Name, ps.BaseURL))
			} else {
				emit(StatusRecon, fmt.Sprintf("Provider %s OFFLINE: %s — %s", ps.Name, ps.BaseURL, ps.Error))
			}
		}
		if onlineCount < 2 {
			emit(StatusRecon, "WARNING: Tiered models enabled but fewer than 2 providers online. Falling back to single provider.")
		}
	}

	// Check for checkpoint to resume from
	if a.config.CheckpointEnabled {
		if checkpoint := a.loadCheckpoint(target.ID); checkpoint != nil {
			if checkpoint.canResume() {
				emit(StatusRecon, fmt.Sprintf("Resuming hunt from checkpoint (phase: %s, %d URLs discovered)",
					checkpoint.LastPhase, len(checkpoint.CrawledURLs)))
				return a.resumeFromCheckpoint(ctx, checkpoint, target, result, emit, rateLimiter, start)
			}
		}
	}

	// PHASE 1: RECON
	emit(StatusRecon, fmt.Sprintf("Starting recon on %s (%d seed URLs)", target.Name, len(target.URLs)))

	var allURLs []string
	var techStack map[string]string

	if target.DockerImage != "" {
		emit(StatusRecon, fmt.Sprintf("Docker target detected: %s — planting canaries...", target.DockerImage))
		dockerMgr := targets.NewDockerManager()
		if dockerMgr.IsAvailable() {
			rt, dockerErr := dockerMgr.StartTarget(ctx, target.DockerImage)
			if dockerErr != nil {
				emit(StatusRecon, fmt.Sprintf("Docker start error: %v (continuing without canary)", dockerErr))
			} else {
				canaryUUID, plantErr := dockerMgr.PlantCanary(rt.ID, "/flag.txt")
				if plantErr != nil {
					emit(StatusRecon, fmt.Sprintf("Canary plant error: %v", plantErr))
				} else {
					emit(StatusRecon, fmt.Sprintf("Canary planted at /flag.txt: %s", canaryUUID))
					if result.Metadata == nil {
						result.Metadata = make(map[string]string)
					}
					result.Metadata["canary_uuid"] = canaryUUID
					result.Metadata["canary_path"] = "/flag.txt"
					result.Metadata["docker_container"] = rt.ID
					result.Metadata["docker_base_url"] = rt.BaseURL
				}
			}
		} else {
			emit(StatusRecon, "Docker not available — skipping canary planting")
		}
	}

	inScopeSeeds := make([]string, 0)
	for _, seedURL := range target.URLs {
		if !target.Scope.IsInScope(seedURL) {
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
			Timeout:     30 * time.Second,
		}
		c := crawler.New(crawlCfg)
		graph, crawlErr := c.Start(ctx)
		if crawlErr != nil {
			emit(StatusRecon, fmt.Sprintf("Crawl error: %v (continuing with seed URLs only)", crawlErr))
			allURLs = append(allURLs, inScopeSeeds...)
		} else if graph != nil {
			for u := range graph.Nodes {
				if target.Scope.IsInScope(u) {
					allURLs = append(allURLs, u)
				}
			}
		}
	}

	// PHASE 1.5: SUBDOMAIN ENUMERATION + TECH DETECTION
	if a.config.SubdomainEnum && len(target.URLs) > 0 {
		baseDomain := ExtractBaseDomain(target.URLs[0])
		if baseDomain != "" {
			emit(StatusRecon, fmt.Sprintf("Enumerating subdomains for %s...", baseDomain))
			reconCfg := recon.Config{
				Domain:        baseDomain,
				SubdomainEnum: true,
				TechDetect:    true,
				Concurrency:   10,
				Timeout:       5 * time.Minute,
				OnSubdomainFound: func(sub string) {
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
			if reconErr != nil {
				emit(StatusRecon, fmt.Sprintf("Subdomain enum error: %v (continuing)", reconErr))
			} else if reconResult != nil {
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
					if len(host.Tech) > 0 {
						if techStack == nil {
							techStack = make(map[string]string)
						}
						techStack[host.URL] = strings.Join(host.Tech, ", ")
					}
				}
				emit(StatusRecon, fmt.Sprintf("Subdomain enum: %d subdomains, %d live hosts",
					len(reconResult.Subdomains), len(reconResult.LiveHosts)))
			}
		}
	}

	// PHASE 1.7: JS ENDPOINT EXTRACTION
	if a.config.JSDiscoveryEnabled && len(allURLs) > 0 {
		jsURLs := a.extractJSEndpoints(ctx, allURLs, target, emit, rateLimiter)
		for _, jsURL := range jsURLs {
			if target.Scope.IsInScope(jsURL) && !contains(allURLs, jsURL) {
				allURLs = append(allURLs, jsURL)
			}
		}
		if len(jsURLs) > 0 {
			emit(StatusRecon, fmt.Sprintf("JS discovery: %d additional endpoints from JavaScript files", len(jsURLs)))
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

	// PHASE 2: HYPOTHESIS
	emit(StatusHypothesis, "Generating attack hypotheses from discovered endpoints...")

	endpointSummary := summarizeEndpoints(allURLs, 50)
	result.Endpoints = endpointSummary

	var aiHypotheses string
	if a.aiRegistry != nil {
		provider := a.aiRegistry.Get(a.config.RoleProvider("orchestrator"))
		if provider != nil {
			emit(StatusHypothesis, fmt.Sprintf("Invoking AI orchestrator (%s/%s) for hypothesis generation...",
				a.config.RoleProvider("orchestrator"), a.config.RoleModel("orchestrator")))

			hypothesisData := map[string]interface{}{
				"target":    target.Name,
				"urls":      endpointSummary,
				"url_count": len(allURLs),
				"scope":     target.Scope.InScope,
				"rules":     target.Scope.Rules,
			}
			if len(techStack) > 0 {
				hypothesisData["tech_stack"] = techStack
			}
			if a.knowledge != nil {
				topTech := dominantTech(techStack)
				if topTech != "" {
					patterns, _ := a.knowledge.GetTopPatterns(topTech, 5)
					if len(patterns) > 0 {
						hypothesisData["historical_patterns"] = patterns
					}
				}
			}

			endpointJSON, _ := json.Marshal(hypothesisData)
			tools := ai.BuildTools(a.toolDeps)
			agent := ai.NewAgent(a.aiRegistry, tools, 5)

			hypothesisResult := agent.Investigate(ctx, string(endpointJSON),
				a.config.RoleProvider("orchestrator"),
				a.config.RoleModel("orchestrator"),
				func(step ai.InvestigationStep) {
					emit(StatusHypothesis, fmt.Sprintf("[AI] Step %d: %s", step.StepNum, step.Action))
				},
				func(chunk ai.StreamChunk) {},
			)

			if hypothesisResult.Summary != "" {
				aiHypotheses = hypothesisResult.Summary
				emit(StatusHypothesis, "AI hypothesis generation complete: "+truncate(aiHypotheses, 200))
			}
		} else {
			emit(StatusHypothesis, "AI provider not available — proceeding with scanner-only mode")
		}
	} else {
		emit(StatusHypothesis, "No AI registry — proceeding with scanner-only mode")
	}

	// PHASE 3: EXPLORE
	var aiFindings []scanner.Finding

	if a.aiRegistry != nil && aiHypotheses != "" {
		emit(StatusExplore, "AI coder generating targeted payloads based on hypotheses...")

		coderProvider := a.aiRegistry.Get(a.config.RoleProvider("coder"))
		if coderProvider != nil {
			explorationPrompt, _ := json.Marshal(map[string]interface{}{
				"target":      target.Name,
				"hypotheses":  aiHypotheses,
				"endpoints":   endpointSummary[:minInt(10, len(endpointSummary))],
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

			aiFindings = extractFindingsFromSteps(exploreResult.Steps, target.Name)

			if len(aiFindings) > 0 {
				emit(StatusValidate, fmt.Sprintf("Validating %d AI-discovered findings...", len(aiFindings)))
				for _, f := range aiFindings {
					rateLimiter.Wait(ctx)
					valRes := a.validators.ValidateFirst(ctx, f)
					if valRes != nil && valRes.Validated {
						result.ValidatedFindings = append(result.ValidatedFindings, ValidatedFinding{
							Finding:    f,
							Validation: *valRes,
						})
						emit(StatusValidate, fmt.Sprintf("VALIDATED (AI): %s at %s", f.CheckName, f.URL))
						if a.knowledge != nil {
							_ = a.knowledge.RecordFinding(target.ID, target.Platform.ProgramID, f)
							_ = a.knowledge.RecordAttackPattern(dominantTech(techStack), f.CheckName, true)
						}
					}
				}
			}
		}
	}

	// PHASE 3.5: PARAMETER DISCOVERY
	if a.config.ParamDiscovery {
		paramURLs := a.discoverParameters(ctx, allURLs[:minInt(a.config.ScanLimit, len(allURLs))], emit, rateLimiter)
		if len(paramURLs) > 0 {
			emit(StatusExplore, fmt.Sprintf("Parameter discovery: %d endpoints with hidden parameters", len(paramURLs)))
		}
	}

	// PHASE 3.6: PHANTOM
	if target.Type == targets.TargetSource && a.config.PhantomPath != "" {
		emit(StatusScan, "Running Phantom static analysis on source code...")
		phantom := &PhantomBridge{BinaryPath: a.config.PhantomPath}
		if phantom.IsInstalled() && target.SourcePath != "" {
			phantomFindings, phantomErr := phantom.Scan(ctx, target.SourcePath)
			if phantomErr != nil {
				emit(StatusScan, fmt.Sprintf("Phantom scan error: %v", phantomErr))
			} else {
				aiFindings = append(aiFindings, phantomFindings...)
				emit(StatusScan, fmt.Sprintf("Phantom: %d findings from %s", len(phantomFindings), target.SourcePath))
			}
		} else if !phantom.IsInstalled() {
			emit(StatusScan, "Phantom not installed — skipping static analysis")
		}
	}

	// PHASE 4: SCAN
	scanLimit := a.config.ScanLimit
	if scanLimit <= 0 {
		scanLimit = 100
	}
	if len(allURLs) < scanLimit {
		scanLimit = len(allURLs)
	}

	emit(StatusScan, fmt.Sprintf("Scanning %d/%d endpoints with profile %q...", scanLimit, len(allURLs), a.config.ScanProfile))

	var allFindings []scanner.Finding
	allFindings = append(allFindings, aiFindings...)

	seenFindings := make(map[string]bool)
	for _, vf := range result.ValidatedFindings {
		key := vf.Finding.URL + "|" + vf.Finding.CheckName
		seenFindings[key] = true
	}

	scanErrors := 0
	for i := 0; i < scanLimit; i++ {
		targetURL := allURLs[i]
		rateLimiter.Wait(ctx)

		select {
		case <-ctx.Done():
			result.Status = StatusStopped
			result.Duration = time.Since(start)
			a.saveCheckpoint(target.ID, result, StatusScan, allURLs, allFindings)
			return result, ctx.Err()
		default:
		}

		emit(StatusScan, fmt.Sprintf("[%d/%d] Scanning %s...", i+1, scanLimit, targetURL))
		findings, err := a.scanner.ScanWithProfile(targetURL, a.config.ScanProfile)
		if err != nil {
			scanErrors++
			emit(StatusScan, fmt.Sprintf("[%d/%d] Scan error on %s: %v", i+1, scanLimit, targetURL, err))
			continue
		}
		for _, f := range findings {
			key := f.URL + "|" + f.CheckName
			if !seenFindings[key] {
				seenFindings[key] = true
				allFindings = append(allFindings, f)
			}
		}
	}

	if scanErrors > 0 {
		emit(StatusScan, fmt.Sprintf("Scan errors: %d/%d URLs failed", scanErrors, scanLimit))
	}

	// PHASE 4.5: NUCLEI
	nucleiCount := 0
	if a.config.NucleiEnabled {
		nucleiLimit := a.config.NucleiLimit
		if nucleiLimit <= 0 {
			nucleiLimit = 25
		}
		if len(allURLs) < nucleiLimit {
			nucleiLimit = len(allURLs)
		}
		nucleiBridge := toolbridge.NewNucleiBridge()
		if nucleiBridge.IsInstalled() {
			emit(StatusScan, "Running Nuclei CVE templates (critical+high)...")
			if a.config.NucleiSeverity != "" {
				nucleiBridge.Severity = a.config.NucleiSeverity
			}
			for i := 0; i < nucleiLimit; i++ {
				rateLimiter.Wait(ctx)
				targetURL := allURLs[i]
				nucFindings := nucleiBridge.Run(ctx, targetURL, nil)
				for _, f := range nucFindings {
					key := f.URL + "|" + f.CheckName
					if !seenFindings[key] {
						seenFindings[key] = true
						allFindings = append(allFindings, f)
					}
				}
				nucleiCount += len(nucFindings)
			}
			emit(StatusScan, fmt.Sprintf("Nuclei: %d CVE findings", nucleiCount))
		} else {
			emit(StatusScan, "Nuclei not installed — skipping CVE scan")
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

	// PHASE 4.6: AUTH DIFFERENTIAL
	authLimit := a.config.AuthLimit
	if authLimit <= 0 {
		authLimit = 50
	}
	if len(allURLs) < authLimit {
		authLimit = len(allURLs)
	}

	if len(target.Auth) >= 2 {
		emit(StatusAuthDifferential, fmt.Sprintf("Running auth differential scan with %d auth profiles...", len(target.Auth)))

		highPrivProfile := target.Auth[0]
		lowPrivProfile := target.Auth[1]

		diffFindings := a.runAuthDifferential(ctx, allURLs[:authLimit], highPrivProfile, lowPrivProfile, emit, rateLimiter)
		if len(diffFindings) > 0 {
			allFindings = append(allFindings, diffFindings...)
			result.RawFindings = allFindings
			emit(StatusAuthDifferential, fmt.Sprintf("Auth differential: %d potential BOLA/BFLA findings", len(diffFindings)))
		} else {
			emit(StatusAuthDifferential, "Auth differential: no cross-user access issues detected")
		}
	}

	if len(a.config.ExcludeChecks) > 0 || len(a.config.ExcludeURLPatterns) > 0 {
		var filtered []scanner.Finding
		excludeCheckSet := make(map[string]bool, len(a.config.ExcludeChecks))
		for _, c := range a.config.ExcludeChecks {
			excludeCheckSet[strings.ToLower(c)] = true
		}
		var excludeURLPatterns []*regexp.Regexp
		for _, p := range a.config.ExcludeURLPatterns {
			if re, err := regexp.Compile(p); err == nil {
				excludeURLPatterns = append(excludeURLPatterns, re)
			}
		}
		for _, f := range allFindings {
			if excludeCheckSet[strings.ToLower(f.CheckName)] {
				continue
			}
			matched := false
			for _, re := range excludeURLPatterns {
				if re.MatchString(f.URL) {
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			filtered = append(filtered, f)
		}
		allFindings = filtered
		result.RawFindings = allFindings
		if len(filtered) == 0 {
			result.Status = StatusDone
			result.Duration = time.Since(start)
			emit(StatusDone, "All findings filtered by exclude rules — hunt complete")
			return result, nil
		}
		emit(StatusValidate, fmt.Sprintf("Exclude filters applied: %d findings remaining", len(filtered)))
	}

	// PHASE 5: VALIDATE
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
			// Check knowledge base for historical duplicates
			if a.knowledge != nil && a.knowledge.IsDuplicate(target.ID, target.Platform.ProgramID, f.URL, f.CheckName) {
				emit(StatusValidate, fmt.Sprintf("Skipping known duplicate: %s at %s", f.CheckName, f.URL))
				continue
			}
			newFindings = append(newFindings, f)
		}
	}

	if len(newFindings) > 0 {
		emit(StatusValidate, fmt.Sprintf("Validating %d active scan findings...", len(newFindings)))
		for _, f := range newFindings {
			rateLimiter.Wait(ctx)
			select {
			case <-ctx.Done():
				result.Status = StatusStopped
				result.Duration = time.Since(start)
				a.saveCheckpoint(target.ID, result, StatusValidate, allURLs, allFindings)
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
				if a.knowledge != nil {
					_ = a.knowledge.RecordFinding(target.ID, target.Platform.ProgramID, f)
					_ = a.knowledge.RecordAttackPattern(dominantTech(techStack), f.CheckName, true)
				}
			} else if a.knowledge != nil {
				_ = a.knowledge.RecordAttackPattern(dominantTech(techStack), f.CheckName, false)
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

	// PHASE 5.5: CHAIN COMPOSE
	composer := NewChainComposer()
	chains := composer.Compose(result.ValidatedFindings)
	if len(chains) > 0 {
		emit(StatusChainCompose, fmt.Sprintf("Discovered %d potential attack chains — validating...", len(chains)))
		validatedChains := composer.ValidateChains(ctx, chains, a.validators)
		for _, vc := range validatedChains {
			result.ChainedFindings = append(result.ChainedFindings, vc)
			emit(StatusChainCompose, fmt.Sprintf("CHAIN VALIDATED: %s (CVSS %.1f)", vc.Result.CheckName, vc.Result.CVSS))
		}
	}

	// PHASE 6: CRITIQUE
	if a.config.CritiqueEnabled {
		emit(StatusCritique, fmt.Sprintf("Running independent critique on %d validated findings...",
			len(result.ValidatedFindings)))

		for _, vf := range result.ValidatedFindings {
			rateLimiter.Wait(ctx)
			select {
			case <-ctx.Done():
				result.Status = StatusStopped
				result.Duration = time.Since(start)
				a.saveCheckpoint(target.ID, result, StatusCritique, allURLs, allFindings)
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
		for _, vf := range result.ValidatedFindings {
			result.CritiquedFindings = append(result.CritiquedFindings, CritiquedFinding{
				Finding:    vf.Finding,
				Validation: vf.Validation,
				Critique:   CritiqueResult{Reproduced: true, Notes: "critique disabled"},
			})
		}
	}

	var confirmedFindings []CritiquedFinding
	for _, cf := range result.CritiquedFindings {
		if cf.Critique.Reproduced {
			confirmedFindings = append(confirmedFindings, cf)
		}
	}

	emit(StatusCritique, fmt.Sprintf("Critique complete: %d/%d findings survived",
		len(confirmedFindings), len(result.ValidatedFindings)))

	// PHASE 6.5: PoC GENERATION
	if a.aiRegistry != nil {
		pocProvider := a.aiRegistry.Get(a.config.RoleProvider("security"))
		if pocProvider != nil {
			emit(StatusReport, fmt.Sprintf("Generating PoC reports for %d findings...", len(confirmedFindings)))

			for i := range confirmedFindings {
				pocCtx := ai.POCContext{
					Finding:    confirmedFindings[i].Finding,
					Validation: confirmedFindings[i].Validation.Evidence,
					Evidence:   confirmedFindings[i].Critique.Evidence,
				}

				pocReport, pocErr := ai.GeneratePOC(ctx, pocProvider, pocCtx)
				if pocErr == nil && pocReport != nil {
					pocReport.CritiqueVerified = confirmedFindings[i].Critique.Reproduced
					confirmedFindings[i].POC = pocReport
					emit(StatusReport, fmt.Sprintf("PoC generated: %s", confirmedFindings[i].Finding.CheckName))
				}
			}
		}
	}

	// PHASE 7: REPORT
	emit(StatusReport, fmt.Sprintf("Generating %d reports...", len(confirmedFindings)))

	platformName := target.Platform.Platform
	if platformName == "" {
		platformName = "generic"
	}

	for _, cf := range confirmedFindings {
		report := generateReport(target, cf)
		qualityScore := scoreReportQuality(cf)
		emit(StatusReport, fmt.Sprintf("Report: %s (quality: %.0f%%)", truncate(report.Title, 80), qualityScore*100))
		result.Reports = append(result.Reports, report)
	}

	// PHASE 8: DUPLICATE CHECK + SUBMIT
	if a.config.AutoSubmit && a.platforms != nil {
		platform, err := a.platforms.Default()
		if err == nil {
			for i := range result.Reports {
				if a.config.DuplicateCheck {
					dupCheck, dupErr := bounty.CheckDuplicate(ctx, platform, &result.Reports[i])
					if dupErr == nil && dupCheck.IsDuplicate {
						emit(StatusReport, fmt.Sprintf("DUPLICATE DETECTED: %s (confidence: %.0f%%) — skipping submission",
							result.Reports[i].Title, dupCheck.Confidence*100))
						if dupCheck.Reason != "" {
							emit(StatusReport, fmt.Sprintf("  Reason: %s", dupCheck.Reason))
						}
						if a.knowledge != nil {
							_ = a.knowledge.UpdateStatus(target.ID, result.Reports[i].Title, result.Reports[i].VulnType, "duplicate", dupCheck.Reason)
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
				if a.knowledge != nil {
					_ = a.knowledge.UpdateStatus(target.ID, result.Reports[i].Title, result.Reports[i].VulnType, "submitted", "")
				}
			}
		}
	} else if len(result.Reports) > 0 {
		emit(StatusReport, fmt.Sprintf("%d reports ready for human review (formatted for %s)", len(result.Reports), platformName))
	}

	if a.config.MinSeverity != "" && len(confirmedFindings) > 0 {
		minLevel := severityLevel(a.config.MinSeverity)
		var filtered []CritiquedFinding
		for _, cf := range confirmedFindings {
			if severityLevel(string(cf.Finding.Severity)) >= minLevel {
				filtered = append(filtered, cf)
			}
		}
		if len(filtered) < len(confirmedFindings) {
			emit(StatusReport, fmt.Sprintf("Severity filter >= %s: %d/%d findings retained", a.config.MinSeverity, len(filtered), len(confirmedFindings)))
			confirmedFindings = filtered
		}
	}

	result.Status = StatusDone
	result.Duration = time.Since(start)
	emit(StatusDone, fmt.Sprintf("Hunt complete in %s: %d raw → %d validated → %d confirmed → %d reports",
		result.Duration.Round(time.Second), len(allFindings),
		len(result.ValidatedFindings), len(confirmedFindings), len(result.Reports)))

	if containerID, ok := result.Metadata["docker_container"]; ok && containerID != "" {
		dockerMgr := targets.NewDockerManager()
		if stopErr := dockerMgr.StopTarget(containerID); stopErr != nil {
			emit(StatusDone, fmt.Sprintf("Docker cleanup warning: %v", stopErr))
		} else {
			emit(StatusDone, fmt.Sprintf("Docker container %s stopped", containerID))
		}
	}

	// Post-hunt learning: record success rates
	if a.knowledge != nil {
		for _, vf := range result.ValidatedFindings {
			_ = a.knowledge.RecordAttackPattern(dominantTech(techStack), vf.Finding.CheckName, true)
		}
	}

	// Clear checkpoint on successful completion
	if a.config.CheckpointEnabled {
		a.clearCheckpoint(target.ID)
	}

	if a.config.WebhookURL != "" {
		a.sendWebhookNotification(result)
	}

	return result, nil
}

// ─── Rate Limiter ────────────────────────────────────────────────────────────

type rateLimiter struct {
	interval time.Duration
}

func newRateLimiter(reqPerSec int) *rateLimiter {
	if reqPerSec <= 0 {
		reqPerSec = 1
	}
	return &rateLimiter{
		interval: time.Second / time.Duration(reqPerSec),
	}
}

func (r *rateLimiter) Wait(ctx context.Context) {
	if r.interval <= 0 {
		return
	}
	select {
	case <-time.After(r.interval):
	case <-ctx.Done():
	}
}

// ─── JS Endpoint Extraction ─────────────────────────────────────────────────

// jsEndpointPatterns are regexes for extracting URLs from JavaScript source.
var jsEndpointPatterns = []*regexp.Regexp{
	regexp.MustCompile(`["'](https?://[^"'\s]+)["']`),
	regexp.MustCompile(`["'](/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)["']`),
	regexp.MustCompile(`fetch\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`axios\.\w+\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`\.get\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`\.post\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`\.put\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`\.delete\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`url:\s*["']([^"']+)["']`),
	regexp.MustCompile(`href:\s*["']([^"']+)["']`),
	regexp.MustCompile(`action:\s*["']([^"']+)["']`),
	regexp.MustCompile(`endpoint:\s*["']([^"']+)["']`),
	regexp.MustCompile(`api[_-]?url:\s*["']([^"']+)["']`),
	regexp.MustCompile(`base[_-]?url:\s*["']([^"']+)["']`),
}

// resolveJSURL resolves a potentially relative URL against a base URL.
func resolveJSURL(raw string, base *url.URL) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "tel:") {
		return ""
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(ref)
	scheme := strings.ToLower(resolved.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return resolved.String()
}

// extractEndpointsFromJS extracts URL patterns from JavaScript source code.
func extractEndpointsFromJS(body string, baseURL *url.URL) []string {
	var results []string
	seen := make(map[string]bool)
	for _, re := range jsEndpointPatterns {
		for _, match := range re.FindAllStringSubmatch(body, -1) {
			if len(match) < 2 {
				continue
			}
			raw := match[1]
			resolved := resolveJSURL(raw, baseURL)
			if resolved != "" && !seen[resolved] {
				seen[resolved] = true
				results = append(results, resolved)
			}
		}
	}
	return results
}

func (a *BountyAgent) extractJSEndpoints(ctx context.Context, urls []string, target targets.Target, emit func(HuntStatus, string), rl *rateLimiter) []string {
	var discovered []string
	seen := make(map[string]bool)

	sampleSize := minInt(20, len(urls))
	for i := 0; i < sampleSize; i++ {
		rl.Wait(ctx)
		select {
		case <-ctx.Done():
			return discovered
		default:
		}

		u := urls[i]
		client := &http.Client{Timeout: 15 * time.Second}
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
		resp.Body.Close()

		baseURL, _ := url.Parse(u)
		if baseURL == nil {
			continue
		}

		// Extract script src URLs from HTML
		html := string(body)
		scriptRe := regexp.MustCompile(`<script[^>]+src=["']([^"']+)["']`)
		for _, m := range scriptRe.FindAllStringSubmatch(html, -1) {
			if len(m) < 2 {
				continue
			}
			scriptURL := resolveJSURL(m[1], baseURL)
			if scriptURL == "" || seen[scriptURL] {
				continue
			}
			seen[scriptURL] = true

			// Fetch and parse JS file
			jsReq, jsErr := http.NewRequestWithContext(ctx, "GET", scriptURL, nil)
			if jsErr != nil {
				continue
			}
			jsResp, jsErr := client.Do(jsReq)
			if jsErr != nil {
				continue
			}
			jsBody, _ := io.ReadAll(io.LimitReader(jsResp.Body, 5*1024*1024))
			jsResp.Body.Close()

			jsBase, _ := url.Parse(scriptURL)
			if jsBase == nil {
				jsBase = baseURL
			}

			// Extract endpoints from JS
			for _, jsURL := range extractEndpointsFromJS(string(jsBody), jsBase) {
				if !seen[jsURL] && target.Scope.IsInScope(jsURL) {
					seen[jsURL] = true
					discovered = append(discovered, jsURL)
				}
			}
		}
	}

	return discovered
}

// ─── Parameter Discovery ────────────────────────────────────────────────────

func (a *BountyAgent) discoverParameters(ctx context.Context, urls []string, emit func(HuntStatus, string), rl *rateLimiter) []string {
	arjun := toolbridge.NewArjunBridge()
	if !arjun.IsInstalled() {
		return nil
	}

	var discovered []string
	sampleSize := minInt(15, len(urls))
	for i := 0; i < sampleSize; i++ {
		rl.Wait(ctx)
		select {
		case <-ctx.Done():
			return discovered
		default:
		}

		findings := arjun.Run(ctx, urls[i], nil)
		for _, f := range findings {
			if f.CheckName == "arjun-params" {
				discovered = append(discovered, f.URL)
				emit(StatusExplore, fmt.Sprintf("Arjun: %s", f.Evidence))
			}
		}
	}

	return discovered
}

// ─── Checkpoint / Resume ────────────────────────────────────────────────────

type HuntCheckpoint struct {
	TargetID      string              `json:"target_id"`
	LastPhase     string              `json:"last_phase"`
	CrawledURLs   []string            `json:"crawled_urls"`
	AllFindings   []scanner.Finding   `json:"all_findings"`
	Validated     []ValidatedFinding  `json:"validated"`
	Timestamp     time.Time           `json:"timestamp"`
}

func (c *HuntCheckpoint) canResume() bool {
	return c.LastPhase != "" && c.LastPhase != "idle" && c.LastPhase != "done"
}

func checkpointPath(targetID string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "checkpoints", targetID+".json")
}

func (a *BountyAgent) saveCheckpoint(targetID string, result *HuntResult, phase HuntStatus, urls []string, findings []scanner.Finding) {
	if !a.config.CheckpointEnabled {
		return
	}
	path := checkpointPath(targetID)
	os.MkdirAll(filepath.Dir(path), 0755)

	cp := HuntCheckpoint{
		TargetID:    targetID,
		LastPhase:   string(phase),
		CrawledURLs: urls,
		AllFindings: findings,
		Validated:   result.ValidatedFindings,
		Timestamp:   time.Now(),
	}
	data, _ := json.MarshalIndent(cp, "", "  ")
	os.WriteFile(path, data, 0600)
}

func (a *BountyAgent) loadCheckpoint(targetID string) *HuntCheckpoint {
	path := checkpointPath(targetID)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var cp HuntCheckpoint
	if json.Unmarshal(data, &cp) != nil {
		return nil
	}
	return &cp
}

func (a *BountyAgent) clearCheckpoint(targetID string) {
	os.Remove(checkpointPath(targetID))
}

func (a *BountyAgent) resumeFromCheckpoint(ctx context.Context, cp *HuntCheckpoint, target targets.Target, result *HuntResult, emit func(HuntStatus, string), rl *rateLimiter, start time.Time) (*HuntResult, error) {
	result.CrawledURLs = cp.CrawledURLs
	result.RawFindings = cp.AllFindings
	result.ValidatedFindings = cp.Validated

	allURLs := cp.CrawledURLs
	allFindings := cp.AllFindings

	// Resume from the phase after the checkpoint
	switch HuntStatus(cp.LastPhase) {
	case StatusRecon, StatusHypothesis, StatusExplore:
		// Restart from hypothesis
		return a.Hunt(ctx, target, func(step HuntStep) { emit(step.Phase, step.Message) })
	case StatusScan:
		// Continue scanning from where we left off
		emit(StatusScan, fmt.Sprintf("Resuming scan: %d URLs, %d findings so far", len(allURLs), len(allFindings)))
		// Continue with remaining phases...
		return a.continueFromScan(ctx, target, result, allURLs, allFindings, emit, rl, start)
	case StatusValidate, StatusChainCompose, StatusCritique, StatusReport:
		// Skip back to validation
		return a.continueFromValidate(ctx, target, result, allURLs, allFindings, emit, rl, start)
	default:
		// Full restart
		return a.Hunt(ctx, target, func(step HuntStep) { emit(step.Phase, step.Message) })
	}
}

func (a *BountyAgent) continueFromScan(ctx context.Context, target targets.Target, result *HuntResult, allURLs []string, allFindings []scanner.Finding, emit func(HuntStatus, string), rl *rateLimiter, start time.Time) (*HuntResult, error) {
	// NOTE: resume from SCAN skips re-scanning any URLs not yet covered in the
	// checkpoint — it picks up from validation of findings collected so far.
	// A full re-scan would require re-running the EXPLORE + SCAN phases from scratch.
	return a.continueFromValidate(ctx, target, result, allURLs, allFindings, emit, rl, start)
}

func (a *BountyAgent) continueFromValidate(ctx context.Context, target targets.Target, result *HuntResult, allURLs []string, allFindings []scanner.Finding, emit func(HuntStatus, string), rl *rateLimiter, start time.Time) (*HuntResult, error) {
	// Re-run validation for any unvalidated findings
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
		emit(StatusValidate, fmt.Sprintf("Validating %d remaining findings...", len(newFindings)))
		for _, f := range newFindings {
			rl.Wait(ctx)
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
				emit(StatusValidate, fmt.Sprintf("VALIDATED: %s at %s", f.CheckName, f.URL))
				if a.knowledge != nil {
					_ = a.knowledge.RecordFinding(target.ID, target.Platform.ProgramID, f)
				}
			}
		}
	}

	if len(result.ValidatedFindings) == 0 && a.config.ValidationRequired {
		result.Status = StatusDone
		result.Duration = time.Since(start)
		emit(StatusDone, "No findings passed validation — hunt complete")
		return result, nil
	}

	// Continue with critique, report, submit phases
	if a.config.CritiqueEnabled {
		emit(StatusCritique, fmt.Sprintf("Running critique on %d validated findings...", len(result.ValidatedFindings)))
		for _, vf := range result.ValidatedFindings {
			critique := a.critiqueFinding(ctx, vf.Finding)
			result.CritiquedFindings = append(result.CritiquedFindings, CritiquedFinding{
				Finding:    vf.Finding,
				Validation: vf.Validation,
				Critique:   critique,
			})
		}
	} else {
		for _, vf := range result.ValidatedFindings {
			result.CritiquedFindings = append(result.CritiquedFindings, CritiquedFinding{
				Finding:    vf.Finding,
				Validation: vf.Validation,
				Critique:   CritiqueResult{Reproduced: true, Notes: "critique disabled"},
			})
		}
	}

	var confirmed []CritiquedFinding
	for _, cf := range result.CritiquedFindings {
		if cf.Critique.Reproduced {
			confirmed = append(confirmed, cf)
		}
	}

	platformName := target.Platform.Platform
	if platformName == "" {
		platformName = "generic"
	}
	for _, cf := range confirmed {
		result.Reports = append(result.Reports, generateReport(target, cf))
	}

	result.Status = StatusDone
	result.Duration = time.Since(start)
	emit(StatusDone, fmt.Sprintf("Hunt resumed and complete in %s: %d validated → %d confirmed → %d reports",
		result.Duration.Round(time.Second), len(result.ValidatedFindings), len(confirmed), len(result.Reports)))

	if a.config.CheckpointEnabled {
		a.clearCheckpoint(target.ID)
	}

	return result, nil
}

// ─── Finding Extraction ─────────────────────────────────────────────────────

func extractFindingsFromSteps(steps []ai.InvestigationStep, targetName string) []scanner.Finding {
	var findings []scanner.Finding
	vulnPattern := regexp.MustCompile(`(?i)(vulnerability|vuln|finding|issue|exploit|injection|xss|sqli|ssrf|rce|lfi|idor|csrf|auth.*bypass|open.*redirect)` +
		`.*?(?:at|on|in|found|detected|discovered)\s+([^\s\n]+)`)

	for _, step := range steps {
		if step.Output == "" {
			continue
		}
		if strings.Contains(strings.ToLower(step.Output), "http") &&
			(strings.Contains(strings.ToLower(step.Output), "vulnerability") ||
				strings.Contains(strings.ToLower(step.Output), "reflected") ||
				strings.Contains(strings.ToLower(step.Output), "injection") ||
				strings.Contains(strings.ToLower(step.Output), "bypass")) {
			var urlStr string
			if step.Input != "" {
				var params struct {
					URL string `json:"url"`
				}
				if json.Unmarshal([]byte(step.Input), &params) == nil && params.URL != "" {
					urlStr = params.URL
				}
			}
			if urlStr == "" {
				// matches[2] is the URL capture group (the connective word is a
				// non-capturing group). Require the full submatch to be present.
				matches := vulnPattern.FindStringSubmatch(step.Output)
				if len(matches) >= 3 {
					urlStr = matches[2]
				}
			}
			if urlStr != "" {
				if _, err := url.Parse(urlStr); err == nil {
					findings = append(findings, scanner.Finding{
						CheckName:   "ai-discovered-" + step.Action,
						Severity:    scanner.SeverityMedium,
						CVSS:        5.0,
						Confidence:  scanner.ConfidenceMedium,
						URL:         urlStr,
						Evidence:    truncate(step.Output, 500),
						Description: fmt.Sprintf("AI-discovered vulnerability during %s exploration", step.Action),
						Remediation: "Manual verification required",
						PoC:         step.Input,
					})
				}
			}
		}
	}
	return findings
}

// ─── Report Generation ───────────────────────────────────────────────────────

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

// ─── Helpers ─────────────────────────────────────────────────────────────────

func summarizeEndpoints(urls []string, limit int) []string {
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func dominantTech(techStack map[string]string) string {
	counts := make(map[string]int)
	for _, tech := range techStack {
		counts[tech]++
	}
	best := ""
	bestCount := 0
	for tech, count := range counts {
		if count > bestCount {
			best = tech
			bestCount = count
		}
	}
	return best
}

func (a *BountyAgent) runAuthDifferential(ctx context.Context, urls []string, highPriv, lowPriv targets.AuthProfile, emit func(HuntStatus, string), rl *rateLimiter) []scanner.Finding {
	var findings []scanner.Finding

	highPrivHeaders := highPriv.Headers
	lowPrivHeaders := lowPriv.Headers

	if len(highPrivHeaders) == 0 || len(lowPrivHeaders) == 0 {
		return findings
	}

	client := &http.Client{Timeout: 15 * time.Second}
	limit := len(urls)
	if a.config.AuthLimit > 0 && a.config.AuthLimit < limit {
		limit = a.config.AuthLimit
	}

	for _, targetURL := range urls[:limit] {
		rl.Wait(ctx)
		select {
		case <-ctx.Done():
			return findings
		default:
		}

		highBody, highStatus, highErr := a.fetchWithHeaders(ctx, client, targetURL, highPrivHeaders)
		if highErr != nil {
			emit(StatusAuthDifferential, fmt.Sprintf("Auth diff error (high-priv) on %s: %v", targetURL, highErr))
			continue
		}

		lowBody, lowStatus, lowErr := a.fetchWithHeaders(ctx, client, targetURL, lowPrivHeaders)
		if lowErr != nil {
			emit(StatusAuthDifferential, fmt.Sprintf("Auth diff error (low-priv) on %s: %v", targetURL, lowErr))
			continue
		}

		if a.detectAuthzBypass(targetURL, highBody, highStatus, lowBody, lowStatus) {
			findings = append(findings, scanner.Finding{
				CheckName:  "authz-cross-user-access",
				Severity:   scanner.SeverityHigh,
				CVSS:       7.5,
				Confidence: scanner.ConfidenceHigh,
				URL:        targetURL,
				Evidence: fmt.Sprintf(
					"Low-priv user (%s) received same response as high-priv user (%s). Status: high=%d, low=%d",
					lowPriv.Name, highPriv.Name, highStatus, lowStatus),
				Description: "Broken Access Control (BOLA/BFLA): low-privilege user can access resources intended for high-privilege user. " +
					"This indicates improper authorization checks on the endpoint.",
				Remediation: "Implement proper authorization checks. Verify user permissions before returning sensitive data. " +
					"Use resource-level access control, not just endpoint-level.",
				PoC: fmt.Sprintf("curl -H '%s: %s' '%s'", firstKey(lowPrivHeaders), firstValue(lowPrivHeaders), targetURL),
			})
		}
	}

	return findings
}

func (a *BountyAgent) fetchWithHeaders(ctx context.Context, client *http.Client, url string, headers map[string]string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", 0, err
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), resp.StatusCode, nil
}

func (a *BountyAgent) detectAuthzBypass(url, highBody string, highStatus int, lowBody string, lowStatus int) bool {
	if highStatus < 200 || highStatus >= 400 {
		return false
	}

	if lowStatus < 200 || lowStatus >= 400 {
		return false
	}

	highLen := len(highBody)
	lowLen := len(lowBody)
	lenDiff := absInt(highLen - lowLen)
	threshold := maxInt(50, highLen/20)

	if highLen > 100 && lenDiff < threshold {
		return true
	}

	return false
}

func firstKey(m map[string]string) string {
	for k := range m {
		return k
	}
	return ""
}

func firstValue(m map[string]string) string {
	for _, v := range m {
		return v
	}
	return ""
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func severityLevel(s string) int {
	switch strings.ToLower(s) {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

func scoreReportQuality(cf CritiquedFinding) float64 {
	score := 0.0
	maxScore := 5.0

	if cf.Validation.Validated {
		score += 1.0
	}
	if cf.Validation.Confidence >= 0.9 {
		score += 1.0
	}
	if cf.Critique.Reproduced {
		score += 1.0
	}
	if cf.Finding.URL != "" && cf.Finding.CheckName != "" {
		score += 0.5
	}
	if cf.Finding.Payload != "" || cf.Finding.Evidence != "" {
		score += 0.5
	}
	if cf.POC != nil && len(cf.POC.Steps) > 0 {
		score += 1.0
	}

	return score / maxScore
}
