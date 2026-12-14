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
	"sort"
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

	mu      sync.Mutex
	status  HuntStatus
	cancel  context.CancelFunc
	running bool

	ledger   *Ledger
	approval chan bool
}

// Config controls agent behavior.
type Config struct {
	MaxExplorationSteps int    `json:"max_exploration_steps"`
	ValidationRequired  bool   `json:"validation_required"`
	AutoSubmit          bool   `json:"auto_submit"`
	CritiqueEnabled     bool   `json:"critique_enabled"`
	ScanProfile         string `json:"scan_profile"`
	CrawlDepth          int    `json:"crawl_depth"`
	MaxCrawlPages       int    `json:"max_crawl_pages"`
	RateLimit           int    `json:"rate_limit"`
	PhantomPath         string `json:"phantom_path"`
	NucleiEnabled       bool   `json:"nuclei_enabled"`
	NucleiSeverity      string `json:"nuclei_severity"`
	SubdomainEnum       bool   `json:"subdomain_enum"`
	DuplicateCheck      bool   `json:"duplicate_check"`
	ProxyURL            string `json:"proxy_url"`

	ScanLimit          int  `json:"scan_limit"`
	NucleiLimit        int  `json:"nuclei_limit"`
	AuthLimit          int  `json:"auth_limit"`
	MaxStepsPerURL     int  `json:"max_steps_per_url"`
	JSDiscoveryEnabled bool `json:"js_discovery_enabled"`
	ParamDiscovery     bool `json:"param_discovery"`
	CheckpointEnabled  bool `json:"checkpoint_enabled"`
	ParallelAgents     int  `json:"parallel_agents"`

	// MaxRequests caps the hunt's discovery traffic: requests sent by models
	// through tools, auth-differential requests, and URLs scanned. 0 = no cap.
	MaxRequests int `json:"max_requests"`
	// RequireApproval pauses the hunt after recon until Approve or Reject.
	RequireApproval bool `json:"require_approval"`

	TieredModels          bool     `json:"tiered_models"`
	HuntTimeoutMinutes    int      `json:"hunt_timeout_minutes"`
	MinSeverity           string   `json:"min_severity"`
	ExcludeChecks         []string `json:"exclude_checks,omitempty"`
	ExcludeURLPatterns    []string `json:"exclude_url_patterns,omitempty"`
	WebhookURL            string   `json:"webhook_url,omitempty"`
	ProviderTimeout       int      `json:"provider_timeout"`
	ExternalToolRateLimit int      `json:"external_tool_rate_limit"`

	Roles ModelRoles `json:"roles"`
}

func DefaultConfig() Config {
	return Config{
		MaxExplorationSteps:   30,
		ValidationRequired:    true,
		AutoSubmit:            false,
		CritiqueEnabled:       true,
		ScanProfile:           "deep",
		CrawlDepth:            3,
		MaxCrawlPages:         200,
		RateLimit:             1,
		NucleiEnabled:         true,
		NucleiSeverity:        "critical,high",
		SubdomainEnum:         true,
		DuplicateCheck:        true,
		ScanLimit:             100,
		NucleiLimit:           25,
		AuthLimit:             50,
		MaxStepsPerURL:        5,
		JSDiscoveryEnabled:    true,
		ParamDiscovery:        true,
		CheckpointEnabled:     true,
		ParallelAgents:        1,
		TieredModels:          false,
		HuntTimeoutMinutes:    180,
		MinSeverity:           "",
		ExcludeChecks:         nil,
		ExcludeURLPatterns:    nil,
		WebhookURL:            "",
		ProviderTimeout:       0,
		ExternalToolRateLimit: 3,
		Roles:                 DefaultModelRoles(),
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
	return ai.AutoModelFor(role)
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
	// StatusAwaitingApproval: recon is done and the hunt is waiting for the
	// operator to approve or reject the plan before sending attack traffic.
	StatusAwaitingApproval HuntStatus = "awaiting_approval"
)

type HuntResult struct {
	Target            targets.Target            `json:"target"`
	CrawledURLs       []string                  `json:"crawled_urls"`
	Endpoints         []string                  `json:"endpoints"`
	RawFindings       []scanner.Finding         `json:"raw_findings"`
	ValidatedFindings []ValidatedFinding        `json:"validated_findings"`
	ChainedFindings   []ChainedFinding          `json:"chained_findings,omitempty"`
	CritiquedFindings []CritiquedFinding        `json:"critiqued_findings"`
	Reports           []bounty.Report           `json:"reports"`
	Submissions       []bounty.SubmissionResult `json:"submissions,omitempty"`
	Duration          time.Duration             `json:"duration"`
	Status            HuntStatus                `json:"status"`
	Error             string                    `json:"error,omitempty"`
	Steps             []HuntStep                `json:"steps"`
	Metadata          map[string]string         `json:"metadata,omitempty"`
	Ledger            LedgerSummary             `json:"ledger"`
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
	case ProviderOpenAI:
		endpoint = strings.TrimSuffix(baseURL, "/") + "/models"
	default:
		// Hosted and OpenAI-compatible APIs: any HTTP answer from the base URL
		// (including 401 without a key) shows the endpoint is reachable.
		req, err := http.NewRequest("GET", baseURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("unreachable: %w", err)
		}
		resp.Body.Close()
		return nil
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

// Ledger returns the request ledger of the hunt in progress (nil when idle).
// Callers that give the agent's models tools use it to record and budget the
// requests those tools send.
func (a *BountyAgent) Ledger() *Ledger {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ledger
}

// Approve lets a hunt that is awaiting approval continue.
func (a *BountyAgent) Approve() { a.decide(true) }

// Reject ends a hunt that is awaiting approval.
func (a *BountyAgent) Reject() { a.decide(false) }

func (a *BountyAgent) decide(ok bool) {
	a.mu.Lock()
	ch := a.approval
	a.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- ok:
	default: // a decision is already pending
	}
}

func (a *BountyAgent) Status() HuntStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

// Stop cancels a running hunt. The hunt goroutine winds down at its next
// cancellation point and reports StatusStopped; Stop on an idle agent is a no-op.
func (a *BountyAgent) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
	if a.running {
		a.status = StatusStopped
	}
}

// Hunt runs the full loop against one target and blocks until it finishes, is
// stopped, or times out. Only one hunt may run per agent at a time.
//
// The returned result is never nil. Its Status is StatusDone, StatusStopped
// (Stop was called or the hunt timeout elapsed — the error is then the context
// error) or StatusError.
func (a *BountyAgent) Hunt(ctx context.Context, target targets.Target, onStep StepCallback) (*HuntResult, error) {
	start := time.Now()
	result := &HuntResult{Target: target}

	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		result.Status = StatusError
		result.Error = "a hunt is already running on this agent"
		return result, fmt.Errorf("%s", result.Error)
	}
	ctx, cancel := a.huntContext(ctx)
	ledger := NewLedger(a.config.MaxRequests, DefaultLedgerDir(), target.ID)
	a.running = true
	a.cancel = cancel
	a.status = StatusRecon
	a.ledger = ledger
	a.approval = make(chan bool, 1)
	a.mu.Unlock()
	defer cancel()
	defer ledger.Close()

	// Stop must interrupt the scan in flight, not wait for the URL to finish.
	// The scanner may be shared with the rest of the application, so it gets a
	// live context back when the hunt ends.
	if a.scanner != nil {
		a.scanner.SetContext(ctx)
		defer a.scanner.SetContext(context.Background())
	}

	// Steps are emitted from the hunt goroutine and from recon workers.
	var stepMu sync.Mutex
	emitData := func(phase HuntStatus, msg, data string) {
		step := HuntStep{Phase: phase, Message: msg, Timestamp: time.Now(), Data: data}
		stepMu.Lock()
		result.Steps = append(result.Steps, step)
		stepMu.Unlock()
		a.mu.Lock()
		// Once the hunt is cancelled the status stays "stopped"; late steps from
		// phases that are still unwinding must not flip it back to a live phase.
		if ctx.Err() == nil {
			a.status = phase
		}
		a.mu.Unlock()
		if onStep != nil {
			onStep(step)
		}
	}
	emit := func(phase HuntStatus, msg string) { emitData(phase, msg, "") }

	var checkpoint *HuntCheckpoint
	if a.config.CheckpointEnabled {
		if cp := a.loadCheckpoint(target.ID); cp != nil {
			switch {
			case !cp.canResume():
				a.clearCheckpoint(target.ID)
			case time.Since(cp.Timestamp) > checkpointMaxAge:
				emit(StatusRecon, fmt.Sprintf("Ignoring checkpoint from %s (older than %s) — starting fresh",
					cp.Timestamp.Format("2006-01-02 15:04"), checkpointMaxAge))
				a.clearCheckpoint(target.ID)
			default:
				checkpoint = cp
			}
		}
	}

	err := a.hunt(ctx, target, result, checkpoint, start, emit, emitData)

	result.Duration = time.Since(start)
	result.Ledger = ledger.Summary()
	switch {
	case err == nil:
		result.Status = StatusDone
	case ctx.Err() == context.DeadlineExceeded:
		result.Status = StatusStopped
		result.Error = fmt.Sprintf("hunt timeout reached (%d minutes)", a.config.HuntTimeoutMinutes)
	case ctx.Err() != nil:
		result.Status = StatusStopped
	default:
		result.Status = StatusError
		result.Error = err.Error()
	}

	// Cleanup runs on every exit path, not only on success.
	if containerID := result.Metadata["docker_container"]; containerID != "" {
		if stopErr := targets.NewDockerManager().StopTarget(containerID); stopErr != nil {
			emit(result.Status, fmt.Sprintf("Docker cleanup warning: %v", stopErr))
		} else {
			emit(result.Status, fmt.Sprintf("Docker container %s stopped", containerID))
		}
	}
	if result.Status == StatusStopped {
		msg := "Hunt stopped"
		if result.Error != "" {
			msg += ": " + result.Error
		}
		if a.config.CheckpointEnabled && len(result.CrawledURLs) > 0 {
			msg += " — progress saved; starting this target again resumes from the checkpoint"
		}
		emit(StatusStopped, msg)
	}

	a.mu.Lock()
	a.status = result.Status
	a.running = false
	a.cancel = nil
	a.ledger = nil
	a.approval = nil
	a.mu.Unlock()

	a.sendWebhookNotification(result)
	return result, err
}

// hunt is the body of Hunt. It returns nil when the hunt ran to completion and
// the context error when it was cancelled. cp, when set, is a checkpoint to
// resume from: recon, hypothesis and exploration are skipped and scanning
// continues at the URL where the previous run stopped.
func (a *BountyAgent) hunt(
	ctx context.Context,
	target targets.Target,
	result *HuntResult,
	cp *HuntCheckpoint,
	start time.Time,
	emit func(HuntStatus, string),
	emitData func(HuntStatus, string, string),
) error {
	rateLimiter := newRateLimiter(a.config.RateLimit)
	inScope := func(u string) bool { return urlInScope(target, u) }

	if a.config.HuntTimeoutMinutes > 0 {
		emit(StatusRecon, fmt.Sprintf("Hunt timeout: %d minutes", a.config.HuntTimeoutMinutes))
	}
	ledger := a.Ledger()
	if a.config.MaxRequests > 0 {
		emit(StatusRecon, fmt.Sprintf("Request budget: %d discovery requests", a.config.MaxRequests))
	}
	if file := ledger.Summary().File; file != "" {
		emit(StatusRecon, "Request ledger: "+file)
	}
	a.prepareRoles(ctx, emit)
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

	var allURLs []string
	var techStack map[string]string
	var aiFindings []scanner.Finding
	var allFindings []scanner.Finding
	scanStart := 0
	scanDone := false

	if cp != nil {
		allURLs = cp.CrawledURLs
		allFindings = cp.AllFindings
		result.CrawledURLs = cp.CrawledURLs
		result.RawFindings = cp.AllFindings
		result.ValidatedFindings = cp.Validated
		result.Endpoints = summarizeEndpoints(allURLs, 50)
		if HuntStatus(cp.LastPhase) == StatusScan {
			scanStart = cp.ScanIndex
		} else {
			scanDone = true
		}
		emit(StatusRecon, fmt.Sprintf("Resuming from checkpoint (%s, saved %s): %d URLs, %d findings so far",
			cp.LastPhase, cp.Timestamp.Format("15:04"), len(allURLs), len(allFindings)))
	}

	if cp == nil {
		// PHASE 1: RECON
		emit(StatusRecon, fmt.Sprintf("Starting recon on %s (%d seed URLs)", target.Name, len(target.URLs)))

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
			if !inScope(seedURL) {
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
					if inScope(u) {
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
						emitData(StatusRecon, fmt.Sprintf("Discovered subdomain: %s", sub), sub)
					},
					ScopeCheck: inScope,
				}
				reconResult, reconErr := recon.Run(ctx, reconCfg)
				if reconErr != nil {
					emit(StatusRecon, fmt.Sprintf("Subdomain enum error: %v (continuing)", reconErr))
				} else if reconResult != nil {
					for _, sub := range reconResult.Subdomains {
						subURL := "https://" + sub
						if inScope(subURL) && !contains(allURLs, subURL) {
							allURLs = append(allURLs, subURL)
						}
					}
					for _, host := range reconResult.LiveHosts {
						if inScope(host.URL) && !contains(allURLs, host.URL) {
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
				if inScope(jsURL) && !contains(allURLs, jsURL) {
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
			emit(StatusDone, "No in-scope URLs found — hunt complete")
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// APPROVAL GATE: recon only mapped the target. Everything after this
		// point probes it, so this is where an operator who asked to review
		// the plan gets to see it.
		if a.config.RequireApproval {
			if err := a.awaitApproval(ctx, allURLs, emitData); err != nil {
				return err
			}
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
				} else {
					reason := "the model gave no answer"
					if hypothesisResult.Error != "" {
						reason = hypothesisResult.Error
					}
					emit(StatusHypothesis, "AI hypothesis and exploration skipped ("+truncate(reason, 200)+") — proceeding with scanner-only mode")
				}
			} else {
				emit(StatusHypothesis, "AI provider not available — proceeding with scanner-only mode")
			}
		} else {
			emit(StatusHypothesis, "No AI registry — proceeding with scanner-only mode")
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		// PHASE 3: EXPLORE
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

				// The model can name any URL; only keep findings on in-scope ones so
				// validators never send traffic to a host outside the program.
				for _, f := range extractFindingsFromSteps(exploreResult.Steps, target.Name) {
					if inScope(f.URL) {
						aiFindings = append(aiFindings, f)
					} else {
						emit(StatusExplore, fmt.Sprintf("Dropped out-of-scope AI finding at %s", f.URL))
					}
				}

				if len(aiFindings) > 0 && a.validators != nil {
					emit(StatusValidate, fmt.Sprintf("Validating %d AI-discovered findings...", len(aiFindings)))
					for _, f := range aiFindings {
						rateLimiter.Wait(ctx)
						_ = ledger.Spend(LedgerValidate, "", f.URL, f.CheckName)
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

	} // end of phases skipped when resuming

	if ctx.Err() != nil {
		if len(allURLs) > 0 {
			a.saveCheckpoint(target.ID, result, StatusScan, allURLs, append(allFindings, aiFindings...), 0)
		}
		return ctx.Err()
	}

	// PHASE 4: SCAN
	scanLimit := a.config.ScanLimit
	if scanLimit <= 0 {
		scanLimit = 100
	}
	if len(allURLs) < scanLimit {
		scanLimit = len(allURLs)
	}

	if scanStart > scanLimit {
		scanStart = scanLimit
	}

	allFindings = append(allFindings, aiFindings...)

	seenFindings := make(map[string]bool)
	for _, f := range allFindings {
		seenFindings[f.URL+"|"+f.CheckName] = true
	}
	for _, vf := range result.ValidatedFindings {
		key := vf.Finding.URL + "|" + vf.Finding.CheckName
		seenFindings[key] = true
	}

	scannerCount := 0
	scanErrors := 0
	if a.scanner == nil {
		emit(StatusScan, "No scanner configured — skipping active scan")
		scanDone = true
	} else if !scanDone {
		emit(StatusScan, fmt.Sprintf("Scanning %d/%d endpoints with profile %q...", scanLimit-scanStart, len(allURLs), a.config.ScanProfile))
	}
	for i := scanStart; i < scanLimit && !scanDone; i++ {
		targetURL := allURLs[i]
		rateLimiter.Wait(ctx)

		if ctx.Err() != nil {
			result.RawFindings = allFindings
			a.saveCheckpoint(target.ID, result, StatusScan, allURLs, allFindings, i)
			return ctx.Err()
		}

		if err := ledger.Spend(LedgerScan, "", targetURL, a.config.ScanProfile); err != nil {
			emit(StatusScan, fmt.Sprintf("Request budget of %d reached — %d endpoints left unscanned", a.config.MaxRequests, scanLimit-i))
			break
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
				scannerCount++
			}
		}
	}

	if scanErrors > 0 {
		emit(StatusScan, fmt.Sprintf("Scan errors: %d/%d URLs failed", scanErrors, scanLimit))
	}

	// PHASE 4.5: NUCLEI
	nucleiCount := 0
	if a.config.NucleiEnabled && !scanDone {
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
				if ctx.Err() != nil {
					break
				}
				if ledger.Spend(LedgerNuclei, "", allURLs[i], "") != nil {
					emit(StatusScan, "Request budget reached — stopping Nuclei")
					break
				}
				targetURL := allURLs[i]
				nucFindings := nucleiBridge.Run(ctx, targetURL, nil)
				for _, f := range nucFindings {
					key := f.URL + "|" + f.CheckName
					if !seenFindings[key] {
						seenFindings[key] = true
						allFindings = append(allFindings, f)
						nucleiCount++
					}
				}
			}
			emit(StatusScan, fmt.Sprintf("Nuclei: %d CVE findings", nucleiCount))
		} else {
			emit(StatusScan, "Nuclei not installed — skipping CVE scan")
		}
	}

	result.RawFindings = allFindings
	emit(StatusScan, fmt.Sprintf("Scan complete: %d raw findings (%d AI, %d scanner, %d Nuclei)",
		len(allFindings), len(aiFindings), scannerCount, nucleiCount))

	if ctx.Err() != nil {
		a.saveCheckpoint(target.ID, result, StatusValidate, allURLs, allFindings, scanLimit)
		return ctx.Err()
	}

	// PHASE 4.6: AUTH DIFFERENTIAL
	authLimit := a.config.AuthLimit
	if authLimit <= 0 {
		authLimit = 50
	}
	if len(allURLs) < authLimit {
		authLimit = len(allURLs)
	}

	if len(target.Auth) >= 2 && !scanDone {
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

	// Only now is the raw set complete: the auth differential finds access
	// control issues on targets where the scanner found nothing.
	if len(allFindings) == 0 {
		emit(StatusDone, "No findings from scanning — hunt complete")
		a.clearCheckpoint(target.ID)
		return nil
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
			emit(StatusDone, "All findings filtered by exclude rules — hunt complete")
			a.clearCheckpoint(target.ID)
			return nil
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

	var unvalidated []scanner.Finding
	if a.validators == nil {
		emit(StatusValidate, "No validators configured — findings cannot be confirmed")
		unvalidated = newFindings
		newFindings = nil
	}
	noValidator := make(map[string]int) // check name → findings no validator handles
	if len(newFindings) > 0 {
		emit(StatusValidate, fmt.Sprintf("Validating %d active scan findings...", len(newFindings)))
		for _, f := range newFindings {
			rateLimiter.Wait(ctx)
			if ctx.Err() != nil {
				a.saveCheckpoint(target.ID, result, StatusValidate, allURLs, allFindings, scanLimit)
				return ctx.Err()
			}

			_ = ledger.Spend(LedgerValidate, "", f.URL, f.CheckName)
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
			} else {
				unvalidated = append(unvalidated, f)
				if a.validators.CanValidate(f) {
					emit(StatusValidate, fmt.Sprintf("NOT CONFIRMED: %s at %s (%s, the validator could not reproduce it)", f.CheckName, f.URL, f.Severity))
				} else {
					noValidator[f.CheckName]++
				}
				if a.knowledge != nil {
					_ = a.knowledge.RecordAttackPattern(dominantTech(techStack), f.CheckName, false)
				}
			}
		}
	}
	if len(noValidator) > 0 {
		checks := make([]string, 0, len(noValidator))
		for name, n := range noValidator {
			checks = append(checks, fmt.Sprintf("%s ×%d", name, n))
		}
		sort.Strings(checks)
		emit(StatusValidate, "NOT CONFIRMED (no validator handles these checks): "+strings.Join(checks, ", "))
	}
	emit(StatusValidate, fmt.Sprintf("Validation complete: %d/%d findings confirmed",
		len(result.ValidatedFindings), len(allFindings)))
	if a.config.ValidationRequired && len(unvalidated) > 0 {
		emit(StatusValidate, fmt.Sprintf("%d unconfirmed findings are kept in the raw findings but not reported (--report-unconfirmed or 'Report unconfirmed findings' reports them)", len(unvalidated)))
	}

	if !a.config.ValidationRequired && len(unvalidated) > 0 {
		// Validation is advisory in this mode: unconfirmed findings continue to
		// critique and reporting, clearly marked as not validated.
		for _, f := range unvalidated {
			result.ValidatedFindings = append(result.ValidatedFindings, ValidatedFinding{
				Finding:    f,
				Validation: validator.ValidationResult{Validated: false, Evidence: "not confirmed by a deterministic validator"},
			})
		}
		emit(StatusValidate, fmt.Sprintf("Validation not required: carrying %d unconfirmed findings forward", len(unvalidated)))
	}

	if len(result.ValidatedFindings) == 0 {
		emit(StatusDone, "No findings passed deterministic validation — hunt complete (zero false positives)")
		a.clearCheckpoint(target.ID)
		return nil
	}

	// PHASE 5.5: CHAIN COMPOSE
	composer := NewChainComposer()
	chains := composer.Compose(result.ValidatedFindings)
	if len(chains) > 0 && a.validators != nil {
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
			if ctx.Err() != nil {
				// Partial critiques are discarded; the resumed run redoes them.
				result.CritiquedFindings = nil
				a.saveCheckpoint(target.ID, result, StatusCritique, allURLs, allFindings, scanLimit)
				return ctx.Err()
			}

			_ = ledger.Spend(LedgerCritique, "", vf.Finding.URL, vf.Finding.CheckName)
			critique := a.critiqueFinding(ctx, vf.Finding, inScope)
			result.CritiquedFindings = append(result.CritiquedFindings, CritiquedFinding{
				Finding:    vf.Finding,
				Validation: vf.Validation,
				Critique:   critique,
			})

			if critique.Reproduced && critique.AIReviewed {
				emit(StatusCritique, fmt.Sprintf("CRITIQUE PASSED: %s at %s reproduced over HTTP and confirmed by an independent model",
					vf.Finding.CheckName, vf.Finding.URL))
			} else if critique.Reproduced {
				emit(StatusCritique, fmt.Sprintf("CRITIQUE PASSED: %s at %s reproduced over HTTP (no AI review: %s)",
					vf.Finding.CheckName, vf.Finding.URL, critique.AISkipped))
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

	// confirmed holds indexes into result.CritiquedFindings, so PoCs generated
	// below land on the findings the caller reads back.
	var confirmed []int
	for i, cf := range result.CritiquedFindings {
		if cf.Critique.Reproduced {
			confirmed = append(confirmed, i)
		}
	}

	emit(StatusCritique, fmt.Sprintf("Critique complete: %d/%d findings survived",
		len(confirmed), len(result.ValidatedFindings)))

	// The severity floor applies before any report is written or submitted.
	if a.config.MinSeverity != "" && len(confirmed) > 0 {
		minLevel := severityLevel(a.config.MinSeverity)
		var kept []int
		for _, i := range confirmed {
			if severityLevel(string(result.CritiquedFindings[i].Finding.Severity)) >= minLevel {
				kept = append(kept, i)
			}
		}
		if len(kept) < len(confirmed) {
			emit(StatusReport, fmt.Sprintf("Severity filter >= %s: %d/%d findings retained", a.config.MinSeverity, len(kept), len(confirmed)))
			confirmed = kept
		}
	}

	if ctx.Err() != nil {
		result.CritiquedFindings = nil
		a.saveCheckpoint(target.ID, result, StatusCritique, allURLs, allFindings, scanLimit)
		return ctx.Err()
	}

	// PHASE 6.5: PoC GENERATION
	if a.aiRegistry != nil {
		pocProvider := a.aiRegistry.Get(a.config.RoleProvider("security"))
		if pocProvider != nil {
			emit(StatusReport, fmt.Sprintf("Generating PoC reports for %d findings...", len(confirmed)))

			for _, i := range confirmed {
				if ctx.Err() != nil {
					break
				}
				cf := &result.CritiquedFindings[i]
				pocCtx := ai.POCContext{
					Finding:    cf.Finding,
					Validation: cf.Validation.Evidence,
					Evidence:   cf.Critique.Evidence,
				}

				pocReport, pocErr := ai.GeneratePOC(ctx, pocProvider, pocCtx)
				if pocErr != nil {
					emit(StatusReport, fmt.Sprintf("PoC generation failed for %s: %v", cf.Finding.CheckName, pocErr))
				} else if pocReport != nil {
					pocReport.CritiqueVerified = cf.Critique.Reproduced
					cf.POC = pocReport
					emit(StatusReport, fmt.Sprintf("PoC generated: %s", cf.Finding.CheckName))
				}
			}
		}
	}

	// PHASE 7: REPORT
	emit(StatusReport, fmt.Sprintf("Generating %d reports...", len(confirmed)))

	platformName := target.Platform.Platform
	if platformName == "" {
		platformName = "generic"
	}

	// reportFindings[n] is the finding result.Reports[n] was written from.
	// One report per check, endpoint and parameter: the same flaw found with
	// several payloads is one vulnerability.
	var reportFindings []scanner.Finding
	reported := make(map[string]bool)
	for _, i := range confirmed {
		cf := result.CritiquedFindings[i]
		key := reportKey(cf.Finding)
		if reported[key] {
			continue
		}
		reported[key] = true
		report := generateReport(target, cf)
		qualityScore := scoreReportQuality(cf)
		emit(StatusReport, fmt.Sprintf("Report: %s (quality: %.0f%%)", truncate(report.Title, 80), qualityScore*100))
		result.Reports = append(result.Reports, report)
		reportFindings = append(reportFindings, cf.Finding)
	}

	// PHASE 8: DUPLICATE CHECK + SUBMIT
	if a.config.AutoSubmit && a.platforms != nil && ctx.Err() == nil {
		platform, err := a.platforms.Default()
		if err != nil {
			emit(StatusReport, fmt.Sprintf("Auto-submit skipped — no default platform configured: %v", err))
		} else {
			for i := range result.Reports {
				if ctx.Err() != nil {
					break
				}
				if a.config.DuplicateCheck {
					dupCheck, dupErr := bounty.CheckDuplicate(ctx, platform, &result.Reports[i])
					if dupErr == nil && dupCheck.IsDuplicate {
						emit(StatusReport, fmt.Sprintf("DUPLICATE DETECTED: %s (confidence: %.0f%%) — skipping submission",
							result.Reports[i].Title, dupCheck.Confidence*100))
						if dupCheck.Reason != "" {
							emit(StatusReport, fmt.Sprintf("  Reason: %s", dupCheck.Reason))
						}
						if a.knowledge != nil {
							_ = a.knowledge.UpdateStatus(target.ID, reportFindings[i].URL, reportFindings[i].CheckName, "duplicate", dupCheck.Reason)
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
					_ = a.knowledge.UpdateStatus(target.ID, reportFindings[i].URL, reportFindings[i].CheckName, "submitted", "")
				}
			}
		}
	} else if len(result.Reports) > 0 {
		emit(StatusReport, fmt.Sprintf("%d reports ready for human review (formatted for %s)", len(result.Reports), platformName))
	}

	emit(StatusDone, fmt.Sprintf("Hunt complete in %s: %d raw → %d validated → %d confirmed → %d reports",
		time.Since(start).Round(time.Second), len(allFindings),
		len(result.ValidatedFindings), len(confirmed), len(result.Reports)))

	// The hunt finished: nothing left to resume.
	a.clearCheckpoint(target.ID)
	return nil
}

// awaitApproval publishes the plan and blocks until the operator decides, the
// hunt is stopped, or it times out. Rejecting cancels the hunt.
func (a *BountyAgent) awaitApproval(ctx context.Context, urls []string, emitData func(HuntStatus, string, string)) error {
	a.mu.Lock()
	ch := a.approval
	cancel := a.cancel
	a.mu.Unlock()
	if ch == nil {
		return nil
	}

	scanLimit := a.config.ScanLimit
	if scanLimit <= 0 {
		scanLimit = 100
	}
	if len(urls) < scanLimit {
		scanLimit = len(urls)
	}
	plan := struct {
		URLs        []string `json:"urls"`
		TotalURLs   int      `json:"total_urls"`
		ScanLimit   int      `json:"scan_limit"`
		ScanProfile string   `json:"scan_profile"`
		Nuclei      bool     `json:"nuclei"`
		AIExplore   bool     `json:"ai_explore"`
		MaxRequests int      `json:"max_requests"`
	}{
		URLs: urls[:scanLimit], TotalURLs: len(urls), ScanLimit: scanLimit,
		ScanProfile: a.config.ScanProfile, Nuclei: a.config.NucleiEnabled,
		AIExplore: a.aiRegistry != nil, MaxRequests: a.config.MaxRequests,
	}
	data, _ := json.Marshal(plan)
	emitData(StatusAwaitingApproval,
		fmt.Sprintf("Awaiting approval: %d endpoints to test with profile %q", scanLimit, a.config.ScanProfile),
		string(data))

	select {
	case <-ctx.Done():
		return ctx.Err()
	case ok := <-ch:
		if ok {
			emitData(StatusRecon, "Plan approved — continuing", "")
			return nil
		}
		emitData(StatusStopped, "Plan rejected — no attack traffic was sent", "")
		if cancel != nil {
			cancel()
		}
		return context.Canceled
	}
}

// checkpointMaxAge bounds how old a checkpoint may be and still be resumed;
// a target changes too much over days for old crawl data to be worth reusing.
const checkpointMaxAge = 24 * time.Hour

// InScope reports whether traffic to rawURL is allowed for target. Callers that
// hand tools to the agent's models use it to confine those tools to the target.
func InScope(target targets.Target, rawURL string) bool {
	return urlInScope(target, rawURL)
}

// urlInScope reports whether the agent may send traffic to rawURL.
//
// A target with explicit in-scope patterns is governed by them. A target
// without any is limited to the hosts of its seed URLs and their subdomains —
// crawling and JavaScript analysis surface plenty of third-party URLs (CDNs,
// analytics, SSO providers) that must never be scanned just because no scope
// was written down. Out-of-scope patterns always apply.
func urlInScope(target targets.Target, rawURL string) bool {
	if !target.Scope.IsInScope(rawURL) {
		return false
	}
	if len(target.Scope.InScope) > 0 {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, seed := range target.URLs {
		su, err := url.Parse(seed)
		if err != nil || su.Hostname() == "" {
			continue
		}
		seedHost := strings.ToLower(su.Hostname())
		if host == seedHost || strings.HasSuffix(host, "."+seedHost) {
			return true
		}
	}
	return false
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
			if scriptURL == "" || seen[scriptURL] || !urlInScope(target, scriptURL) {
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
				if !seen[jsURL] && urlInScope(target, jsURL) {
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
	TargetID    string             `json:"target_id"`
	LastPhase   string             `json:"last_phase"`
	CrawledURLs []string           `json:"crawled_urls"`
	AllFindings []scanner.Finding  `json:"all_findings"`
	Validated   []ValidatedFinding `json:"validated"`
	// ScanIndex is the index of the next URL to scan when LastPhase is "scan".
	ScanIndex int       `json:"scan_index"`
	Timestamp time.Time `json:"timestamp"`
}

func (c *HuntCheckpoint) canResume() bool {
	switch HuntStatus(c.LastPhase) {
	case StatusScan, StatusValidate, StatusChainCompose, StatusCritique, StatusReport:
		return len(c.CrawledURLs) > 0
	}
	return false
}

func sanitizeCheckpointID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "target"
	}
	return b.String()
}

func checkpointPath(targetID string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "checkpoints", sanitizeCheckpointID(targetID)+".json")
}

func (a *BountyAgent) saveCheckpoint(targetID string, result *HuntResult, phase HuntStatus, urls []string, findings []scanner.Finding, scanIndex int) {
	if !a.config.CheckpointEnabled {
		return
	}
	path := checkpointPath(targetID)
	os.MkdirAll(filepath.Dir(path), 0700)

	cp := HuntCheckpoint{
		TargetID:    targetID,
		LastPhase:   string(phase),
		CrawledURLs: urls,
		AllFindings: findings,
		Validated:   result.ValidatedFindings,
		ScanIndex:   scanIndex,
		Timestamp:   time.Now(),
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0600)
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
	_ = os.Remove(checkpointPath(targetID))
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

		if !a.detectAuthzBypass(targetURL, highBody, highStatus, lowBody, lowStatus) {
			continue
		}

		// A page that an anonymous visitor gets too is public, not an access
		// control failure. Without this baseline every static page that looks
		// the same to both users was reported as high-severity BOLA.
		anonBody, anonStatus, anonErr := a.fetchWithHeaders(ctx, client, targetURL, nil)
		if anonErr == nil && a.detectAuthzBypass(targetURL, highBody, highStatus, anonBody, anonStatus) {
			continue
		}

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
			PoC: authDiffPoC(lowPrivHeaders, targetURL),
		})
	}

	return findings
}

func (a *BountyAgent) fetchWithHeaders(ctx context.Context, client *http.Client, url string, headers map[string]string) (string, int, error) {
	if err := a.Ledger().Spend(LedgerAuthDiff, "GET", url, ""); err != nil {
		return "", 0, err
	}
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

// authDiffPoC builds the curl command that reproduces the low-privilege
// request, with every header of the profile in a stable order and sensitive
// credential values redacted so live tokens are never leaked into reports.
func authDiffPoC(headers map[string]string, targetURL string) string {
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("curl")
	for _, k := range names {
		val := headers[k]
		if isSensitiveHeaderName(k) {
			val = "<REDACTED>"
		}
		fmt.Fprintf(&b, " -H '%s: %s'", k, val)
	}
	fmt.Fprintf(&b, " '%s'", targetURL)
	return b.String()
}

func isSensitiveHeaderName(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	return l == "authorization" || l == "cookie" || l == "proxy-authorization" ||
		strings.Contains(l, "token") || strings.Contains(l, "api-key") ||
		strings.Contains(l, "apikey") || strings.Contains(l, "secret")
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

// reportKey identifies the vulnerability a finding describes: its check, the
// endpoint without query string, and the parameter.
func reportKey(f scanner.Finding) string {
	endpoint := f.URL
	if u, err := url.Parse(f.URL); err == nil {
		u.RawQuery, u.Fragment = "", ""
		endpoint = u.String()
	}
	return f.CheckName + "|" + endpoint + "|" + f.Parameter
}
