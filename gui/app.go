package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/loudmumble/pry/pkg/ai"
	"github.com/loudmumble/pry/pkg/bounty"
	"github.com/loudmumble/pry/pkg/bountyagent"
	"github.com/loudmumble/pry/pkg/crawler"
	"github.com/loudmumble/pry/pkg/dom"
	"github.com/loudmumble/pry/pkg/interactsh"
	"github.com/loudmumble/pry/pkg/logger"
	"github.com/loudmumble/pry/pkg/macro"
	"github.com/loudmumble/pry/pkg/mcp"
	"github.com/loudmumble/pry/pkg/notebook"
	"github.com/loudmumble/pry/pkg/pipeline"
	"github.com/loudmumble/pry/pkg/project"
	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/loudmumble/pry/pkg/recon"
	"github.com/loudmumble/pry/pkg/report"
	"github.com/loudmumble/pry/pkg/scanner"
	"github.com/loudmumble/pry/pkg/sequencer"
	"github.com/loudmumble/pry/pkg/targets"
	"github.com/loudmumble/pry/pkg/toolbridge"
	"github.com/loudmumble/pry/pkg/toolchain"
	"github.com/loudmumble/pry/pkg/tracker"
	"github.com/loudmumble/pry/pkg/validator"
	"github.com/loudmumble/pry/pkg/version"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"pry-gui/internal/dominvader"
	"pry-gui/internal/turbo"

	"pry-gui/internal/bcheck"
	"pry-gui/internal/extensions"
	"pry-gui/internal/marketplace"
	"pry-gui/internal/wordlists"
)

// ProxyStatus holds the current proxy state for the frontend.
type ProxyStatus struct {
	Running          bool   `json:"running"`
	Port             int    `json:"port"`
	Addr             string `json:"addr"`
	InterceptEnabled bool   `json:"intercept_enabled"`
	RequestCount     int64  `json:"request_count"`
}

// HistorySearchFilter defines search criteria for HTTP history.
type HistorySearchFilter struct {
	Query     string `json:"query"`
	Method    string `json:"method"`
	Host      string `json:"host"`
	MinStatus int    `json:"min_status"`
	MaxStatus int    `json:"max_status"`
	Body      string `json:"body"`
}

// InterceptQueueItem is a queued intercepted request awaiting a decision.
type InterceptQueueItem struct {
	ID        string              `json:"id"`
	Entry     *proxy.RequestEntry `json:"entry"`
	Timestamp time.Time           `json:"timestamp"`
}

type interceptPending struct {
	entry    *proxy.RequestEntry
	decision chan proxy.InterceptDecision
}

type responseInterceptPending struct {
	entry    *proxy.RequestEntry
	decision chan proxy.ResponseInterceptDecision
}

type ResponseInterceptQueueItem struct {
	ID        string              `json:"id"`
	Entry     *proxy.RequestEntry `json:"entry"`
	Timestamp time.Time           `json:"timestamp"`
}

// RepeatRequest holds the parameters for a repeater request.
type RepeatRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	// HeaderList is every header line in editor order, duplicates and casing
	// intact. When present it is used instead of Headers.
	HeaderList        [][2]string `json:"header_list"`
	Body              string      `json:"body"`
	Timeout           int         `json:"timeout"`
	FollowRedirects   bool        `json:"follow_redirects"`
	SameHostRedirects bool        `json:"same_host_redirects"`
	ForceHTTP2        bool        `json:"force_http2"`
}

// RepeatResponse holds the repeater response data.
type RepeatResponse struct {
	Status     int                 `json:"status"`
	StatusText string              `json:"status_text"`
	Protocol   string              `json:"protocol"`
	Headers    map[string][]string `json:"headers"`
	Body       string              `json:"body"`
	DurationMs int64               `json:"duration_ms"`
	Size       int                 `json:"size"`
}

// SmartDecodeResult holds the result of auto-detection decoding.
type SmartDecodeResult struct {
	Detected string `json:"detected"`
	Decoded  string `json:"decoded"`
}

// DiffChunk represents one segment in a text comparison.
type DiffChunk struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ExtensionContextMenuItem mirrors extensions.ContextMenuEntry for the Wails boundary.
type ExtensionContextMenuItem struct {
	Label  string `json:"label"`
	Action string `json:"action"`
}

// ExtensionInfo holds metadata about a loaded extension.
type ExtensionInfo struct {
	ID                string                           `json:"id"`
	Name              string                           `json:"name"`
	Description       string                           `json:"description"`
	Version           string                           `json:"version"`
	Author            string                           `json:"author"`
	Enabled           bool                             `json:"enabled"`
	HasErrors         bool                             `json:"has_errors"`
	Builtin           bool                             `json:"builtin"`
	Path              string                           `json:"path"`
	ContextMenuItems  []ExtensionContextMenuItem       `json:"context_menu_items"`
	HasScannerChecks  bool                             `json:"has_scanner_checks"`
	HasProxyListeners bool                             `json:"has_proxy_listeners"`
	Capabilities      extensions.ExtensionCapabilities `json:"capabilities"`
}

// AppSettings holds user-configurable settings persisted to ~/.pry/settings.json.
type AppSettings struct {
	ProxyAddr       string   `json:"proxy_addr"`
	ProxyPort       int      `json:"proxy_port"`
	ScanConcurrency int      `json:"scan_concurrency"`
	ScanTimeout     int      `json:"scan_timeout"`
	PassiveScan     bool     `json:"passive_scan"`
	OOBServerURL    string   `json:"oob_server_url"`
	AutoFuzz        bool     `json:"auto_fuzz"`
	UpstreamProxy   string   `json:"upstream_proxy"`
	UpstreamType    string   `json:"upstream_type"`
	SSLVerify       bool     `json:"ssl_verify"`
	FollowRedirects bool     `json:"follow_redirects"`
	MaxRedirects    int      `json:"max_redirects"`
	CookieJar       bool     `json:"cookie_jar"`
	SessionTokens   []string `json:"session_tokens"`
	RequestTimeout  int      `json:"request_timeout"`
	MaxConnections  int      `json:"max_connections"`
	DNSMode         string   `json:"dns_mode"`
	CustomDNS       string   `json:"custom_dns"`
	FontSize        int      `json:"font_size"`
	ShowTimestamps  bool     `json:"show_timestamps"`
	AutoScroll      bool     `json:"auto_scroll"`

	// DisableHTTP2 turns off HTTP/2 ALPN negotiation in the intercepting proxy.
	// Stored inverted so that settings files written before the option existed
	// keep HTTP/2 on.
	DisableHTTP2 bool `json:"disable_http2"`
	// HistoryMaxEntries is the retention budget for stored proxy history: the
	// newest N requests are kept and older ones are deleted (highlighted and
	// commented entries are always kept). 0 keeps everything.
	HistoryMaxEntries int `json:"history_max_entries"`
	// IntruderDetailBudgetMB caps the request/response text an open project
	// keeps for Intruder results; the oldest detail is dropped first, while
	// every result row stays listed. 0 keeps everything. Default 1024.
	IntruderDetailBudgetMB int `json:"intruder_detail_budget_mb"`
	// ResponseModifications are the automatic HTML rewrites applied to proxied
	// responses (unhide fields, strip scripts, drop the Secure cookie flag…).
	ResponseModifications proxy.ResponseModifications `json:"response_modifications"`

	InterceptRequests   bool                 `json:"intercept_requests"`
	InterceptResponses  bool                 `json:"intercept_responses"`
	RequestFilterRules  []RequestFilterRule  `json:"request_filter_rules"`
	ResponseFilterRules []ResponseFilterRule `json:"response_filter_rules"`

	LogTraffic        bool   `json:"log_traffic"`
	LogPath           string `json:"log_path"`
	LogFormat         string `json:"log_format"`
	MaxLogSize        int    `json:"max_log_size"`
	LogRequestBodies  bool   `json:"log_request_bodies"`
	LogResponseBodies bool   `json:"log_response_bodies"`

	MacroExecution     bool   `json:"macro_execution"`
	MacroStepTimeout   int    `json:"macro_step_timeout"`
	MacroCookieJarPath string `json:"macro_cookie_jar_path"`

	DomAutoApply      bool   `json:"dom_auto_apply"`
	DomDefaultRuleset string `json:"dom_default_ruleset"`

	TrackerDBPath         string `json:"tracker_db_path"`
	TrackerAutoOpen       bool   `json:"tracker_auto_open"`
	TrackerSeverityFilter string `json:"tracker_severity_filter"`

	CrawlerMaxDepth      int    `json:"crawler_max_depth"`
	CrawlerMaxPages      int    `json:"crawler_max_pages"`
	CrawlerConcurrency   int    `json:"crawler_concurrency"`
	CrawlerUserAgent     string `json:"crawler_user_agent"`
	CrawlerRespectRobots bool   `json:"crawler_respect_robots"`

	ExtensionsDirs           []string `json:"extensions_dirs"`
	ExtensionsAutoUpdate     bool     `json:"extensions_auto_update"`
	ExtensionsMarketplaceURL string   `json:"extensions_marketplace_url"`

	IntruderAttackType  string `json:"intruder_attack_type"`
	IntruderThrottle    int    `json:"intruder_throttle"`
	IntruderConcurrency int    `json:"intruder_concurrency"`

	ReportOutputDir        string `json:"report_output_dir"`
	ReportTemplate         string `json:"report_template"`
	ReportExecutiveSummary bool   `json:"report_executive_summary"`

	FindingsLimit int `json:"findings_limit"`
}

type RequestFilterRule struct {
	Enabled     bool   `json:"enabled"`
	Method      string `json:"method"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	ContentType string `json:"contentType"`
	// Regex: host and path are regular expressions instead of substrings.
	Regex bool `json:"regex"`
	// Extensions: comma-separated file extensions the path must end in.
	Extensions string `json:"extensions"`
	// Skip: requests matching this rule are never held.
	Skip bool `json:"skip"`
}

type ResponseFilterRule struct {
	Enabled     bool   `json:"enabled"`
	StatusFrom  int    `json:"statusFrom"`
	StatusTo    int    `json:"statusTo"`
	ContentType string `json:"contentType"`
}

// App is the main application struct bound to the Wails frontend.
type App struct {
	ctx context.Context

	mu           sync.RWMutex
	proxyInst    *proxy.Proxy
	ca           *proxy.CA
	historyDB    *proxy.HistoryDB
	matchReplace *proxy.MatchReplaceEngine
	scope        *proxy.Scope

	fidelityMu sync.RWMutex
	fidelity   proxyFidelityState

	interceptMu    sync.Mutex
	interceptQueue map[string]*interceptPending
	interceptSeq   int

	responseInterceptMu    sync.Mutex
	responseInterceptQueue map[string]*responseInterceptPending
	responseInterceptSeq   int

	passiveScan bool
	autoFuzz    bool
	attacks     map[string]context.CancelFunc
	attacksMu   sync.Mutex

	intruderResults map[string]map[int]proxy.IntruderResult
	// intruderResultOrder tracks insertion order per attack so the retained
	// full-detail map can be bounded with FIFO eviction, preventing OOM on
	// very large attacks (each entry can hold a multi-MB request/response).
	intruderResultOrder map[string][]int
	intruderResultsMu   sync.RWMutex

	extRegistry  *extensions.ExtensionRegistry
	marketClient *marketplace.Client
	bchecks      []*bcheck.BCheck

	logger      *logger.Logger
	projectFile *project.ProjectFile
	projectMu   sync.Mutex

	tracker      *tracker.Tracker
	trackerMu    sync.Mutex
	notebook     *notebook.Notebook
	notebookMu   sync.Mutex
	macroHandler *macro.SessionHandler
	settings     AppSettings

	bcheckMu      sync.RWMutex
	bcheckEnabled map[string]bool
	bcheckFiles   map[string]string

	collaborator   *interactsh.Client
	collaboratorMu sync.Mutex

	domRules     []dom.Rule
	domRulesMu   sync.Mutex
	domNextID    int
	domRulesPath string

	aiRegistry *ai.Registry
	aiAgent    *ai.Agent
	aiTracer   *ai.TraceLogger

	turboMu     sync.Mutex
	turboCancel context.CancelFunc

	wsIntruderMu     sync.Mutex
	wsIntruderCancel context.CancelFunc

	activeScanners    map[string]*scanner.Scanner
	activeScanCancels map[string]context.CancelFunc
	scannerMu         sync.Mutex
	scanCancelMu      sync.Mutex

	// MCP server — TCP transport on 127.0.0.1:9876 via ServeTCP()
	mcpMu      sync.Mutex
	mcpCancel  context.CancelFunc
	mcpRunning bool

	// Auto-investigate on findings
	autoInvestigateMu       sync.RWMutex
	autoInvestigateSeverity string // "disabled", "critical", "high", "medium", "low"
	aiInvestigateSem        chan struct{}

	// SysReptor integration
	sysReptorMu     sync.RWMutex
	sysReptorConfig SysReptorConfig

	// Toolchain integrations (Burrow, Wraith, Scry)
	toolchainMu     sync.RWMutex
	toolchainConfig toolchain.ToolchainConfig

	// Bug bounty platform
	bountyTargets *targets.TargetStore
	bountyAgent   *bountyagent.BountyAgent
	bountyMu      sync.Mutex
	bountyResult  *bountyagent.HuntResult

	// Passive triage observer
	triageEngine *passiveTriageEngine
}

// NewApp creates a new App application struct.
func NewApp() *App {
	return &App{
		interceptQueue:          make(map[string]*interceptPending),
		responseInterceptQueue:  make(map[string]*responseInterceptPending),
		attacks:                 make(map[string]context.CancelFunc),
		intruderResults:         make(map[string]map[int]proxy.IntruderResult),
		intruderResultOrder:     make(map[string][]int),
		extRegistry:             extensions.NewRegistry(),
		marketClient:            marketplace.NewClient(&extensions.DefaultExtensions),
		logger:                  logger.New(10000),
		bcheckEnabled:           make(map[string]bool),
		bcheckFiles:             make(map[string]string),
		activeScanners:          make(map[string]*scanner.Scanner),
		activeScanCancels:       make(map[string]context.CancelFunc),
		autoInvestigateSeverity: "disabled",
		aiInvestigateSem:        make(chan struct{}, 2),
		triageEngine:            newPassiveTriageEngine(200),
	}
}

// startup is called when the app starts.
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx

	// Wire up real-time logger push — fires a Wails event on every new entry
	// so the Logger tab updates instantly without polling.
	a.logger.OnLog = func(entry logger.LogEntry) {
		runtime.EventsEmit(ctx, "logger:entry", entry)
	}

	home, _ := os.UserHomeDir()
	pryDir := filepath.Join(home, ".pry")
	// ~/.pry holds the CA key, captured traffic, session cookies and API
	// keys: keep it private to this user, including on upgrade from a
	// release that created it 0755.
	os.MkdirAll(pryDir, 0700)
	_ = os.Chmod(pryDir, 0700)

	// Initialize CA
	ca, err := proxy.LoadOrCreateCA(pryDir)
	if err != nil {
		runtime.LogErrorf(ctx, "Failed to initialize CA: %v", err)
	} else {
		a.ca = ca
	}

	// Initialize HistoryDB
	db, err := proxy.OpenHistoryDB()
	if err != nil {
		runtime.LogErrorf(ctx, "Failed to open history DB: %v", err)
	} else {
		a.historyDB = db
		go a.historyRetentionLoop(ctx)
	}

	// Initialize MatchReplace engine; rules marked "in scope only" use the
	// current target scope, and saved rules come back from the last session.
	a.matchReplace = proxy.NewMatchReplaceEngine()
	a.matchReplace.SetScope(a.TestScope)
	a.loadMatchReplaceRules()

	// Initialize Scope
	a.scope = proxy.NewScope()

	// Load extensions
	a.extRegistry.API().CollaboratorPayload = func(protocol string) (string, error) {
		a.collaboratorMu.Lock()
		c := a.collaborator
		a.collaboratorMu.Unlock()
		if c == nil || !c.Registered() {
			return "", fmt.Errorf("collaborator not registered")
		}
		return c.GeneratePayload(protocol), nil
	}
	a.extRegistry.API().PollCollaborator = func() ([]map[string]interface{}, error) {
		a.collaboratorMu.Lock()
		c := a.collaborator
		a.collaboratorMu.Unlock()
		if c == nil || !c.Registered() {
			return nil, fmt.Errorf("collaborator not registered")
		}
		interactions, err := c.Poll()
		if err != nil {
			return nil, err
		}
		result := make([]map[string]interface{}, 0, len(interactions))
		for _, ix := range interactions {
			result = append(result, map[string]interface{}{
				"protocol":       ix.Protocol,
				"full_id":        ix.FullID,
				"unique_id":      ix.UniqueID,
				"raw_request":    ix.RawRequest,
				"remote_address": ix.RemoteAddress,
				"timestamp":      ix.Timestamp.Format("2006-01-02T15:04:05Z07:00"),
			})
		}
		return result, nil
	}

	if err := a.extRegistry.LoadDefaults(); err != nil {
		runtime.LogWarningf(ctx, "Failed to load default extensions: %v", err)
	}
	extDir := filepath.Join(pryDir, "extensions")
	if err := a.extRegistry.LoadFromDir(extDir); err != nil {
		runtime.LogWarningf(ctx, "Failed to load user extensions: %v", err)
	}
	// Emit any buffered extension output from startup loading.
	for _, entry := range a.extRegistry.DrainOutputs() {
		runtime.EventsEmit(ctx, "extension:output", map[string]interface{}{
			"id":      "startup",
			"message": entry.Message,
			"level":   entry.Level,
		})
	}

	// Restore extension enablement state across restarts
	statePath := filepath.Join(pryDir, "extensions_state.json")
	if err := a.extRegistry.RestoreState(statePath); err != nil {
		runtime.LogDebugf(ctx, "No previous extension state found or failed to load: %v", err)
	}

	// Wire extension state callbacks so JS extensions can access proxy
	// history, scan issues, and create tracker issues.
	extAPI := a.extRegistry.API()
	extAPI.GetProxyHistory = func(limit int) []map[string]interface{} {
		entries := a.GetHistory(limit, 0)
		result := make([]map[string]interface{}, 0, len(entries))
		for _, e := range entries {
			result = append(result, map[string]interface{}{
				"id":               e.ID,
				"method":           e.Method,
				"url":              e.URL,
				"host":             e.Host,
				"path":             e.Path,
				"status":           e.ResponseStatus,
				"duration_ms":      e.DurationMs,
				"request_body":     string(e.RequestBody),
				"response_body":    string(e.ResponseBody),
				"request_headers":  flattenHeaders(e.RequestHeaders),
				"response_headers": flattenHeaders(e.ResponseHeaders),
			})
		}
		return result
	}
	extAPI.GetScanIssues = func() []map[string]interface{} {
		a.trackerMu.Lock()
		t := a.tracker
		a.trackerMu.Unlock()
		if t == nil {
			return []map[string]interface{}{}
		}
		issues, err := t.ListIssues(tracker.IssueFilter{}, 500, 0)
		if err != nil {
			return []map[string]interface{}{}
		}
		result := make([]map[string]interface{}, 0, len(issues))
		for _, iss := range issues {
			result = append(result, map[string]interface{}{
				"id":          iss.ID,
				"name":        iss.CheckName,
				"severity":    iss.Severity,
				"confidence":  iss.Confidence,
				"url":         iss.URL,
				"description": iss.Description,
				"status":      string(iss.Status),
			})
		}
		return result
	}
	extAPI.GetSiteMap = func() []map[string]interface{} {
		return a.buildSiteMapForExtensions()
	}
	extAPI.CreateIssue = func(title, severity, description, issueURL string) error {
		a.trackerMu.Lock()
		t := a.tracker
		a.trackerMu.Unlock()
		if t == nil {
			return fmt.Errorf("no tracker open")
		}
		return t.CreateIssue(tracker.Issue{
			CheckName:   title,
			Severity:    severity,
			Description: description,
			URL:         issueURL,
			Confidence:  "certain",
		})
	}

	// Per-extension persistent config backed by ~/.pry/extension_config.json
	extConfigPath := filepath.Join(pryDir, "extension_config.json")
	extConfigMu := &sync.Mutex{}
	loadExtConfig := func() map[string]map[string]string {
		data, err := os.ReadFile(extConfigPath)
		if err != nil {
			return make(map[string]map[string]string)
		}
		var cfg map[string]map[string]string
		if json.Unmarshal(data, &cfg) != nil {
			return make(map[string]map[string]string)
		}
		return cfg
	}
	saveExtConfig := func(cfg map[string]map[string]string) error {
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(extConfigPath, data, 0600)
	}
	extAPI.GetStorage = func(extID, key string) string {
		extConfigMu.Lock()
		defer extConfigMu.Unlock()
		cfg := loadExtConfig()
		if m, ok := cfg[extID]; ok {
			return m[key]
		}
		return ""
	}
	extAPI.SetStorage = func(extID, key, value string) error {
		extConfigMu.Lock()
		defer extConfigMu.Unlock()
		cfg := loadExtConfig()
		if cfg[extID] == nil {
			cfg[extID] = make(map[string]string)
		}
		cfg[extID][key] = value
		return saveExtConfig(cfg)
	}

	// Load BChecks
	bcheckDir := filepath.Join(pryDir, "bchecks")
	bchecks, err := bcheck.ParseDir(bcheckDir)
	if err != nil {
		runtime.LogWarningf(ctx, "Failed to load bchecks: %v", err)
	} else {
		a.bchecks = bchecks
	}

	// Build bcheck metadata maps
	a.bcheckMu.Lock()
	for _, bc := range a.bchecks {
		a.bcheckEnabled[bc.Metadata.Name] = true
	}
	bcheckEntries, _ := os.ReadDir(bcheckDir)
	for _, entry := range bcheckEntries {
		if entry.IsDir() {
			continue
		}
		fp := filepath.Join(bcheckDir, entry.Name())
		parsed, perr := bcheck.ParseFile(fp)
		if perr != nil {
			continue
		}
		a.bcheckFiles[parsed.Metadata.Name] = fp
	}
	a.bcheckMu.Unlock()

	// Load persisted settings
	a.settings = a.LoadSettings()
	a.passiveScan = a.settings.PassiveScan
	a.autoFuzz = a.settings.AutoFuzz
	a.applyLogging()
	// Load user-configured extension directories (Settings → Extensions).
	for _, dir := range a.settings.ExtensionsDirs {
		if dir == "" {
			continue
		}
		if err := a.extRegistry.LoadFromDir(dir); err != nil {
			runtime.LogWarningf(ctx, "Failed to load extensions from %s: %v", dir, err)
		}
	}
	// Configure the marketplace remote registry URL if set.
	if a.settings.ExtensionsMarketplaceURL != "" && a.marketClient != nil {
		a.marketClient.SetRemoteURL(a.settings.ExtensionsMarketplaceURL)
	}
	// Auto-update installed extensions against the marketplace if enabled. Runs
	// in the background so a slow/unreachable registry never blocks startup.
	if a.settings.ExtensionsAutoUpdate && a.marketClient != nil {
		go a.autoUpdateExtensions(ctx, filepath.Join(pryDir, "extensions"))
	}
	// Load persisted session-handling rules + macros (Settings → Session Handling).
	a.loadSessionHandling()

	a.domRulesPath = filepath.Join(pryDir, "dom_rules.json")
	// Load the configured default ruleset (Settings → DOM) if set, otherwise the
	// per-project dom_rules.json.
	rulesPath := a.domRulesPath
	if a.settings.DomDefaultRuleset != "" {
		rulesPath = a.settings.DomDefaultRuleset
		if strings.HasPrefix(rulesPath, "~/") {
			if home, herr := os.UserHomeDir(); herr == nil {
				rulesPath = filepath.Join(home, rulesPath[2:])
			}
		}
	}
	if loaded, err := dom.LoadRules(rulesPath); err != nil {
		runtime.LogWarningf(ctx, "Failed to load DOM rules from %s: %v", rulesPath, err)
	} else if loaded != nil {
		a.domRules = loaded
		for _, r := range loaded {
			if r.ID >= a.domNextID {
				a.domNextID = r.ID + 1
			}
		}
	}

	a.aiRegistry = ai.NewRegistry()
	if err := a.aiRegistry.LoadConfig(pryDir); err != nil {
		runtime.LogWarningf(ctx, "Failed to load AI config: %v", err)
	}
	a.aiRegistry.InitProviders()

	// Initialize trace logger for SFT training data collection
	traceDir := filepath.Join(pryDir, "traces")
	a.aiTracer = ai.NewTraceLogger(traceDir, false) // Disabled by default; user toggles on

	// Load SysReptor config
	sysReptorPath := filepath.Join(pryDir, "sysreptor.json")
	if data, err := os.ReadFile(sysReptorPath); err == nil {
		var cfg SysReptorConfig
		if json.Unmarshal(data, &cfg) == nil {
			a.sysReptorConfig = cfg
		}
	}

	// Load toolchain config
	toolchainPath := filepath.Join(pryDir, "toolchain.json")
	if data, err := os.ReadFile(toolchainPath); err == nil {
		var cfg toolchain.ToolchainConfig
		if json.Unmarshal(data, &cfg) == nil {
			a.toolchainConfig = cfg
		}
	} else {
		a.toolchainConfig = toolchain.DefaultConfig()
	}
	// Data Flow → "Marshald agent registration" registers pry on startup.
	if a.toolchainConfig.Marshald.Enabled {
		go func(cfg toolchain.MarshaldConfig) {
			if _, err := toolchain.MarshaldRegisterAll(cfg); err != nil {
				log.Printf("marshald registration: %v", err)
			}
		}(a.toolchainConfig.Marshald)
	}

	// Load auto-investigate severity setting
	autoInvPath := filepath.Join(pryDir, "auto_investigate.json")
	if data, err := os.ReadFile(autoInvPath); err == nil {
		var saved struct {
			Severity string `json:"severity"`
		}
		if json.Unmarshal(data, &saved) == nil && saved.Severity != "" {
			a.autoInvestigateSeverity = saved.Severity
		}
	}

	// Auto-open tracker at default path
	trackerPath := filepath.Join(pryDir, "tracker.db")
	t, err := tracker.OpenTracker(trackerPath)
	if err != nil {
		runtime.LogWarningf(ctx, "Failed to auto-open tracker: %v", err)
	} else {
		a.tracker = t
		runtime.LogInfof(ctx, "Tracker auto-opened at %s", trackerPath)
	}

}

// shutdown is called when the app is closing.
func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	p := a.proxyInst
	a.mu.Unlock()

	if p != nil && p.Running() {
		p.Stop()
	}

	if a.historyDB != nil {
		a.historyDB.Close()
	}

	if a.tracker != nil {
		a.tracker.Close()
	}

	// Cancel all running attacks
	a.attacksMu.Lock()
	for _, cancel := range a.attacks {
		cancel()
	}
	a.attacksMu.Unlock()

	// Cancel TurboIntruder if running
	a.turboMu.Lock()
	if a.turboCancel != nil {
		a.turboCancel()
	}
	a.turboMu.Unlock()

	// Deregister collaborator (OOB) client
	a.collaboratorMu.Lock()
	if a.collaborator != nil {
		a.collaborator.Deregister()
	}
	a.collaboratorMu.Unlock()

	// Close open project file
	a.projectMu.Lock()
	if a.projectFile != nil {
		a.projectFile.Close()
	}
	a.projectMu.Unlock()

	a.mu.RLock()
	settings := a.settings
	a.mu.RUnlock()
	a.SaveSettings(settings)

}

// ========== PROXY CONTROL ==========

// StartProxy creates and starts the intercepting proxy.
func (a *App) StartProxy(addr string, port int, certPath string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.proxyInst != nil && a.proxyInst.Running() {
		return fmt.Errorf("proxy already running")
	}

	opts := []proxy.Option{
		proxy.WithAddr(addr),
		proxy.WithPort(port),
	}
	if a.ca != nil {
		opts = append(opts, proxy.WithCA(a.ca))
	}
	if a.scope != nil {
		opts = append(opts, proxy.WithScope(a.scope))
	}
	if a.matchReplace != nil {
		opts = append(opts, proxy.WithMatchReplace(a.matchReplace))
	}
	if a.historyDB != nil {
		opts = append(opts, proxy.WithHistoryDB(a.historyDB))
	}
	if a.passiveScan {
		opts = append(opts, proxy.WithPassiveScan(true))
	}
	if a.autoFuzz {
		opts = append(opts, proxy.WithAutoFuzz(true))
	}

	// Apply persisted settings to proxy options.
	if a.settings.UpstreamProxy != "" && a.settings.UpstreamType != "none" {
		opts = append(opts, proxy.WithUpstreamProxy(a.settings.UpstreamProxy))
		if a.settings.UpstreamType != "" {
			opts = append(opts, proxy.WithUpstreamProxyType(a.settings.UpstreamType))
		}
	}
	if a.settings.RequestTimeout > 0 {
		opts = append(opts, proxy.WithDialTimeout(time.Duration(a.settings.RequestTimeout)*time.Second))
	}
	if a.settings.MaxConnections > 0 {
		opts = append(opts, proxy.WithMaxIdleConns(a.settings.MaxConnections))
		opts = append(opts, proxy.WithMaxIdleConnsPerHost(a.settings.MaxConnections/10+1))
	}
	if a.settings.SSLVerify {
		opts = append(opts, proxy.WithUpstreamTLSVerify(true))
	}
	if a.settings.DNSMode == "custom" && a.settings.CustomDNS != "" {
		opts = append(opts, proxy.WithDNSServer(a.settings.CustomDNS))
	}
	opts = append(opts,
		proxy.WithHTTP2(!a.settings.DisableHTTP2),
		proxy.WithResponseModifications(a.settings.ResponseModifications),
	)

	p := proxy.New(opts...)
	a.applyProxyFidelity(p)

	p.SetDomRulesHandler(func(requestURL string, body []byte) []byte {
		a.domRulesMu.Lock()
		rules := make([]dom.Rule, len(a.domRules))
		copy(rules, a.domRules)
		a.domRulesMu.Unlock()

		if len(rules) == 0 {
			return body
		}

		result := dom.ApplyRules(string(body), requestURL, rules)
		if len(result.Modifications) > 0 {
			return []byte(result.HTML)
		}
		return body
	})

	// Wire extension request modifiers so JS extensions can mutate
	// request headers and/or body before forwarding. Only enabled extensions run.
	p.SetRequestModHandler(func(entry *proxy.RequestEntry) bool {
		if entry != nil && entry.RequestHeaders != nil {
			expectedToken := a.extRegistry.API().InternalMarkerToken()
			for k, vals := range entry.RequestHeaders {
				if strings.EqualFold(k, "X-Pry-Ext-Internal") {
					matched := expectedToken != "" && len(vals) == 1 && vals[0] == expectedToken
					delete(entry.RequestHeaders, k)
					if matched {
						return true // verified internal extension request; skip re-entering modifiers
					}
					break
				}
			}
		}
		enabledIDs := make(map[string]bool)
		for _, ext := range a.extRegistry.List() {
			if ext.Enabled {
				enabledIDs[ext.ID] = true
			}
		}
		modifiers := a.extRegistry.API().RequestModifiersForEnabled(enabledIDs)
		if len(modifiers) == 0 {
			return false
		}
		modEntry := &extensions.RequestModEntry{
			Headers: entry.RequestHeaders,
			Body:    entry.RequestBody,
		}
		origBody := make([]byte, len(entry.RequestBody))
		copy(origBody, entry.RequestBody)
		origHdrCount := len(entry.RequestHeaders)
		for _, modFn := range modifiers {
			modFn(modEntry)
		}
		entry.RequestHeaders = modEntry.Headers
		entry.RequestBody = modEntry.Body
		modified := !bytes.Equal(origBody, modEntry.Body) || len(modEntry.Headers) != origHdrCount
		return modified
	})

	// Wire extension response modifiers — same pattern as request modifiers.
	p.SetResponseModHandler(func(entry *proxy.RequestEntry) bool {
		enabledIDs := make(map[string]bool)
		for _, ext := range a.extRegistry.List() {
			if ext.Enabled {
				enabledIDs[ext.ID] = true
			}
		}
		modifiers := a.extRegistry.API().ResponseModifiersForEnabled(enabledIDs)
		if len(modifiers) == 0 {
			return false
		}
		modEntry := &extensions.ResponseModEntry{
			Headers: entry.ResponseHeaders,
			Body:    entry.ResponseBody,
		}
		origBody := make([]byte, len(entry.ResponseBody))
		copy(origBody, entry.ResponseBody)
		for _, modFn := range modifiers {
			modFn(modEntry)
		}
		entry.ResponseHeaders = modEntry.Headers
		entry.ResponseBody = modEntry.Body
		return !bytes.Equal(origBody, modEntry.Body)
	})

	// Wire intercept handler
	p.SetInterceptHandler(a.handleIntercept)

	// Wire response intercept handler
	p.SetResponseInterceptHandler(a.handleResponseIntercept)

	// Apply configured intercept filter rules (Settings → Intercept).
	a.applyInterceptFiltersLocked(p)

	// Apply the shared cookie jar setting (Settings → Sessions).
	p.SetCookieJarEnabled(a.settings.CookieJar)

	// Apply the configured initial interception state (Settings → Intercept).
	if a.settings.InterceptRequests {
		p.SetIntercept(true)
	}
	if a.settings.InterceptResponses {
		p.SetResponseIntercept(true)
	}

	// Install the session-handling hook when macro execution is enabled.
	a.applySessionHookLocked(p)

	// Wire history handler so UI updates live
	p.SetHistoryHandler(func(entry *proxy.RequestEntry) {
		evt := map[string]interface{}{
			"id":               entry.ID,
			"method":           entry.Method,
			"url":              entry.URL,
			"host":             entry.Host,
			"path":             entry.Path,
			"protocol":         entry.Protocol,
			"request_headers":  entry.RequestHeaders,
			"request_body":     listBody(entry.RequestBody),
			"response_status":  entry.ResponseStatus,
			"response_headers": entry.ResponseHeaders,
			"response_body":    listBody(entry.ResponseBody),
			"duration_ms":      entry.DurationMs,
			// Bodies beyond historyListBodyLimit are cut here; the UI loads the
			// whole entry with GetEntry when it is opened.
			"request_body_truncated":  len(entry.RequestBody) > historyListBodyLimit,
			"request_body_size":       len(entry.RequestBody),
			"response_body_truncated": len(entry.ResponseBody) > historyListBodyLimit,
			"response_body_size":      len(entry.ResponseBody),
			"timestamp":               entry.Timestamp,
			"is_intercepted":          entry.IsIntercepted,
			"was_modified":            entry.WasModified,
		}
		runtime.EventsEmit(a.ctx, "proxy:request", map[string]interface{}{
			"entry": evt,
		})

		// Feed the cross-tool logger so Logger tab shows all proxy traffic
		a.logger.Log(logger.LogEntry{
			Tool:        "proxy",
			Method:      entry.Method,
			URL:         entry.URL,
			Status:      entry.ResponseStatus,
			Length:      len(entry.ResponseBody),
			Duration:    entry.DurationMs,
			ReqHeaders:  entry.RequestHeaders,
			RespHeaders: entry.ResponseHeaders,
			ReqBody:     entry.RequestBody,
			RespBody:    entry.ResponseBody,
			Timestamp:   entry.Timestamp,
		})
		// Notify extension proxy listeners for every proxied request
		// (registered via callbacks.addProxyListener in JS extensions).
		go func(e *proxy.RequestEntry) {
			reqInfo := extensions.RequestInfo{
				Method:  e.Method,
				URL:     e.URL,
				Host:    e.Host,
				Path:    e.Path,
				Headers: flattenHeaders(e.RequestHeaders),
				Body:    string(e.RequestBody),
			}
			respInfo := extensions.ResponseInfo{
				Status:  e.ResponseStatus,
				Headers: flattenHeaders(e.ResponseHeaders),
				Body:    string(e.ResponseBody),
			}
			issues := a.extRegistry.NotifyProxyListeners(reqInfo, respInfo)
			for _, issue := range issues {
				f := scanner.Finding{
					CheckName:   issue.Name,
					Severity:    scanner.Severity(issue.Severity),
					URL:         e.URL,
					Description: issue.Detail,
				}
				runtime.EventsEmit(a.ctx, "scanner:finding", f)
				a.importFindingToTracker(f)
			}
		}(entry)

		a.mu.RLock()
		passiveScan := a.passiveScan
		a.mu.RUnlock()
		if passiveScan {
			go func(e *proxy.RequestEntry) {
				reqHeaders := flattenHeaders(e.RequestHeaders)
				respHeaders := flattenHeaders(e.ResponseHeaders)
				reqInfo := extensions.RequestInfo{
					Method:  e.Method,
					URL:     e.URL,
					Headers: reqHeaders,
					Body:    string(e.RequestBody),
				}
				respInfo := extensions.ResponseInfo{
					Status:  e.ResponseStatus,
					Headers: respHeaders,
					Body:    string(e.ResponseBody),
				}
				issues := a.extRegistry.RunPassiveScanChecks(reqInfo, respInfo)
				for _, issue := range issues {
					f := scanner.Finding{
						CheckName:   issue.Name,
						Severity:    scanner.Severity(issue.Severity),
						URL:         e.URL,
						Description: issue.Detail,
					}
					runtime.EventsEmit(a.ctx, "scanner:finding", f)
					a.importFindingToTracker(f)
				}

				// Run enabled passive BChecks against the captured proxied response
				a.bcheckMu.RLock()
				var bcheckSnapshot []*bcheck.BCheck
				for _, c := range a.bchecks {
					if enabled, ok := a.bcheckEnabled[c.Metadata.Name]; !ok || enabled {
						bcheckSnapshot = append(bcheckSnapshot, c)
					}
				}
				a.bcheckMu.RUnlock()
				for _, check := range bcheckSnapshot {
					res := bcheck.RunPassiveCheck(check, e.URL, e.Method, string(e.RequestBody), e.ResponseStatus, string(e.ResponseBody), http.Header(e.ResponseHeaders))
					for _, issue := range res.Issues {
						f := scanner.Finding{
							CheckName:   res.CheckName,
							Severity:    scanner.Severity(issue.Severity),
							URL:         e.URL,
							Description: issue.Detail,
						}
						runtime.EventsEmit(a.ctx, "scanner:finding", f)
						a.importFindingToTracker(f)
					}
				}
			}(entry)
		}
		if a.triageEngine != nil {
			for _, sug := range a.triageEngine.Analyze(entry) {
				runtime.EventsEmit(a.ctx, "triage:suggestion", sug)
			}
		}
		getPassiveDiscoveryStore().Ingest(entry)
	})

	// Wire findings handler for passive scan persistence and UI events
	p.SetFindingsHandler(func(findings []scanner.Finding, source string) {
		for _, f := range findings {
			runtime.EventsEmit(a.ctx, "scanner:finding", f)
			a.logger.Log(logFromFinding(f))
		}
	})

	if err := p.Start(); err != nil {
		return err
	}

	a.proxyInst = p
	if a.extRegistry != nil {
		api := a.extRegistry.API()
		api.ShouldMarkInternal = func(rawURL string) bool {
			// If scope enforcement is active and the target is out of scope,
			// Pry transparently forwards / blind-tunnels it without running
			// the request-modifier callback; withhold the internal token so
			// it cannot leak to the destination.
			if a.GetScopeEnforced() && !a.TestScope(rawURL) {
				return false
			}
			return true
		}
		api.SetProxyURL("http://" + proxyDialAddr(addr, port))
	}
	runtime.EventsEmit(a.ctx, "proxy:status", map[string]interface{}{
		"running": true,
		"port":    port,
		"addr":    addr,
	})
	return nil
}

// StopProxy stops the running proxy.
func (a *App) StopProxy() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.proxyInst == nil || !a.proxyInst.Running() {
		return fmt.Errorf("proxy not running")
	}

	err := a.proxyInst.Stop()
	if a.extRegistry != nil {
		a.extRegistry.API().SetProxyURL("")
	}
	runtime.EventsEmit(a.ctx, "proxy:status", map[string]interface{}{
		"running": false,
	})
	return err
}

// GetProxyStatus returns the current proxy status.
// When the proxy has not been started, returns the default configuration
// from the backend config so the frontend always has valid defaults.
func (a *App) GetProxyStatus() ProxyStatus {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.proxyInst == nil {
		// Prefill from the configured default (Settings → Proxy) so the start
		// control reflects the user's chosen port/addr, not just the hardcoded default.
		port := proxy.DefaultProxyPort
		addr := proxy.DefaultProxyAddr
		if a.settings.ProxyPort > 0 {
			port = a.settings.ProxyPort
		}
		if a.settings.ProxyAddr != "" {
			addr = a.settings.ProxyAddr
		}
		return ProxyStatus{
			Port: port,
			Addr: addr,
		}
	}
	return ProxyStatus{
		Running:          a.proxyInst.Running(),
		Port:             a.proxyInst.Port(),
		Addr:             a.proxyInst.Addr(),
		InterceptEnabled: a.proxyInst.InterceptEnabled(),
		RequestCount:     a.proxyInst.RequestCount(),
	}
}

// SetInterceptEnabled toggles request interception.
func (a *App) SetInterceptEnabled(enabled bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.proxyInst != nil {
		a.proxyInst.SetIntercept(enabled)
	}
	if !enabled {
		a.releaseInterceptQueue()
	}
}

// releaseInterceptQueue forwards every request still held in the intercept
// queue. Turning intercept off means "stop holding traffic", so requests that
// were already waiting go through unchanged instead of hanging the client.
func (a *App) releaseInterceptQueue() {
	a.interceptMu.Lock()
	defer a.interceptMu.Unlock()
	for _, pending := range a.interceptQueue {
		select {
		case pending.decision <- proxy.InterceptDecision{Action: proxy.ActionForward}:
		default: // a decision is already on its way
		}
	}
}

// ========== INTERCEPT HANDLER ==========

func (a *App) handleIntercept(entry *proxy.RequestEntry) proxy.InterceptDecision {
	a.interceptMu.Lock()
	a.interceptSeq++
	id := fmt.Sprintf("int-%d-%d", time.Now().UnixMilli(), a.interceptSeq)
	ch := make(chan proxy.InterceptDecision, 1)
	pending := &interceptPending{entry: entry, decision: ch}
	a.interceptQueue[id] = pending
	a.interceptMu.Unlock()

	runtime.EventsEmit(a.ctx, "intercept:queued", InterceptQueueItem{
		ID:        id,
		Entry:     entry,
		Timestamp: time.Now(),
	})

	// Block until a decision is made by the frontend, or the app shuts down.
	var decision proxy.InterceptDecision
	select {
	case decision = <-ch:
	case <-a.ctx.Done():
		decision = proxy.InterceptDecision{Action: proxy.ActionDrop}
	}

	a.interceptMu.Lock()
	delete(a.interceptQueue, id)
	a.interceptMu.Unlock()

	runtime.EventsEmit(a.ctx, "intercept:cleared", id)
	return decision
}

// ========== INTERCEPT QUEUE ==========

// GetInterceptQueue returns all pending intercepted requests.
func (a *App) GetInterceptQueue() []InterceptQueueItem {
	a.interceptMu.Lock()
	defer a.interceptMu.Unlock()

	items := make([]InterceptQueueItem, 0, len(a.interceptQueue))
	for id, pending := range a.interceptQueue {
		items = append(items, InterceptQueueItem{
			ID:        id,
			Entry:     pending.entry,
			Timestamp: pending.entry.Timestamp,
		})
	}
	return items
}

// ForwardRequest forwards a queued intercepted request.
func (a *App) ForwardRequest(id string) error {
	a.interceptMu.Lock()
	pending, ok := a.interceptQueue[id]
	a.interceptMu.Unlock()

	if !ok {
		return fmt.Errorf("intercept item %s not found", id)
	}
	pending.decision <- proxy.InterceptDecision{Action: proxy.ActionForward}
	return nil
}

// DropRequest drops a queued intercepted request.
func (a *App) DropRequest(id string) error {
	a.interceptMu.Lock()
	pending, ok := a.interceptQueue[id]
	a.interceptMu.Unlock()

	if !ok {
		return fmt.Errorf("intercept item %s not found", id)
	}
	pending.decision <- proxy.InterceptDecision{Action: proxy.ActionDrop}
	return nil
}

// ModifyAndForward parses a modified raw HTTP request and forwards it.
func (a *App) ModifyAndForward(id string, rawRequest string) error {
	a.interceptMu.Lock()
	pending, ok := a.interceptQueue[id]
	a.interceptMu.Unlock()

	if !ok {
		return fmt.Errorf("intercept item %s not found", id)
	}

	// Parse the raw request to extract modified body
	lines := strings.SplitN(rawRequest, "\r\n\r\n", 2)
	if len(lines) < 2 {
		lines = strings.SplitN(rawRequest, "\n\n", 2)
	}

	var modifiedBody []byte
	if len(lines) >= 2 {
		modifiedBody = []byte(lines[1])
	}

	// Parse headers from the raw request to build a modified http.Request
	headerSection := rawRequest
	if len(lines) >= 2 {
		headerSection = lines[0]
	}
	headerLines := strings.Split(headerSection, "\n")

	var req *http.Request
	if len(headerLines) > 0 {
		parts := strings.Fields(headerLines[0])
		method := "GET"
		urlPath := "/"
		if len(parts) >= 1 {
			method = parts[0]
		}
		if len(parts) >= 2 {
			urlPath = parts[1]
		}
		host := pending.entry.Host
		for _, hl := range headerLines[1:] {
			hl = strings.TrimSpace(hl)
			if hl == "" {
				break
			}
			colonIdx := strings.Index(hl, ":")
			if colonIdx > 0 {
				key := strings.TrimSpace(hl[:colonIdx])
				val := strings.TrimSpace(hl[colonIdx+1:])
				if strings.EqualFold(key, "Host") {
					host = val
				}
			}
		}
		fullURL := pending.entry.Protocol + "://" + host + urlPath
		bodyReader := strings.NewReader(string(modifiedBody))
		var err error
		req, err = http.NewRequest(method, fullURL, bodyReader)
		if err != nil {
			return fmt.Errorf("failed to create modified request: %w", err)
		}
		if req != nil {
			for _, hl := range headerLines[1:] {
				hl = strings.TrimSpace(hl)
				if hl == "" {
					break
				}
				colonIdx := strings.Index(hl, ":")
				if colonIdx > 0 {
					key := strings.TrimSpace(hl[:colonIdx])
					val := strings.TrimSpace(hl[colonIdx+1:])
					req.Header.Set(key, val)
				}
			}
		}
	}

	pending.decision <- proxy.InterceptDecision{
		Action:       proxy.ActionForward,
		ModifiedReq:  req,
		ModifiedBody: modifiedBody,
	}
	return nil
}

// ========== RESPONSE INTERCEPT HANDLER ==========

func (a *App) handleResponseIntercept(entry *proxy.RequestEntry) proxy.ResponseInterceptDecision {
	a.responseInterceptMu.Lock()
	a.responseInterceptSeq++
	id := fmt.Sprintf("resp-%d-%d", time.Now().UnixMilli(), a.responseInterceptSeq)
	ch := make(chan proxy.ResponseInterceptDecision, 1)
	pending := &responseInterceptPending{entry: entry, decision: ch}
	a.responseInterceptQueue[id] = pending
	a.responseInterceptMu.Unlock()

	runtime.EventsEmit(a.ctx, "intercept:response:queued", ResponseInterceptQueueItem{
		ID:        id,
		Entry:     entry,
		Timestamp: time.Now(),
	})

	var decision proxy.ResponseInterceptDecision
	select {
	case decision = <-ch:
	case <-a.ctx.Done():
		decision = proxy.ResponseInterceptDecision{Action: proxy.ActionForward}
	}

	a.responseInterceptMu.Lock()
	delete(a.responseInterceptQueue, id)
	a.responseInterceptMu.Unlock()

	runtime.EventsEmit(a.ctx, "intercept:response:cleared", id)
	return decision
}

// ========== RESPONSE INTERCEPT QUEUE ==========

func (a *App) GetResponseInterceptQueue() []ResponseInterceptQueueItem {
	a.responseInterceptMu.Lock()
	defer a.responseInterceptMu.Unlock()

	items := make([]ResponseInterceptQueueItem, 0, len(a.responseInterceptQueue))
	for id, pending := range a.responseInterceptQueue {
		items = append(items, ResponseInterceptQueueItem{
			ID:        id,
			Entry:     pending.entry,
			Timestamp: pending.entry.Timestamp,
		})
	}
	return items
}

func (a *App) SetResponseInterceptEnabled(enabled bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.proxyInst != nil {
		a.proxyInst.SetResponseIntercept(enabled)
	}
	if !enabled {
		a.releaseResponseInterceptQueue()
	}
}

// releaseResponseInterceptQueue forwards every response still held, for the
// same reason as releaseInterceptQueue.
func (a *App) releaseResponseInterceptQueue() {
	a.responseInterceptMu.Lock()
	defer a.responseInterceptMu.Unlock()
	for _, pending := range a.responseInterceptQueue {
		select {
		case pending.decision <- proxy.ResponseInterceptDecision{Action: proxy.ActionForward}:
		default:
		}
	}
}

func (a *App) GetResponseInterceptEnabled() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.proxyInst != nil {
		return a.proxyInst.ResponseInterceptEnabled()
	}
	return false
}

func (a *App) ForwardResponse(id string) error {
	a.responseInterceptMu.Lock()
	pending, ok := a.responseInterceptQueue[id]
	a.responseInterceptMu.Unlock()

	if !ok {
		return fmt.Errorf("response intercept item %s not found", id)
	}
	pending.decision <- proxy.ResponseInterceptDecision{Action: proxy.ActionForward}
	return nil
}

func (a *App) DropResponse(id string) error {
	a.responseInterceptMu.Lock()
	pending, ok := a.responseInterceptQueue[id]
	a.responseInterceptMu.Unlock()

	if !ok {
		return fmt.Errorf("response intercept item %s not found", id)
	}
	pending.decision <- proxy.ResponseInterceptDecision{Action: proxy.ActionDrop}
	return nil
}

func (a *App) ModifyAndForwardResponse(id string, rawResponse string) error {
	a.responseInterceptMu.Lock()
	pending, ok := a.responseInterceptQueue[id]
	a.responseInterceptMu.Unlock()

	if !ok {
		return fmt.Errorf("response intercept item %s not found", id)
	}

	lines := strings.SplitN(rawResponse, "\r\n\r\n", 2)
	if len(lines) < 2 {
		lines = strings.SplitN(rawResponse, "\n\n", 2)
	}

	var modifiedBody []byte
	if len(lines) >= 2 {
		modifiedBody = []byte(lines[1])
	}

	headerSection := rawResponse
	if len(lines) >= 2 {
		headerSection = lines[0]
	}
	headerLines := strings.Split(headerSection, "\n")

	modifiedStatus := 0
	modifiedHeaders := make(map[string][]string)

	if len(headerLines) > 0 {
		statusLine := strings.TrimSpace(headerLines[0])
		parts := strings.SplitN(statusLine, " ", 3)
		if len(parts) >= 2 {
			var code int
			if _, err := fmt.Sscanf(parts[1], "%d", &code); err == nil {
				modifiedStatus = code
			}
		}

		for _, hl := range headerLines[1:] {
			hl = strings.TrimSpace(hl)
			if hl == "" {
				break
			}
			colonIdx := strings.Index(hl, ":")
			if colonIdx > 0 {
				key := strings.TrimSpace(hl[:colonIdx])
				val := strings.TrimSpace(hl[colonIdx+1:])
				modifiedHeaders[key] = append(modifiedHeaders[key], val)
			}
		}
	}

	pending.decision <- proxy.ResponseInterceptDecision{
		Action:          proxy.ActionForward,
		ModifiedStatus:  modifiedStatus,
		ModifiedHeaders: modifiedHeaders,
		ModifiedBody:    modifiedBody,
	}
	return nil
}

// ========== HTTP HISTORY ==========

// GetHistory returns paginated proxy history entries.
func (a *App) GetHistory(limit int, offset int) []*proxy.RequestEntry {
	if a.historyDB != nil {
		entries, err := a.historyDB.GetEntries(limit, offset)
		if err == nil {
			return entries
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.proxyInst != nil {
		return a.proxyInst.History(limit, offset)
	}
	return []*proxy.RequestEntry{}
}

// historyListBodyLimit caps the body bytes sent to the UI for each entry in
// the history list and in live updates. The list never shows bodies; keeping
// whole bodies for thousands of entries in the webview is what made large
// histories slow. The full entry is fetched with GetEntry when it is opened.
const historyListBodyLimit = 64 << 10

func listBody(b []byte) []byte {
	if len(b) > historyListBodyLimit {
		return b[:historyListBodyLimit]
	}
	return b
}

// HistoryListEntry is a history entry as the list shows it: bodies cut to
// historyListBodyLimit, with their real sizes alongside.
type HistoryListEntry struct {
	*proxy.RequestEntry
	RequestBodyTruncated  bool `json:"request_body_truncated"`
	RequestBodySize       int  `json:"request_body_size"`
	ResponseBodyTruncated bool `json:"response_body_truncated"`
	ResponseBodySize      int  `json:"response_body_size"`
}

// GetHistoryList returns a page of history for the list view, with large
// bodies cut short (see historyListBodyLimit).
func (a *App) GetHistoryList(limit int, offset int) []HistoryListEntry {
	entries := a.GetHistory(limit, offset)
	out := make([]HistoryListEntry, 0, len(entries))
	for _, e := range entries {
		if e == nil {
			continue
		}
		cp := *e
		item := HistoryListEntry{
			RequestEntry:          &cp,
			RequestBodySize:       len(e.RequestBody),
			ResponseBodySize:      len(e.ResponseBody),
			RequestBodyTruncated:  len(e.RequestBody) > historyListBodyLimit,
			ResponseBodyTruncated: len(e.ResponseBody) > historyListBodyLimit,
		}
		cp.RequestBody = listBody(e.RequestBody)
		cp.ResponseBody = listBody(e.ResponseBody)
		out = append(out, item)
	}
	return out
}

// GetEntry returns a single history entry by ID.
func (a *App) GetEntry(id string) *proxy.RequestEntry {
	if a.historyDB != nil {
		entry, err := a.historyDB.GetEntryByID(id)
		if err == nil {
			return entry
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.proxyInst != nil {
		return a.proxyInst.HistoryByID(id)
	}
	return nil
}

// ClearHistory removes all proxy history.
func (a *App) ClearHistory() {
	if a.historyDB != nil {
		a.historyDB.Clear()
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.proxyInst != nil {
		a.proxyInst.ClearHistory()
	}
}

// DeleteHistoryEntries removes the given history entries (memory and database).
func (a *App) DeleteHistoryEntries(ids []string) error {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		return p.DeleteEntries(ids)
	}
	if a.historyDB != nil {
		return a.historyDB.DeleteEntries(ids)
	}
	return nil
}

// SetHistoryHighlight sets (or with "" clears) a history entry's highlight
// colour. Highlighted entries are kept by history retention pruning.
func (a *App) SetHistoryHighlight(id, color string) error {
	switch color {
	case "", "red", "orange", "yellow", "green", "blue", "purple":
	default:
		return fmt.Errorf("unknown highlight colour %q", color)
	}
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		if err := p.SetEntryHighlight(id, color); err == nil {
			return nil
		}
	}
	if a.historyDB != nil {
		return a.historyDB.SetHighlight(id, color)
	}
	return nil
}

// SetHistoryComment sets (or with "" clears) a history entry's comment.
func (a *App) SetHistoryComment(id, comment string) error {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		if err := p.SetEntryComment(id, comment); err == nil {
			return nil
		}
	}
	if a.historyDB != nil {
		return a.historyDB.SetComment(id, comment)
	}
	return nil
}

// SearchHistory searches history with multiple filter criteria.
func (a *App) SearchHistory(filter HistorySearchFilter) []*proxy.RequestEntry {
	if a.historyDB != nil {
		f := proxy.HistoryFilter{
			Query:     filter.Query,
			Method:    filter.Method,
			Host:      filter.Host,
			MinStatus: filter.MinStatus,
			MaxStatus: filter.MaxStatus,
			Body:      filter.Body,
			Limit:     100,
		}
		entries, err := a.historyDB.FilterEntries(f)
		if err == nil {
			return entries
		}
		runtime.LogWarningf(a.ctx, "SearchHistory: FilterEntries failed: %v, falling back to SearchEntries", err)
	}
	if a.historyDB != nil && filter.Query != "" {
		entries, err := a.historyDB.SearchEntries(filter.Query, 100)
		if err == nil {
			return entries
		}
		runtime.LogWarningf(a.ctx, "SearchHistory: SearchEntries fallback also failed: %v", err)
	}
	return nil
}

// ========== REPEATER ==========

// SendRepeat sends a repeated HTTP request.
func (a *App) SendRepeat(req RepeatRequest) (RepeatResponse, error) {
	a.mu.RLock()
	verifyTLS := a.settings.SSLVerify
	a.mu.RUnlock()

	rr := proxy.RepeatRequest{
		Method:            req.Method,
		URL:               req.URL,
		Headers:           req.Headers,
		HeaderList:        req.HeaderList,
		Body:              req.Body,
		Timeout:           req.Timeout,
		FollowRedirects:   req.FollowRedirects,
		SameHostRedirects: req.SameHostRedirects,
		ForceHTTP2:        req.ForceHTTP2,
		VerifyTLS:         verifyTLS,
	}

	resp, err := proxy.Repeat(rr)
	if err != nil {
		return RepeatResponse{}, err
	}

	a.logger.Log(logFromRepeat(req, resp))

	return RepeatResponse{
		Status:     resp.Status,
		StatusText: resp.StatusText,
		Protocol:   resp.Protocol,
		Headers:    resp.Headers,
		Body:       strings.ToValidUTF8(resp.Body, ""),
		DurationMs: resp.DurationMs,
		Size:       resp.Size,
	}, nil
}

// SendRepeatRawH2 sends the request over HTTP/2 with the frames written by Pry
// itself, so the header list is the editor's, in the editor's order. With
// exact unset the list is tidied the way a normal client would (lower-case
// names, no connection-specific headers); with exact set it is sent untouched,
// which is what HTTP/2 downgrade and header-handling tests need.
func (a *App) SendRepeatRawH2(rawRequest, targetURL string, timeoutSec int, exact bool) (RepeatResponse, error) {
	a.mu.RLock()
	verifyTLS := a.settings.SSLVerify
	a.mu.RUnlock()

	resp, err := proxy.SendRawHTTP2(rawRequest, targetURL, timeoutSec, verifyTLS, exact)
	if err != nil {
		return RepeatResponse{}, err
	}

	a.logger.Log(logFromRawRequest("repeater", rawRequest, targetURL, resp.Status, resp.Headers, []byte(resp.Body), resp.DurationMs))

	return RepeatResponse{
		Status:     resp.Status,
		StatusText: resp.StatusText,
		Protocol:   resp.Protocol,
		Headers:    resp.Headers,
		Body:       strings.ToValidUTF8(resp.Body, ""),
		DurationMs: resp.DurationMs,
		Size:       resp.Size,
	}, nil
}

// SendRepeatRaw sends the request EXACTLY as typed over a raw socket (byte-exact:
// header order, casing, duplicates, and a deliberately-wrong Content-Length are
// all preserved). This is the Burp-style raw engine — required for request
// smuggling / desync / header-ordering tests that net/http makes impossible.
func (a *App) SendRepeatRaw(rawRequest, targetURL string, timeoutSec int) (RepeatResponse, error) {
	a.mu.RLock()
	verifyTLS := a.settings.SSLVerify
	a.mu.RUnlock()

	resp, err := proxy.SendRawHTTP1(rawRequest, targetURL, timeoutSec, verifyTLS)
	if err != nil {
		return RepeatResponse{}, err
	}

	a.logger.Log(logFromRawRequest("repeater", rawRequest, targetURL, resp.Status, resp.Headers, []byte(resp.Body), resp.DurationMs))

	return RepeatResponse{
		Status:     resp.Status,
		StatusText: resp.StatusText,
		Protocol:   resp.Protocol,
		Headers:    resp.Headers,
		Body:       strings.ToValidUTF8(resp.Body, ""),
		DurationMs: resp.DurationMs,
		Size:       resp.Size,
	}, nil
}

// ========== SEND-TO (cross-tool workflow) ==========

// SendHistoryToRepeater converts a proxy history entry to a RepeatRequest.
// Falls back to historyDB so the entry is accessible even when the proxy is stopped.
func (a *App) SendHistoryToRepeater(entryID string) (RepeatRequest, error) {
	entry := a.GetEntry(entryID)
	if entry == nil {
		return RepeatRequest{}, fmt.Errorf("entry %q not found", entryID)
	}
	rr := proxy.SendToRepeater(entry)
	return RepeatRequest{
		Method:  rr.Method,
		URL:     rr.URL,
		Headers: rr.Headers,
		Body:    rr.Body,
		Timeout: rr.Timeout,
	}, nil
}

// SendHistoryToIntruder converts a proxy history entry to an IntruderConfig.
// Falls back to historyDB so the entry is accessible even when the proxy is stopped.
func (a *App) SendHistoryToIntruder(entryID string) (proxy.IntruderConfig, error) {
	entry := a.GetEntry(entryID)
	if entry == nil {
		return proxy.IntruderConfig{}, fmt.Errorf("entry %q not found", entryID)
	}
	return proxy.SendToIntruder(entry), nil
}

// SendURLToScanner sends a URL from any tool to the scanner asynchronously.
// Returns an operation ID; results arrive via "scanner:complete" event.
func (a *App) SendURLToScanner(targetURL string) string {
	return a.ScanURL(targetURL)
}

// ========== ENGAGEMENT TOOLS ==========

// RunEngagementAnalysis searches proxy history for interesting content
// (comments, scripts, emails, hidden fields, password fields, external links,
// server errors) asynchronously to avoid blocking the Wails UI thread.
// Returns an operation ID. Results are emitted via "engagement:complete"
// (with {op_id, findings}).
func (a *App) RunEngagementAnalysis() string {
	opID := fmt.Sprintf("engage-%d", time.Now().UnixMilli())
	go func() {
		if a.proxyInst == nil {
			runtime.EventsEmit(a.ctx, "engagement:complete", map[string]interface{}{
				"op_id":    opID,
				"findings": []proxy.EngagementFinding{},
			})
			return
		}
		entries := a.proxyInst.History(100000, 0)
		findings := proxy.FindAllEngagement(entries)
		runtime.EventsEmit(a.ctx, "engagement:complete", map[string]interface{}{
			"op_id":    opID,
			"findings": findings,
		})
	}()
	return opID
}

// RunEngagementByType runs a specific engagement tool on proxy history
// asynchronously. Returns an operation ID. Results are emitted via
// "engagement:complete" (with {op_id, findings, tool_type}).
func (a *App) RunEngagementByType(toolType string) string {
	opID := fmt.Sprintf("engage-%d", time.Now().UnixMilli())
	go func() {
		if a.proxyInst == nil {
			runtime.EventsEmit(a.ctx, "engagement:complete", map[string]interface{}{
				"op_id":     opID,
				"tool_type": toolType,
				"findings":  []proxy.EngagementFinding{},
			})
			return
		}
		entries := a.proxyInst.History(100000, 0)
		var findings []proxy.EngagementFinding
		switch toolType {
		case "comments":
			findings = proxy.FindHTMLComments(entries)
		case "scripts":
			findings = proxy.FindInlineScripts(entries)
		case "emails":
			findings = proxy.FindEmailAddresses(entries)
		case "hidden_fields":
			findings = proxy.FindHiddenFields(entries)
		case "password_fields":
			findings = proxy.FindPasswordFields(entries)
		case "external_links":
			findings = proxy.FindExternalLinks(entries)
		case "server_errors":
			findings = proxy.FindServerErrors(entries)
		default:
			findings = proxy.FindAllEngagement(entries)
		}
		runtime.EventsEmit(a.ctx, "engagement:complete", map[string]interface{}{
			"op_id":     opID,
			"tool_type": toolType,
			"findings":  findings,
		})
	}()
	return opID
}

// ========== SCANNER PAUSE/RESUME/STOP ==========
// PauseScan, ResumeScan, StopScan, and IsScanPaused are wired to the
// activeScanners and activeScanCancels maps. ScanURLWithConfig registers each
// scan and sets a cancellable context via scanner.SetContext.
//
// Frontend: the Scanner tab has Pause/Resume/Stop buttons that should call
// these Wails bindings. Enable them in the React frontend when ready.

// PauseScan pauses all active scans.
func (a *App) PauseScan() {
	a.scannerMu.Lock()
	for _, sc := range a.activeScanners {
		sc.Pause()
	}
	a.scannerMu.Unlock()
}

// ResumeScan resumes all paused scans.
func (a *App) ResumeScan() {
	a.scannerMu.Lock()
	for _, sc := range a.activeScanners {
		sc.Resume()
	}
	a.scannerMu.Unlock()
}

// StopScan cancels all active scans by invoking their context cancel funcs
// stored in activeScanCancels. The scanner check loop (runChecks) checks
// ctx.Done() and exits early when the context is cancelled.
func (a *App) StopScan() {
	// Resume paused scans first so they unblock and observe the cancelled context.
	a.scannerMu.Lock()
	for _, sc := range a.activeScanners {
		sc.Resume()
	}
	a.scannerMu.Unlock()

	// Cancel all active scan contexts.
	a.scanCancelMu.Lock()
	for id, cancel := range a.activeScanCancels {
		cancel()
		delete(a.activeScanCancels, id)
	}
	a.scanCancelMu.Unlock()
}

// IsScanPaused returns whether any active scan is paused.
func (a *App) IsScanPaused() bool {
	a.scannerMu.Lock()
	defer a.scannerMu.Unlock()
	for _, sc := range a.activeScanners {
		if sc.IsPaused() {
			return true
		}
	}
	return false
}

// ========== INTRUDER ==========

// maxRetainedIntruderResults bounds how many full request/response detail
// records are kept in memory per attack for on-demand viewing. Older records
// are evicted FIFO once the cap is exceeded; row metadata remains in the UI.
const maxRetainedIntruderResults = 20000

// StartIntruderAttack starts an async intruder attack and returns the attack ID.
func (a *App) StartIntruderAttack(cfg proxy.IntruderConfig) (string, error) {
	positions := proxy.ExtractPositions(cfg.Template)
	if len(positions) == 0 {
		return "", fmt.Errorf("no marker positions found in template")
	}

	a.mu.RLock()
	cfg.VerifyTLS = a.settings.SSLVerify
	a.mu.RUnlock()

	attackID := fmt.Sprintf("atk-%d", time.Now().UnixMilli())
	ctx, cancel := context.WithCancel(context.Background())

	a.attacksMu.Lock()
	a.attacks[attackID] = cancel
	a.attacksMu.Unlock()

	resultCh := make(chan proxy.IntruderResult, 1024)

	// Events go to one "intruder:event" channel tagged with the attack id, so
	// the frontend can subscribe before it knows the id and keep what arrives
	// before StartIntruderAttack returns (a fast attack used to lose its
	// first results, and the planned count, that way).
	emit := func(fields map[string]interface{}) {
		fields["attack_id"] = attackID
		runtime.EventsEmit(a.ctx, "intruder:event", fields)
	}
	cfg.OnPlan = func(planned int) { emit(map[string]interface{}{"planned": planned}) }
	sent := 0

	// persistCh carries results to a dedicated writer goroutine so per-result disk
	// I/O (project SQLite insert + traffic log) never runs on the hot path that
	// drains resultCh. Previously persistence ran inline in the drain loop, so a
	// slow disk backed the 100-slot resultCh up and stalled every worker once
	// ~100 requests had been produced. Keeping the writer separate lets the
	// workers run at full speed and the writer catch up independently.
	persistCh := make(chan proxy.IntruderResult, 4096)
	go func() {
		for result := range persistCh {
			a.mu.RLock()
			budget := int64(a.settings.IntruderDetailBudgetMB) << 20
			a.mu.RUnlock()
			// The row carries metadata only; request/response go to the detail
			// table, which is loaded when a row is opened and trimmed to the
			// budget, so a large attack does not grow the project without bound.
			meta := result
			meta.Request, meta.Response = "", ""
			a.projectMu.Lock()
			if a.projectFile != nil {
				a.projectFile.SaveIntruderResult(attackID, meta)
				a.projectFile.SaveIntruderResultDetail(attackID, result.ID, result.Request, result.Response, budget)
			}
			a.projectMu.Unlock()

			a.logger.Log(logFromIntruder(cfg, result))
		}
	}()

	go func() {
		defer close(persistCh)
		defer func() {
			a.attacksMu.Lock()
			delete(a.attacks, attackID)
			a.attacksMu.Unlock()
		}()

		// Save attack config to project if open
		a.projectMu.Lock()
		if a.projectFile != nil {
			a.projectFile.SaveIntruderAttack(attackID, cfg)
		}
		a.projectMu.Unlock()

		go proxy.RunIntruder(ctx, cfg, resultCh)

		for {
			select {
			case <-ctx.Done():
				emit(map[string]interface{}{"done": true, "sent": sent, "stopped": true})
				return
			case result, ok := <-resultCh:
				if !ok {
					emit(map[string]interface{}{"done": true, "sent": sent})
					return
				}
				sent++

				a.intruderResultsMu.Lock()
				if a.intruderResults[attackID] == nil {
					a.intruderResults[attackID] = make(map[int]proxy.IntruderResult)
				}
				if _, exists := a.intruderResults[attackID][result.ID]; !exists {
					a.intruderResultOrder[attackID] = append(a.intruderResultOrder[attackID], result.ID)
				}
				a.intruderResults[attackID][result.ID] = result
				// FIFO eviction: bound retained full-detail results so a single
				// huge attack cannot exhaust memory. The row metadata still lives
				// in the frontend; only on-demand request/response detail is dropped.
				if order := a.intruderResultOrder[attackID]; len(order) > maxRetainedIntruderResults {
					evict := len(order) - maxRetainedIntruderResults
					for _, oldID := range order[:evict] {
						delete(a.intruderResults[attackID], oldID)
					}
					a.intruderResultOrder[attackID] = append(order[:0:0], order[evict:]...)
				}
				a.intruderResultsMu.Unlock()

				emit(map[string]interface{}{
					"id":           result.ID,
					"payload":      result.Payload,
					"status":       result.Status,
					"length":       result.Length,
					"duration_ms":  result.Duration,
					"error":        result.Error,
					"grep_matches": result.GrepMatchResults,
					"extracts":     result.Extracts,
				})

				// Hand persistence + logging to the async writer. The buffer is
				// large; only if the disk falls catastrophically behind do we
				// apply backpressure here — never to the worker pool.
				persistCh <- result
			}
		}
	}()

	return attackID, nil
}

// GetIntruderPositions extracts marker positions from a template string.
func (a *App) GetIntruderPositions(template string) []proxy.IntruderPosition {
	return proxy.ExtractPositions(template)
}

// StopIntruderAttack cancels a running intruder attack.
func (a *App) StopIntruderAttack(attackID string) {
	a.attacksMu.Lock()
	defer a.attacksMu.Unlock()
	if cancel, ok := a.attacks[attackID]; ok {
		cancel()
		delete(a.attacks, attackID)
	}
}

// GetIntruderResult returns the full result (including request/response bodies)
// for a specific result ID. Request/response are omitted from streaming events
// to avoid OOM on large attacks; the frontend fetches them on demand.
func (a *App) GetIntruderResult(attackID string, resultID int) *proxy.IntruderResult {
	a.intruderResultsMu.RLock()
	if result, ok := a.intruderResults[attackID][resultID]; ok {
		a.intruderResultsMu.RUnlock()
		return &result
	}
	a.intruderResultsMu.RUnlock()

	// Not in memory (evicted from a large attack, or an attack loaded from
	// the project): read the detail from the open project.
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile == nil {
		return nil
	}
	req, resp, ok, err := a.projectFile.LoadIntruderResultDetail(attackID, resultID)
	if err != nil || !ok {
		return nil
	}
	return &proxy.IntruderResult{ID: resultID, Request: req, Response: resp}
}

// CleanupIntruderResults frees server-side storage for a completed attack.
func (a *App) CleanupIntruderResults(attackID string) {
	a.intruderResultsMu.Lock()
	defer a.intruderResultsMu.Unlock()
	delete(a.intruderResults, attackID)
	delete(a.intruderResultOrder, attackID)
}

// ========== SCANNER ==========

// GetFindings returns all scanner findings from the history DB.
func (a *App) GetFindings() []scanner.Finding {
	if a.historyDB == nil {
		return []scanner.Finding{}
	}
	limit := a.settings.FindingsLimit
	if limit <= 0 {
		limit = 50000
	}
	rows, err := a.historyDB.GetFindings(limit)
	if err != nil {
		return []scanner.Finding{}
	}
	results := make([]scanner.Finding, 0, len(rows))
	for _, r := range rows {
		// Prefer the full marshaled finding so rich fields (CVSS, confidence,
		// raw request/response, remediation, PoC, CVEs) survive the reload.
		if r.FindingJSON != "" {
			var f scanner.Finding
			if err := json.Unmarshal([]byte(r.FindingJSON), &f); err == nil {
				results = append(results, f)
				continue
			}
		}
		results = append(results, scanner.Finding{
			CheckName:   r.CheckName,
			Severity:    scanner.Severity(r.Severity),
			URL:         r.URL,
			Parameter:   r.Parameter,
			Payload:     r.Payload,
			Evidence:    r.Evidence,
			Description: r.Description,
		})
	}
	return results
}

// ClearFindings removes all scanner findings from the history database.
func (a *App) ClearFindings() error {
	if a.historyDB == nil {
		return fmt.Errorf("history database not open")
	}
	return a.historyDB.ClearFindings()
}

type ScanConfig struct {
	Concurrency       int               `json:"concurrency"`
	TimeoutSec        int               `json:"timeout_sec"`
	FollowRedirect    bool              `json:"follow_redirect"`
	MaxRedirects      int               `json:"max_redirects"`
	UserAgent         string            `json:"user_agent"`
	CustomHeaders     map[string]string `json:"custom_headers"`
	RateLimit         int               `json:"rate_limit"`
	VerifyTLS         bool              `json:"verify_tls"`
	EnabledCategories []string          `json:"enabled_categories,omitempty"`
	ExtensionsEnabled *bool             `json:"extensions_enabled,omitempty"`
	Profile           string            `json:"profile,omitempty"`
}

// ScanURLWithConfig runs a vulnerability scan asynchronously to avoid blocking
// the Wails UI thread. Returns an operation ID immediately. Individual findings
// are still emitted via "scanner:finding". The final result is emitted via
// "scanner:complete" (with {op_id, findings}) or "scanner:error" (with {op_id, error}).
func (a *App) ScanURLWithConfig(targetURL string, cfg ScanConfig) string {
	opID := fmt.Sprintf("scan-%d", time.Now().UnixMilli())
	go func() {
		concurrency := cfg.Concurrency
		if concurrency < 1 {
			concurrency = 4
		}
		timeout := time.Duration(cfg.TimeoutSec) * time.Second
		if timeout < time.Second {
			timeout = 10 * time.Second
		}
		sc := scanner.New(concurrency, timeout)
		defer sc.Close()

		// Apply profile check filter first (if specified), while preserving all
		// explicit ScanConfig overrides (headers, rate limit, TLS, redirects, etc.).
		if cfg.Profile != "" {
			for _, p := range scanner.GetProfiles() {
				if strings.EqualFold(p.Name, cfg.Profile) {
					if len(p.Checks) > 0 {
						sc.FilterChecks(p.Checks)
					}
					break
				}
			}
		}

		// Apply category filter when user explicitly selected categories.
		if len(cfg.EnabledCategories) > 0 {
			sc.FilterCategories(cfg.EnabledCategories)
		}

		// Apply TLS verification before any transport wrapping.
		if cfg.VerifyTLS {
			sc.SetTLSVerify(true)
		}

		// Apply custom headers and user-agent.
		mergedHeaders := make(map[string]string, len(cfg.CustomHeaders)+1)
		for k, v := range cfg.CustomHeaders {
			mergedHeaders[k] = v
		}
		if cfg.UserAgent != "" {
			mergedHeaders["User-Agent"] = cfg.UserAgent
		}
		if len(mergedHeaders) > 0 {
			sc.SetAuth(&scanner.AuthConfig{Headers: mergedHeaders})
		}

		// Apply rate limiting.
		if cfg.RateLimit > 0 {
			sc.RateLimit = cfg.RateLimit
			sc.ApplyRateLimit()
		}

		// Attach session-handling transport after TLS verification and base wrappers.
		a.attachSessionTransport(sc)

		// Wire redirect behaviour: ScanConfig takes precedence; AppSettings is the fallback.
		if cfg.MaxRedirects > 0 {
			sc.SetFollowRedirects(cfg.FollowRedirect, cfg.MaxRedirects)
		} else if a.settings.MaxRedirects > 0 {
			sc.SetFollowRedirects(a.settings.FollowRedirects, a.settings.MaxRedirects)
		}

		// Wire a cancellable context so StopScan can abort this scan.
		scanCtx, scanCancel := context.WithCancel(context.Background())
		sc.SetContext(scanCtx)

		// Store active scanner and its cancel func for pause/resume/stop.
		a.scannerMu.Lock()
		a.activeScanners[opID] = sc
		a.scannerMu.Unlock()
		a.scanCancelMu.Lock()
		a.activeScanCancels[opID] = scanCancel
		a.scanCancelMu.Unlock()

		findings := sc.Scan(targetURL)

		// Clean up scanner and cancel references.
		a.scannerMu.Lock()
		delete(a.activeScanners, opID)
		a.scannerMu.Unlock()
		a.scanCancelMu.Lock()
		delete(a.activeScanCancels, opID)
		a.scanCancelMu.Unlock()
		scanCancel() // ensure context resources are freed

		total := len(findings)
		for i, f := range findings {
			runtime.EventsEmit(a.ctx, "scanner:finding", f)
			runtime.EventsEmit(a.ctx, "scanner:progress", map[string]interface{}{
				"op_id": opID, "completed": i + 1, "total": total,
			})
			a.persistFinding(f, "active")
			a.importFindingToTracker(f)
			a.maybeAutoInvestigate(f)
			a.maybeAutoPush(f)
		}

		runExts := cfg.ExtensionsEnabled == nil || *cfg.ExtensionsEnabled
		if runExts {
			a.bcheckMu.RLock()
			var enabledChecks []*bcheck.BCheck
			for _, bc := range a.bchecks {
				if a.bcheckEnabled[bc.Metadata.Name] {
					enabledChecks = append(enabledChecks, bc)
				}
			}
			a.bcheckMu.RUnlock()

			for _, bc := range enabledChecks {
				result := bcheck.RunCheck(bc, targetURL, "GET", "", nil)
				for _, issue := range result.Issues {
					f := scanner.Finding{
						CheckName:   "bcheck:" + bc.Metadata.Name,
						Severity:    scanner.Severity(issue.Severity),
						URL:         targetURL,
						Description: issue.Detail,
					}
					findings = append(findings, f)
					runtime.EventsEmit(a.ctx, "scanner:finding", f)
					a.persistFinding(f, "bcheck")
					a.importFindingToTracker(f)
					a.maybeAutoInvestigate(f)
					a.maybeAutoPush(f)
				}
			}
		}

		a.logger.Log(logger.LogEntry{
			Tool:       "scanner",
			Method:     "SCAN",
			URL:        targetURL,
			Length:     len(findings),
			ReqHeaders: summaryHeaders(fmt.Sprintf("Active scan finished with %d finding(s)", len(findings))),
		})

		runtime.EventsEmit(a.ctx, "scanner:complete", map[string]interface{}{
			"op_id":    opID,
			"findings": findings,
		})
	}()
	return opID
}

// ScanURL runs a scan using the user's saved ScanConcurrency / ScanTimeout settings.
// Returns an operation ID; see ScanURLWithConfig for event details.
func (a *App) ScanURL(targetURL string) string {
	a.mu.RLock()
	concurrency := a.settings.ScanConcurrency
	timeout := a.settings.ScanTimeout
	a.mu.RUnlock()
	if concurrency < 1 {
		concurrency = 4
	}
	if timeout < 1 {
		timeout = 10
	}
	return a.ScanURLWithConfig(targetURL, ScanConfig{Concurrency: concurrency, TimeoutSec: timeout})
}

// RunExternalTools invokes all available external security tool bridges (sqlmap,
// ghauri, commix, trufflehog, arjun) against the target asynchronously to avoid
// blocking the Wails UI thread. Returns an operation ID immediately. Results
// are emitted via "tools:complete" (with {op_id, findings}).
// runExternalToolBridges runs all external tool bridges (sqlmap, ghauri, commix,
// trufflehog, arjun, …) synchronously against a URL, streaming/persisting each
// finding, and returns the findings. Shared by the async UI path and the
// synchronous agent-tool path.
func (a *App) runExternalToolBridges(targetURL string) []scanner.Finding {
	bridges := toolbridge.All()
	sc := scanner.New(1, 60*time.Second)

	ext := make([]scanner.ExternalBridge, len(bridges))
	for i, b := range bridges {
		ext[i] = b
	}

	findings := sc.RunExternalTools(a.ctx, targetURL, ext)
	for _, f := range findings {
		runtime.EventsEmit(a.ctx, "scanner:finding", f)
		a.persistFinding(f, "external")
		a.importFindingToTracker(f)
	}

	a.logger.Log(logger.LogEntry{
		Tool:       "external-tools",
		Method:     "SCAN",
		URL:        targetURL,
		Length:     len(findings),
		ReqHeaders: summaryHeaders(fmt.Sprintf("External tools finished with %d finding(s)", len(findings))),
	})
	return findings
}

func (a *App) RunExternalTools(targetURL string) string {
	opID := fmt.Sprintf("tools-%d", time.Now().UnixMilli())
	go func() {
		findings := a.runExternalToolBridges(targetURL)
		runtime.EventsEmit(a.ctx, "tools:complete", map[string]interface{}{
			"op_id":    opID,
			"findings": findings,
		})
	}()
	return opID
}

// runExternalToolsForAgent runs the external tool bridges synchronously and
// returns the findings as JSON. The AI agent's run_external_tools tool needs the
// actual results to act on — not a fire-and-forget op ID.
func (a *App) runExternalToolsForAgent(targetURL string) (string, error) {
	findings := a.runExternalToolBridges(targetURL)
	if len(findings) == 0 {
		return "External tools completed: no findings.", nil
	}
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// GetPassiveScanEnabled returns whether passive scanning is enabled.
func (a *App) GetPassiveScanEnabled() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.passiveScan
}

type PayloadFileInfo struct {
	Path      string   `json:"path"`
	LineCount int      `json:"line_count"`
	SizeBytes int64    `json:"size_bytes"`
	Preview   []string `json:"preview"`
}

func (a *App) SelectPayloadFile() (*PayloadFileInfo, error) {
	file, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select Payload / Wordlist File",
		Filters: []runtime.FileFilter{
			{DisplayName: "Text Files (*.txt, *.lst, *.csv)", Pattern: "*.txt;*.lst;*.csv"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
	if err != nil || file == "" {
		return nil, err
	}
	return a.GetPayloadFileInfo(file)
}

func (a *App) GetPayloadFileInfo(path string) (*PayloadFileInfo, error) {
	stat, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info := &PayloadFileInfo{
		Path:      path,
		SizeBytes: stat.Size(),
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		info.LineCount++
		if len(info.Preview) < 10 {
			info.Preview = append(info.Preview, sc.Text())
		}
	}
	return info, sc.Err()
}

// ReadPayloadFile reads a text file from disk and returns its lines as a single
// newline-separated string (comments and blanks stripped). Max 1MB — larger files
// should use Runtime File mode which streams from disk in the Go backend.
func (a *App) ReadPayloadFile(path string) (string, error) {
	stat, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}
	if stat.Size() > 1024*1024 {
		return "", fmt.Errorf("file too large (%d KB) — use Runtime File mode for large wordlists", stat.Size()/1024)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, trimmed)
		}
	}
	return strings.Join(lines, "\n"), nil
}

func (a *App) SetPassiveScanEnabled(enabled bool) {
	a.mu.Lock()
	a.passiveScan = enabled
	a.settings.PassiveScan = enabled
	if a.proxyInst != nil {
		a.proxyInst.SetPassiveScan(enabled)
	}
	s := a.settings
	a.mu.Unlock()
	_ = a.SaveSettings(s)
}

// GetAutoFuzzEnabled returns whether automatic fuzzing is enabled.
func (a *App) GetAutoFuzzEnabled() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.autoFuzz
}

// SetAutoFuzzEnabled enables or disables automatic fuzzing of POST/PUT/PATCH requests.
func (a *App) SetAutoFuzzEnabled(enabled bool) {
	a.mu.Lock()
	a.autoFuzz = enabled
	a.settings.AutoFuzz = enabled
	if a.proxyInst != nil {
		a.proxyInst.SetAutoFuzz(enabled)
	}
	s := a.settings
	a.mu.Unlock()
	_ = a.SaveSettings(s)
}

// persistFinding saves a scanner finding to the history database.
func (a *App) persistFinding(f scanner.Finding, source string) {
	if a.historyDB == nil {
		return
	}
	findingJSON, _ := json.Marshal(f)
	if err := a.historyDB.SaveFindingFull(
		f.CheckName, string(f.Severity), f.URL,
		f.Parameter, f.Payload, f.Evidence, f.Description,
		source, string(findingJSON),
	); err != nil {
		runtime.LogErrorf(a.ctx, "persist finding: %v", err)
	}

	// Save to project if open
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile != nil {
		a.projectFile.SaveFindings([]scanner.Finding{f})
	}
}

func (a *App) importFindingToTracker(f scanner.Finding) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return
	}
	// Use ImportFromScanner (single-element) so the ON CONFLICT behaviour is
	// consistent with the bulk-import path: evidence is APPENDED on collision
	// rather than overwritten. CreateIssue overwrites evidence, meaning a
	// second firing of the same check with different evidence silently loses
	// the first evidence string.
	if _, err := t.ImportFromScanner([]scanner.Finding{f}); err != nil {
		runtime.LogWarningf(a.ctx, "tracker import: %v", err)
	}
}

// ========== REPORT EXPORT ==========

func (a *App) ExportReport(format string) (string, error) {
	dialogOpts := runtime.SaveDialogOptions{
		Title:           "Export Security Report",
		DefaultFilename: "pry-report." + format,
		Filters: []runtime.FileFilter{
			{DisplayName: "HTML Report", Pattern: "*.html"},
			{DisplayName: "JSON Report", Pattern: "*.json"},
			{DisplayName: "CSV Report", Pattern: "*.csv"},
		},
	}
	a.mu.RLock()
	outDir := a.settings.ReportOutputDir
	execSummary := a.settings.ReportExecutiveSummary
	a.mu.RUnlock()
	if outDir != "" {
		if strings.HasPrefix(outDir, "~/") {
			if home, herr := os.UserHomeDir(); herr == nil {
				outDir = filepath.Join(home, outDir[2:])
			}
		}
		dialogOpts.DefaultDirectory = outDir
	}
	filePath, err := runtime.SaveFileDialog(a.ctx, dialogOpts)
	if err != nil || filePath == "" {
		return "", err
	}

	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return "", fmt.Errorf("no tracker database")
	}

	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return "", fmt.Errorf("list issues: %w", err)
	}
	issues = tracker.WithoutFalsePositives(issues)

	var data []byte
	switch format {
	case "html":
		rd := report.ReportData{
			Config: report.ReportConfig{
				Title:                   "Pry Security Report",
				IncludeEvidence:         true,
				IncludeExecutiveSummary: execSummary,
			},
			Issues:     issues,
			ScanDate:   time.Now(),
			Statistics: report.ComputeStats(issues),
		}
		data, err = report.GenerateHTML(rd)
	case "json":
		rd := report.ReportData{
			Config: report.ReportConfig{
				Title:           "Pry Security Report",
				IncludeEvidence: true,
			},
			Issues:     issues,
			ScanDate:   time.Now(),
			Statistics: report.ComputeStats(issues),
		}
		data, err = report.GenerateJSON(rd)
	case "csv":
		data, err = report.GenerateCSV(issues)
	default:
		return "", fmt.Errorf("unknown format: %s", format)
	}
	if err != nil {
		return "", fmt.Errorf("generate %s: %w", format, err)
	}

	if err := os.WriteFile(filePath, data, 0644); err != nil {
		return "", fmt.Errorf("write report: %w", err)
	}
	return filePath, nil
}

// ========== ENCODER/DECODER ==========

// Encode encodes input with the specified scheme.
func (a *App) Encode(input string, scheme string) string {
	switch scheme {
	case "jwt-decode":
		return decodeJWT(input)
	default:
		result, err := proxy.Encode(input, scheme)
		if err != nil {
			return fmt.Sprintf("Error: %v", err)
		}
		return result
	}
}

// Decode decodes input with the specified scheme.
func (a *App) Decode(input string, scheme string) string {
	switch scheme {
	case "jwt-decode":
		return decodeJWT(input)
	default:
		result, err := proxy.Decode(input, scheme)
		if err != nil {
			return fmt.Sprintf("Error: %v", err)
		}
		return result
	}
}

// SmartDecode auto-detects and decodes input.
func (a *App) SmartDecode(input string) SmartDecodeResult {
	decoded, steps := proxy.SmartDecode(input)
	detected := ""
	if len(steps) > 0 {
		detected = steps[0].Encoding
	}
	return SmartDecodeResult{
		Detected: detected,
		Decoded:  decoded,
	}
}

// Hash computes a hash of the input using the specified algorithm.
func (a *App) Hash(input string, algo string) string {
	result, err := proxy.Hash(input, algo)
	if err != nil {
		return fmt.Sprintf("Error: %v", err)
	}
	return result
}

// SupportedHashAlgorithms returns the list of hash algorithm names accepted by Hash().
func (a *App) SupportedHashAlgorithms() []string {
	return proxy.SupportedHashAlgorithms()
}

// SupportedHMACAlgorithms returns the list of HMAC algorithm names accepted by HMAC().
func (a *App) SupportedHMACAlgorithms() []string {
	return proxy.SupportedHMACAlgorithms()
}

// SupportedEncodings returns the list of encoding/decoding format names accepted by Encode/Decode.
func (a *App) SupportedEncodings() []string {
	return proxy.SupportedEncodings()
}

// HMAC computes an HMAC of the input using the given key and algorithm.
func (a *App) HMAC(input, key, algo string) string {
	result, err := proxy.HMAC(input, key, algo)
	if err != nil {
		return fmt.Sprintf("Error: %v", err)
	}
	return result
}

// JWTDecode decodes a JWT token and returns its header, payload, and signature as a map.
func (a *App) JWTDecode(token string) (map[string]interface{}, error) {
	return proxy.JWTDecode(token)
}

// JWTDecodeString decodes a JWT token and returns a formatted JSON string.
func (a *App) JWTDecodeString(token string) (string, error) {
	return proxy.JWTDecodeString(token)
}

func flattenHeaders(h map[string][]string) map[string]string {
	flat := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			flat[k] = strings.Join(vals, ", ")
		}
	}
	return flat
}

func decodeJWT(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "Error: not a valid JWT"
	}
	result := make(map[string]interface{})
	for i, name := range []string{"header", "payload"} {
		if i >= len(parts) {
			break
		}
		padded := parts[i]
		if m := len(padded) % 4; m != 0 {
			padded += strings.Repeat("=", 4-m)
		}
		decoded, err := base64.URLEncoding.DecodeString(padded)
		if err != nil {
			result[name] = fmt.Sprintf("Error decoding: %v", err)
			continue
		}
		var parsed interface{}
		if err := json.Unmarshal(decoded, &parsed); err != nil {
			result[name] = string(decoded)
		} else {
			result[name] = parsed
		}
	}
	out, _ := json.MarshalIndent(result, "", "  ")
	return string(out)
}

// ========== COMPARER ==========

// CompareText performs a line-by-line diff of two strings.
func (a *App) CompareText(textA string, textB string) []DiffChunk {
	diffResult := proxy.DiffLines(textA, textB)
	chunks := make([]DiffChunk, 0, len(diffResult.Diffs))
	for _, d := range diffResult.Diffs {
		chunkType := d.Type
		text := d.Content
		if chunkType == "modified" {
			chunks = append(chunks, DiffChunk{Type: "delete", Text: d.Content1})
			chunks = append(chunks, DiffChunk{Type: "insert", Text: d.Content2})
			continue
		}
		if chunkType == "removed" {
			chunkType = "delete"
		}
		if chunkType == "added" {
			chunkType = "insert"
		}
		chunks = append(chunks, DiffChunk{Type: chunkType, Text: text})
	}
	return chunks
}

// CompareBytes performs a byte-level diff of two strings.
func (a *App) CompareBytes(textA string, textB string) proxy.ByteDiffResult {
	result := proxy.DiffBytes(textA, textB)
	if result == nil {
		return proxy.ByteDiffResult{Mode: "bytes", Identical: true}
	}
	return *result
}

// ========== CERTIFICATES ==========

// GetCACertPEM returns the CA certificate in PEM format.
func (a *App) GetCACertPEM() string {
	if a.ca == nil {
		return ""
	}
	return string(a.ca.CertPEM())
}

// ExportCACert writes the CA certificate PEM to a file.
func (a *App) ExportCACert() (string, error) {
	if a.ca == nil {
		return "", fmt.Errorf("CA not initialized")
	}

	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title:           "Export pry CA Certificate",
		DefaultFilename: "pry-ca.pem",
		Filters: []runtime.FileFilter{
			{DisplayName: "PEM Certificates (*.pem)", Pattern: "*.pem"},
			{DisplayName: "DER Certificates (*.der, *.cer, *.crt)", Pattern: "*.der;*.cer;*.crt"},
			{DisplayName: "All Files (*.*)", Pattern: "*.*"},
		},
	})

	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil
	}

	data, err := caExportBytes(a.ca.CertPEM(), path)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return "", err
	}

	return path, nil
}

// GetCAFingerprint returns the SHA256 fingerprint of the CA certificate.
func (a *App) GetCAFingerprint() string {
	if a.ca == nil {
		return ""
	}
	return caFingerprint(a.ca.CertPEM())
}

// ========== MATCH/REPLACE ==========

// GetMatchReplaceRules returns all match/replace rules.
func (a *App) GetMatchReplaceRules() []*proxy.MatchReplaceRule {
	if a.matchReplace == nil {
		return []*proxy.MatchReplaceRule{}
	}
	return a.matchReplace.ListRules()
}

// AddMatchReplaceRule adds a new match/replace rule.
func (a *App) AddMatchReplaceRule(rule proxy.MatchReplaceRule) error {
	if a.matchReplace == nil {
		return fmt.Errorf("match/replace engine not initialized")
	}
	rule.ID = ""
	if _, err := a.matchReplace.AddRuleFull(rule); err != nil {
		return err
	}
	return a.saveMatchReplaceRules()
}

// UpdateMatchReplaceRule updates an existing match/replace rule in-place, preserving its ID.
func (a *App) UpdateMatchReplaceRule(rule proxy.MatchReplaceRule) error {
	if a.matchReplace == nil {
		return fmt.Errorf("match/replace engine not initialized")
	}
	if err := a.matchReplace.UpdateRuleFull(rule); err != nil {
		return err
	}
	return a.saveMatchReplaceRules()
}

// DeleteMatchReplaceRule removes a match/replace rule by ID.
func (a *App) DeleteMatchReplaceRule(id string) error {
	if a.matchReplace == nil {
		return fmt.Errorf("match/replace engine not initialized")
	}
	if err := a.matchReplace.RemoveRule(id); err != nil {
		return err
	}
	return a.saveMatchReplaceRules()
}

// ToggleMatchReplaceRule enables or disables a match/replace rule.
func (a *App) ToggleMatchReplaceRule(id string, enabled bool) error {
	if a.matchReplace == nil {
		return fmt.Errorf("match/replace engine not initialized")
	}
	if err := a.matchReplace.ToggleRule(id, enabled); err != nil {
		return err
	}
	return a.saveMatchReplaceRules()
}

// saveMatchReplaceRules keeps the rules across restarts, in the file the
// CLI proxy and the MCP server also read.
func (a *App) saveMatchReplaceRules() error {
	return a.matchReplace.SaveFile(proxy.DefaultMatchReplacePath())
}

// loadMatchReplaceRules restores saved rules. A rule the engine no longer
// accepts is skipped and reported in the log.
func (a *App) loadMatchReplaceRules() {
	skipped, err := a.matchReplace.LoadFile(proxy.DefaultMatchReplacePath())
	if err != nil {
		log.Printf("match/replace rules not loaded: %v", err)
		return
	}
	for _, e := range skipped {
		log.Printf("match/replace %v (skipped)", e)
	}
}

// ========== SCOPE ==========

// GetScopePatterns returns the current scope include patterns.
func (a *App) GetScopePatterns() []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.proxyInst != nil {
		return a.proxyInst.ScopePatterns()
	}
	return []string{}
}

// SetScopePatterns replaces all scope include patterns while preserving existing exclude patterns.
func (a *App) SetScopePatterns(patterns []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	newScope := proxy.NewScope()
	for _, p := range patterns {
		if err := newScope.AddInclude(p); err != nil {
			return fmt.Errorf("invalid pattern %q: %w", p, err)
		}
	}
	if a.scope != nil {
		for _, p := range a.scope.Patterns() {
			if len(p) > 1 && p[0] == '!' {
				_ = newScope.AddExclude(p[1:])
			}
		}
	}
	a.scope = newScope
	if a.proxyInst != nil {
		a.proxyInst.SetScope(newScope)
	}
	return nil
}

// SetScopeEnforced enables or disables scope enforcement.
func (a *App) SetScopeEnforced(enforced bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.proxyInst != nil {
		a.proxyInst.SetScopeEnforced(enforced)
	}
}

// GetScopeEnforced returns whether scope enforcement is enabled.
func (a *App) GetScopeEnforced() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.proxyInst != nil {
		return a.proxyInst.ScopeEnforced()
	}
	return false
}

// GetScopeExcludePatterns returns the current scope exclude patterns.
func (a *App) GetScopeExcludePatterns() []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.scope != nil {
		patterns := a.scope.Patterns()
		excludes := make([]string, 0)
		for _, p := range patterns {
			if len(p) > 0 && p[0] == '!' {
				excludes = append(excludes, p[1:])
			}
		}
		return excludes
	}
	return []string{}
}

// SetScopeExcludePatterns replaces all scope exclude patterns.
func (a *App) SetScopeExcludePatterns(patterns []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.scope == nil {
		a.scope = proxy.NewScope()
	}

	newScope := proxy.NewScope()
	for _, p := range a.scope.Patterns() {
		if len(p) > 0 && p[0] != '!' {
			if err := newScope.AddInclude(p); err != nil {
				return fmt.Errorf("invalid include pattern %q: %w", p, err)
			}
		}
	}
	for _, p := range patterns {
		if err := newScope.AddExclude(p); err != nil {
			return fmt.Errorf("invalid exclude pattern %q: %w", p, err)
		}
	}
	a.scope = newScope
	if a.proxyInst != nil {
		a.proxyInst.SetScope(newScope)
	}
	return nil
}

// TestScope tests whether a URL is in scope.
func (a *App) TestScope(url string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.scope != nil {
		return a.scope.InScope(url)
	}
	return true
}

// ========== EXTENSIONS ==========

// GetExtensions returns info about all loaded extensions.
func (a *App) GetExtensions() []ExtensionInfo {
	exts := a.extRegistry.List()
	infos := make([]ExtensionInfo, len(exts))
	for i, ext := range exts {
		items := make([]ExtensionContextMenuItem, len(ext.ContextMenuItems))
		for j, entry := range ext.ContextMenuItems {
			items[j] = ExtensionContextMenuItem{Label: entry.Label, Action: entry.Action}
		}
		infos[i] = ExtensionInfo{
			ID:                ext.ID,
			Name:              ext.Name,
			Description:       ext.Description,
			Version:           ext.Version,
			Author:            ext.Author,
			Enabled:           ext.Enabled,
			HasErrors:         ext.HasErrors,
			Builtin:           ext.Builtin,
			Path:              ext.Path,
			ContextMenuItems:  items,
			HasScannerChecks:  ext.HasScannerChecks(),
			HasProxyListeners: ext.HasProxyListeners(),
			Capabilities:      ext.Capabilities,
		}
	}
	return infos
}

// RunSingleExtensionOnURL fires scanner checks for a specific extension against a URL.
func (a *App) RunSingleExtensionOnURL(extID, targetURL string) []ExtensionFinding {
	ext := a.extRegistry.Get(extID)
	if ext == nil || !ext.Enabled {
		return nil
	}

	// Make a real HTTP request so extensions have actual data to analyze
	parsedURL, urlErr := url.Parse(targetURL)
	reqInfo := extensions.RequestInfo{
		Method: "GET",
		URL:    targetURL,
		Host:   targetURL,
		Path:   "/",
	}
	respInfo := extensions.ResponseInfo{Status: 200, Body: ""}
	if urlErr == nil {
		reqInfo.Host = parsedURL.Host
		reqInfo.Path = parsedURL.Path
		if reqInfo.Path == "" {
			reqInfo.Path = "/"
		}
		if parsedURL.RawQuery != "" {
			reqInfo.Path += "?" + parsedURL.RawQuery
		}
	}
	// Fetch the actual page
	httpResp, fetchErr := proxy.Repeat(proxy.RepeatRequest{
		Method:          "GET",
		URL:             targetURL,
		Timeout:         10,
		FollowRedirects: true,
		MaxRedirects:    5,
	})
	if fetchErr == nil && httpResp != nil {
		respInfo.Status = httpResp.Status
		respInfo.Body = httpResp.Body
		hdrs := make(map[string]string)
		for k, vals := range httpResp.Headers {
			if len(vals) > 0 {
				hdrs[k] = vals[0]
			}
		}
		respInfo.Headers = hdrs
	}
	issues := ext.CallScannerChecks(reqInfo, respInfo)

	results := make([]ExtensionFinding, 0, len(issues))
	for _, iss := range issues {
		u := iss.URL
		if u == "" {
			u = targetURL
		}
		results = append(results, ExtensionFinding{
			Name:        iss.Name,
			Detail:      iss.Detail,
			Severity:    iss.Severity,
			Confidence:  iss.Confidence,
			Remediation: iss.Remediation,
			URL:         u,
			Extension:   ext.Name,
		})
	}
	return results
}

// GetExtensionOutput drains buffered extension output messages.
// The frontend should call this to retrieve startup errors, console.log output, etc.
func (a *App) GetExtensionOutput() []extensions.OutputEntry {
	return a.extRegistry.DrainOutputs()
}

func (a *App) LoadExtensionDialog() (string, error) {
	file, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select Extension File",
		Filters: []runtime.FileFilter{
			{DisplayName: "JavaScript (*.js)", Pattern: "*.js"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
	if err != nil {
		return "", fmt.Errorf("file dialog: %w", err)
	}
	if file == "" {
		return "", nil
	}
	if err := a.extRegistry.Load(file); err != nil {
		return "", err
	}
	return filepath.Base(file), nil
}

func (a *App) LoadExtension(path string) error {
	err := a.extRegistry.Load(path)
	if err != nil {
		runtime.EventsEmit(a.ctx, "extension:output", map[string]interface{}{
			"id":      filepath.Base(path),
			"message": fmt.Sprintf("Failed to load: %v", err),
			"level":   "error",
		})
	}
	return err
}

// UnloadExtension removes a loaded extension.
func (a *App) UnloadExtension(id string) error {
	return a.extRegistry.Unload(id)
}

// ToggleExtension enables or disables an extension.
func (a *App) ToggleExtension(id string, enabled bool) error {
	return a.extRegistry.Toggle(id, enabled)
}

// RunExtensionContextAction invokes a context menu handler registered by an extension.
// targetURL is the URL the user right-clicked on. Request data is built from
// proxy history when available, giving the extension handler full request context.
func (a *App) RunExtensionContextAction(extID, action, targetURL string) interface{} {
	// Build request data from proxy history if we have an entry for this URL.
	requestData := contextActionRequestData(targetURL, a.GetHistory(500, 0))

	result, err := a.extRegistry.InvokeContextMenuAction(extID, action, targetURL, requestData)
	if err != nil {
		runtime.EventsEmit(a.ctx, "extension:output", map[string]interface{}{
			"id":      extID,
			"message": fmt.Sprintf("Context action %q error: %v", action, err),
			"level":   "error",
		})
		return nil
	}
	return result
}

// GetExtensionProfiles returns all available extension profiles.
func (a *App) GetExtensionProfiles() []extensions.ExtensionProfile {
	return a.extRegistry.GetProfiles()
}

// ApplyExtensionProfile enables only the extensions in the named profile.
func (a *App) ApplyExtensionProfile(profileID string) error {
	profiles := a.extRegistry.GetProfiles()
	for _, p := range profiles {
		if p.ID == profileID {
			a.extRegistry.ApplyProfile(p)
			return nil
		}
	}
	return fmt.Errorf("profile %q not found", profileID)
}

// GetExtensionConfig returns all config key-value pairs for an extension.
func (a *App) GetExtensionConfig(extID string) map[string]string {
	api := a.extRegistry.API()
	if api.GetStorage == nil {
		return nil
	}
	// Read all keys — the storage is a flat key-value map per extension.
	// We read the full config file to get all keys for this extension.
	home, _ := os.UserHomeDir()
	data, err := os.ReadFile(filepath.Join(home, ".pry", "extension_config.json"))
	if err != nil {
		return nil
	}
	var cfg map[string]map[string]string
	if json.Unmarshal(data, &cfg) != nil {
		return nil
	}
	return cfg[extID]
}

// SetExtensionConfig sets a config value for an extension.
func (a *App) SetExtensionConfig(extID, key, value string) error {
	api := a.extRegistry.API()
	if api.SetStorage == nil {
		return fmt.Errorf("extension config storage not initialized")
	}
	return api.SetStorage(extID, key, value)
}

// ═══════════════════════════════════════════════════════════════════════
// Bug Bounty Platform — Wails bindings
// ═══════════════════════════════════════════════════════════════════════

// BountyTarget is the frontend-facing target type.
type BountyTarget struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Type         string              `json:"type"`
	URLs         []string            `json:"urls"`
	Platform     string              `json:"platform"`
	Program      string              `json:"program"`
	Notes        string              `json:"notes"`
	InScope      []string            `json:"in_scope"`
	OutOfScope   []string            `json:"out_of_scope"`
	Rules        string              `json:"rules"`
	AuthProfiles []BountyAuthProfile `json:"auth_profiles"`
	DockerImage  string              `json:"docker_image"`
	SourcePath   string              `json:"source_path"`
}

// BountyAuthProfile is a single auth configuration for a target.
type BountyAuthProfile struct {
	Name     string            `json:"name"`
	Type     string            `json:"type"` // bearer, cookie, basic, api_key
	Headers  map[string]string `json:"headers"`
	Token    string            `json:"token"`
	Username string            `json:"username"`
	Password string            `json:"password"`
}

// BountyHuntStep is a single step emitted during a hunt.
type BountyHuntStep struct {
	Phase   string `json:"phase"`
	Message string `json:"message"`
	Time    string `json:"time"`
	Data    string `json:"data"` // JSON payload for UI
}

// BountyHuntSummary is the result summary returned after a hunt.
type BountyHuntSummary struct {
	Status            string `json:"status"`
	Duration          string `json:"duration"`
	CrawledURLs       int    `json:"crawled_urls"`
	RawFindings       int    `json:"raw_findings"`
	ValidatedFindings int    `json:"validated_findings"`
	CritiquedFindings int    `json:"critiqued_findings"`
	Reports           int    `json:"reports"`
	Submissions       int    `json:"submissions"`
	Error             string `json:"error,omitempty"`
}

// BountyValidationResult is a frontend-facing validation result.
type BountyValidationResult struct {
	Validated   bool              `json:"validated"`
	ValidatorID string            `json:"validator_id"`
	Evidence    string            `json:"evidence"`
	Confidence  float64           `json:"confidence"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// ─── Rich hunt-result DTOs (frontend-facing) ─────────────────────────────────
// The hunt is a confidence funnel: raw findings → deterministic-validator
// confirmed → AI-critiqued + HTTP-reproduced (with PoC) → report → submission.
// These DTOs surface every tier so the user can read the actual confirmed
// output, not just counts.

// BountyPOC is a generated proof-of-concept for a finding.
type BountyPOC struct {
	CurlCommand      string   `json:"curl_command"`
	Steps            []string `json:"steps"`
	Impact           string   `json:"impact"`
	Remediation      string   `json:"remediation"`
	CritiqueVerified bool     `json:"critique_verified"`
}

// BountyFinding is a frontend-facing finding carrying, where available, its
// deterministic-validator proof, AI critique / HTTP-reproduction result, and PoC.
type BountyFinding struct {
	CheckName   string  `json:"check_name"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Confidence  string  `json:"confidence"`
	URL         string  `json:"url"`
	Parameter   string  `json:"parameter"`
	Evidence    string  `json:"evidence"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation"`
	RawRequest  string  `json:"raw_request"`
	RawResponse string  `json:"raw_response"`

	Validated           bool    `json:"validated"`
	ValidatorID         string  `json:"validator_id"`
	ValidatorEvidence   string  `json:"validator_evidence"`
	ValidatorConfidence float64 `json:"validator_confidence"`

	Reproduced       bool   `json:"reproduced"`
	CritiqueEvidence string `json:"critique_evidence"`
	CritiqueNotes    string `json:"critique_notes"`

	POC *BountyPOC `json:"poc,omitempty"`
}

// BountyReportView is a frontend-facing generated report.
type BountyReportView struct {
	ProgramID         string   `json:"program_id"`
	Title             string   `json:"title"`
	Severity          string   `json:"severity"`
	VulnType          string   `json:"vuln_type"`
	Description       string   `json:"description"`
	StepsToReproduce  []string `json:"steps_to_reproduce"`
	Impact            string   `json:"impact"`
	PoC               string   `json:"poc"`
	HasValidatorProof bool     `json:"has_validator_proof"`
}

// BountySubmissionView is a frontend-facing submission record.
type BountySubmissionView struct {
	ReportID string `json:"report_id"`
	URL      string `json:"url"`
	Status   string `json:"status"`
	Platform string `json:"platform"`
}

// BountyHuntResult is the full, structured outcome of a hunt for the UI.
type BountyHuntResult struct {
	Available         bool                   `json:"available"`
	Status            string                 `json:"status"`
	Error             string                 `json:"error,omitempty"`
	TargetName        string                 `json:"target_name"`
	Duration          string                 `json:"duration"`
	Counts            BountyHuntSummary      `json:"counts"`
	CritiquedFindings []BountyFinding        `json:"critiqued_findings"`
	ValidatedFindings []BountyFinding        `json:"validated_findings"`
	RawFindings       []BountyFinding        `json:"raw_findings"`
	Reports           []BountyReportView     `json:"reports"`
	Submissions       []BountySubmissionView `json:"submissions"`
	Ledger            BountyLedgerSummary    `json:"ledger"`
}

// BountyLedgerSummary is the traffic accounting of a hunt.
type BountyLedgerSummary struct {
	Total     int            `json:"total"`
	Discovery int            `json:"discovery"`
	BySource  map[string]int `json:"by_source"`
	Budget    int            `json:"budget"`
	Exhausted bool           `json:"exhausted"`
	File      string         `json:"file"`
}

func bountyFindingFromScanner(f scanner.Finding) BountyFinding {
	return BountyFinding{
		CheckName:   f.CheckName,
		Severity:    string(f.Severity),
		CVSS:        f.CVSS,
		Confidence:  string(f.Confidence),
		URL:         f.URL,
		Parameter:   f.Parameter,
		Evidence:    f.Evidence,
		Description: f.Description,
		Remediation: f.Remediation,
		RawRequest:  f.RawRequest,
		RawResponse: f.RawResponse,
	}
}

func bountyFindingFromValidated(v bountyagent.ValidatedFinding) BountyFinding {
	b := bountyFindingFromScanner(v.Finding)
	b.Validated = v.Validation.Validated
	b.ValidatorID = string(v.Validation.ValidatorID)
	b.ValidatorEvidence = v.Validation.Evidence
	b.ValidatorConfidence = v.Validation.Confidence
	return b
}

func bountyFindingFromCritiqued(c bountyagent.CritiquedFinding) BountyFinding {
	b := bountyFindingFromScanner(c.Finding)
	b.Validated = c.Validation.Validated
	b.ValidatorID = string(c.Validation.ValidatorID)
	b.ValidatorEvidence = c.Validation.Evidence
	b.ValidatorConfidence = c.Validation.Confidence
	b.Reproduced = c.Critique.Reproduced
	b.CritiqueEvidence = c.Critique.Evidence
	b.CritiqueNotes = c.Critique.Notes
	if c.POC != nil {
		b.POC = &BountyPOC{
			CurlCommand:      c.POC.CurlCommand,
			Steps:            c.POC.Steps,
			Impact:           c.POC.Impact,
			Remediation:      c.POC.Remediation,
			CritiqueVerified: c.POC.CritiqueVerified,
		}
	}
	return b
}

// buildBountyHuntResult maps an internal HuntResult to the frontend DTO.
func buildBountyHuntResult(res *bountyagent.HuntResult) *BountyHuntResult {
	if res == nil {
		return &BountyHuntResult{Available: false, Status: "idle"}
	}
	out := &BountyHuntResult{
		Available:  true,
		Status:     string(res.Status),
		Error:      res.Error,
		TargetName: res.Target.Name,
		Duration:   res.Duration.Round(time.Second).String(),
		Ledger: BountyLedgerSummary{
			Total: res.Ledger.Total, Discovery: res.Ledger.Discovery, BySource: res.Ledger.BySource,
			Budget: res.Ledger.Budget, Exhausted: res.Ledger.Exhausted, File: res.Ledger.File,
		},
		Counts: BountyHuntSummary{
			Status:            string(res.Status),
			Duration:          res.Duration.Round(time.Second).String(),
			CrawledURLs:       len(res.CrawledURLs),
			RawFindings:       len(res.RawFindings),
			ValidatedFindings: len(res.ValidatedFindings),
			CritiquedFindings: len(res.CritiquedFindings),
			Reports:           len(res.Reports),
			Submissions:       len(res.Submissions),
		},
		CritiquedFindings: make([]BountyFinding, 0, len(res.CritiquedFindings)),
		ValidatedFindings: make([]BountyFinding, 0, len(res.ValidatedFindings)),
		RawFindings:       make([]BountyFinding, 0, len(res.RawFindings)),
		Reports:           make([]BountyReportView, 0, len(res.Reports)),
		Submissions:       make([]BountySubmissionView, 0, len(res.Submissions)),
	}
	for _, c := range res.CritiquedFindings {
		out.CritiquedFindings = append(out.CritiquedFindings, bountyFindingFromCritiqued(c))
	}
	for _, v := range res.ValidatedFindings {
		out.ValidatedFindings = append(out.ValidatedFindings, bountyFindingFromValidated(v))
	}
	for _, f := range res.RawFindings {
		out.RawFindings = append(out.RawFindings, bountyFindingFromScanner(f))
	}
	for _, r := range res.Reports {
		out.Reports = append(out.Reports, BountyReportView{
			ProgramID:         r.ProgramID,
			Title:             r.Title,
			Severity:          r.Severity,
			VulnType:          r.VulnType,
			Description:       r.Description,
			StepsToReproduce:  r.StepsToReproduce,
			Impact:            r.Impact,
			PoC:               r.PoC,
			HasValidatorProof: r.ValidatorProof != nil,
		})
	}
	for _, s := range res.Submissions {
		out.Submissions = append(out.Submissions, BountySubmissionView{
			ReportID: s.ReportID,
			URL:      s.URL,
			Status:   s.Status,
			Platform: s.Platform,
		})
	}
	return out
}

func (a *App) ensureBountyTargets() *targets.TargetStore {
	a.bountyMu.Lock()
	defer a.bountyMu.Unlock()
	if a.bountyTargets != nil {
		return a.bountyTargets
	}
	home, _ := os.UserHomeDir()
	store, err := targets.OpenStore(filepath.Join(home, ".pry", "targets.db"))
	if err != nil {
		return nil
	}
	a.bountyTargets = store
	return store
}

// GetBountyTargets returns all configured bounty targets.
func (a *App) GetBountyTargets() []BountyTarget {
	store := a.ensureBountyTargets()
	if store == nil {
		return nil
	}
	tgts, err := store.List()
	if err != nil {
		return nil
	}
	result := make([]BountyTarget, len(tgts))
	for i, t := range tgts {
		authProfiles := make([]BountyAuthProfile, len(t.Auth))
		for j, ap := range t.Auth {
			authProfiles[j] = BountyAuthProfile{
				Name: ap.Name, Type: ap.Type, Headers: ap.Headers,
				Token: ap.Token, Username: ap.Username, Password: ap.Password,
			}
		}
		result[i] = BountyTarget{
			ID:           t.ID,
			Name:         t.Name,
			Type:         string(t.Type),
			URLs:         t.URLs,
			Platform:     t.Platform.Platform,
			Program:      t.Platform.ProgramID,
			Notes:        t.Notes,
			InScope:      t.Scope.InScope,
			OutOfScope:   t.Scope.OutOfScope,
			Rules:        t.Scope.Rules,
			AuthProfiles: authProfiles,
			DockerImage:  t.DockerImage,
			SourcePath:   t.SourcePath,
		}
	}
	return result
}

// UpdateBountyTarget updates an existing target with full data including scope and auth.
func (a *App) UpdateBountyTarget(bt BountyTarget) error {
	store := a.ensureBountyTargets()
	if store == nil {
		return fmt.Errorf("target store not available")
	}
	existing, err := store.Get(bt.ID)
	if err != nil {
		return err
	}
	existing.Name = bt.Name
	existing.Type = targets.TargetType(bt.Type)
	existing.URLs = bt.URLs
	existing.Notes = bt.Notes
	existing.DockerImage = bt.DockerImage
	existing.SourcePath = bt.SourcePath
	existing.Platform = targets.PlatformInfo{Platform: bt.Platform, ProgramID: bt.Program}
	existing.Scope = targets.ScopeConfig{
		InScope:    bt.InScope,
		OutOfScope: bt.OutOfScope,
		Rules:      bt.Rules,
	}
	auth := make([]targets.AuthProfile, len(bt.AuthProfiles))
	for i, ap := range bt.AuthProfiles {
		auth[i] = targets.AuthProfile{
			Name: ap.Name, Type: ap.Type, Headers: ap.Headers,
			Token: ap.Token, Username: ap.Username, Password: ap.Password,
		}
	}
	existing.Auth = auth
	return store.Update(*existing)
}

// SavePlatformAPIKey saves an API key for a bug bounty platform.
func (a *App) SavePlatformAPIKey(platformName, apiKey, username string) error {
	cfg := bounty.LoadConfig()
	pc := cfg.Platforms[platformName]
	pc.APIKey = apiKey
	if username != "" {
		pc.Username = username
	}
	pc.Enabled = apiKey != ""
	cfg.Platforms[platformName] = pc
	return bounty.SaveConfig(cfg)
}

// SetDefaultPlatform sets the default bug bounty platform.
func (a *App) SetDefaultPlatform(platformName string) error {
	cfg := bounty.LoadConfig()
	cfg.DefaultPlatform = platformName
	return bounty.SaveConfig(cfg)
}

// AddBountyTarget adds a new bounty target.
func (a *App) AddBountyTarget(name, targetType, platform, program, notes string, urls []string) error {
	store := a.ensureBountyTargets()
	if store == nil {
		return fmt.Errorf("target store not available")
	}
	t := targets.Target{
		Name:  name,
		Type:  targets.TargetType(targetType),
		URLs:  urls,
		Notes: notes,
		Platform: targets.PlatformInfo{
			Platform:  platform,
			ProgramID: program,
		},
	}
	return store.Add(t)
}

// DeleteBountyTarget removes a target.
func (a *App) DeleteBountyTarget(id string) error {
	store := a.ensureBountyTargets()
	if store == nil {
		return fmt.Errorf("target store not available")
	}
	return store.Delete(id)
}

// StartBountyHunt starts an autonomous bounty hunt against a target.
// Hunt progress is streamed via "bounty:step" events. Completion via "bounty:done".
// bountyStepFromSubagent converts a subagent investigation step into a bounty
// hunt step so subagent activity appears in the live hunt log.
func bountyStepFromSubagent(step ai.InvestigationStep) BountyHuntStep {
	msg := step.Action
	if step.Output != "" {
		msg = fmt.Sprintf("%s — %s", step.Action, truncateForSubagent(step.Output, 200))
	} else if step.Error != "" {
		msg = fmt.Sprintf("%s — error: %s", step.Action, step.Error)
	}
	return BountyHuntStep{
		Phase:   "subagent",
		Message: msg,
		Time:    time.Now().Format("15:04:05"),
		Data:    step.Input,
	}
}

func (a *App) StartBountyHunt(targetID string, critique bool, discovery bool, scanProfile string, orchestratorModel string, critiqueModel string) error {
	store := a.ensureBountyTargets()
	if store == nil {
		return fmt.Errorf("target store not available")
	}
	target, err := store.Get(targetID)
	if err != nil {
		return fmt.Errorf("target not found: %w", err)
	}
	if len(target.URLs) == 0 {
		return fmt.Errorf("target %q has no URLs to hunt", target.Name)
	}

	// One hunt at a time: a second start used to replace the running agent, which
	// left the first hunt running with no way to stop it or read its status.
	a.bountyMu.Lock()
	if a.bountyAgent != nil {
		a.bountyMu.Unlock()
		return fmt.Errorf("a hunt is already running — stop it before starting another")
	}
	a.bountyMu.Unlock()

	// Build validator registry
	a.collaboratorMu.Lock()
	oob := a.collaborator
	a.collaboratorMu.Unlock()

	var opts []validator.RegistryOption
	if oob != nil && oob.Registered() {
		opts = append(opts, validator.WithInteractsh(oob))
	}
	opts = append(opts, validator.WithHTTPTimeout(10))
	vals := validator.NewRegistry(opts...)

	// Build scanner
	scan := scanner.New(5, 10*time.Second)
	if oob != nil {
		scan.OOBClient = oob
	}

	// Build platform registry
	bountyCfg := bounty.LoadConfig()
	platforms := bounty.NewRegistry(bountyCfg)

	cfg := bountyagent.DefaultConfig()
	cfg.Roles = bountyagent.LoadModelRoles()

	huntCfg := a.GetBountyHuntConfig()
	if huntCfg.HuntTimeoutMinutes > 0 {
		cfg.HuntTimeoutMinutes = huntCfg.HuntTimeoutMinutes
	}
	if huntCfg.MaxRequests > 0 {
		cfg.MaxRequests = huntCfg.MaxRequests
	}
	cfg.RequireApproval = huntCfg.RequireApproval
	cfg.ValidationRequired = !huntCfg.ReportUnconfirmed
	if huntCfg.MinSeverity != "" {
		cfg.MinSeverity = huntCfg.MinSeverity
	}
	if huntCfg.WebhookURL != "" {
		cfg.WebhookURL = huntCfg.WebhookURL
	}
	if huntCfg.ProviderTimeout > 0 {
		cfg.ProviderTimeout = huntCfg.ProviderTimeout
	}
	cfg.TieredModels = huntCfg.TieredModels

	cfg.CritiqueEnabled = critique
	cfg.SubdomainEnum = discovery
	cfg.CheckpointEnabled = true
	if scanProfile != "" {
		cfg.ScanProfile = scanProfile
	}
	// The Hunt tab picks a provider and a model together. Unless per-role tiered
	// models are enabled, both go to the agent — sending only the model paired
	// it with whatever provider the role file happened to name.
	// Provider left on "Models tab" with an automatic model keeps the role as
	// the Models tab configured it.
	if auto, _ := ai.ParseAutoModel(orchestratorModel); auto && huntCfg.OrchestratorProvider == "" {
		orchestratorModel = ""
	}
	if auto, _ := ai.ParseAutoModel(critiqueModel); auto && huntCfg.CritiqueProvider == "" {
		critiqueModel = ""
	}
	if orchestratorModel != "" {
		cfg.Roles.Orchestrator.Model = orchestratorModel
		if !huntCfg.TieredModels && huntCfg.OrchestratorProvider != "" {
			cfg.Roles.Orchestrator.Provider = huntCfg.OrchestratorProvider
		}
	}
	if critiqueModel != "" {
		cfg.Roles.Critique.Model = critiqueModel
		if !huntCfg.TieredModels && huntCfg.CritiqueProvider != "" {
			cfg.Roles.Critique.Provider = huntCfg.CritiqueProvider
		}
	}

	// Auto-detect proxy
	a.mu.RLock()
	if a.proxyInst != nil && a.proxyInst.Running() {
		cfg.ProxyURL = fmt.Sprintf("http://%s", a.proxyInst.Addr())
	}
	a.mu.RUnlock()

	// Tool deps for AI agents
	td := ai.ToolDeps{
		SendRequest: func(method, url string, headers map[string]string, body string) (int, map[string][]string, string, int64, error) {
			resp, err := proxy.Repeat(proxy.RepeatRequest{
				Method:  method,
				URL:     url,
				Headers: headers,
				Body:    body,
				Timeout: 10,
			})
			if err != nil {
				return 0, nil, "", 0, err
			}
			return resp.Status, resp.Headers, strings.ToValidUTF8(resp.Body, ""), resp.DurationMs, nil
		},
		ScanURL: func(url string) (string, error) {
			findings, err := a.ScanWithProfile(url, "normal")
			if err != nil {
				return "", err
			}
			data, _ := json.Marshal(findings)
			return string(data), nil
		},
		SearchHistory: func(host, pathContains string) (string, error) {
			// Basic history search
			entries := a.GetHistory(100, 0)
			var results []interface{}
			for _, e := range entries {
				if (host == "" || strings.Contains(e.Host, host)) && (pathContains == "" || strings.Contains(e.Path, pathContains)) {
					results = append(results, e)
				}
			}
			data, _ := json.Marshal(results)
			return string(data), nil
		},
		RunExtension: func(extID, url string) (string, error) {
			if extID == "" {
				results := a.RunExtensionScansOnURL(url)
				if len(results) == 0 {
					return "No findings from extension scans.", nil
				}
				data, _ := json.MarshalIndent(results, "", "  ")
				return string(data), nil
			}
			results := a.RunSingleExtensionOnURL(extID, url)
			if len(results) == 0 {
				return fmt.Sprintf("Extension %s found no issues.", extID), nil
			}
			data, _ := json.MarshalIndent(results, "", "  ")
			return string(data), nil
		},
		ListExtensions: func() (string, error) {
			exts := a.GetExtensions()
			data, _ := json.Marshal(exts)
			return string(data), nil
		},
		RunExternalTools: func(url string) (string, error) {
			return a.runExternalToolsForAgent(url)
		},
		AthenaSearch: func(query string) (string, error) {
			tcfg := a.GetToolchainConfig()
			return toolchain.AthenaSearch(tcfg.Athena, query)
		},
		SidekickQuery: func(hostIP string) (string, error) {
			tcfg := a.GetToolchainConfig()
			return toolchain.SidekickQueryVulns(tcfg.Sidekick, hostIP)
		},
	}

	// Confine every tool that sends traffic to the target's scope. The models
	// choose the URLs; the program rules decide which of them may be touched.
	scopeCheck := func(u string) error {
		if bountyagent.InScope(*target, u) {
			return nil
		}
		return fmt.Errorf("refused: %s is outside the scope of target %q", u, target.Name)
	}
	// huntAgent is set once the agent exists; the tool wrappers below record
	// every request a model sends in the hunt's ledger and stop when the
	// request budget is spent.
	var huntAgent *bountyagent.BountyAgent
	spend := func(method, u, note string) error {
		if huntAgent == nil {
			return nil
		}
		return huntAgent.Ledger().Spend(bountyagent.LedgerAITool, method, u, note)
	}
	sendRequest, scanURL, runExtension, runExternalTools := td.SendRequest, td.ScanURL, td.RunExtension, td.RunExternalTools
	td.SendRequest = func(method, url string, headers map[string]string, body string) (int, map[string][]string, string, int64, error) {
		if err := scopeCheck(url); err != nil {
			return 0, nil, "", 0, err
		}
		if err := spend(method, url, "send_request"); err != nil {
			return 0, nil, "", 0, err
		}
		return sendRequest(method, url, headers, body)
	}
	td.ScanURL = func(url string) (string, error) {
		if err := scopeCheck(url); err != nil {
			return "", err
		}
		if err := spend("", url, "scan_url"); err != nil {
			return "", err
		}
		return scanURL(url)
	}
	td.RunExtension = func(extID, url string) (string, error) {
		if err := scopeCheck(url); err != nil {
			return "", err
		}
		if err := spend("", url, "extension:"+extID); err != nil {
			return "", err
		}
		return runExtension(extID, url)
	}
	td.RunExternalTools = func(url string) (string, error) {
		if err := scopeCheck(url); err != nil {
			return "", err
		}
		if err := spend("", url, "external_tools"); err != nil {
			return "", err
		}
		return runExternalTools(url)
	}

	// SpawnSubagent is wired after td is defined (it references td's tools). The
	// subagent inherits the basic tools but cannot spawn further subagents or run
	// external tools, preventing unbounded recursion. It defaults to the hunt's
	// orchestrator provider/model.
	subProviderDefault := cfg.Roles.Orchestrator.Provider
	subModelDefault := cfg.Roles.Orchestrator.Model
	td.SpawnSubagent = func(ctx context.Context, goal string, subProvider string, subModel string) (string, error) {
		subDeps := ai.ToolDeps{
			SendRequest:    td.SendRequest,
			ScanURL:        td.ScanURL,
			SearchHistory:  td.SearchHistory,
			RunExtension:   td.RunExtension,
			ListExtensions: td.ListExtensions,
			AthenaSearch:   td.AthenaSearch,
			SidekickQuery:  td.SidekickQuery,
		}
		subTools := ai.BuildTools(subDeps)
		subAgent := ai.NewAgent(a.aiRegistry, subTools, 8)
		if subProvider == "" {
			subProvider = subProviderDefault
		}
		if subModel == "" {
			subModel = subModelDefault
		}
		result := subAgent.Investigate(
			ctx,
			fmt.Sprintf("SUBAGENT TASK: %s\n\nYou are a focused subagent. Complete this specific task and report. Be concise.", goal),
			subProvider,
			subModel,
			func(step ai.InvestigationStep) {
				step.Action = "subagent:" + step.Action
				runtime.EventsEmit(a.ctx, "bounty:step", bountyStepFromSubagent(step))
			},
			func(chunk ai.StreamChunk) {},
		)
		if result.Summary != "" {
			return fmt.Sprintf("Subagent completed:\n\n%s", result.Summary), nil
		}
		if result.Error != "" {
			return "", fmt.Errorf("subagent error: %s", result.Error)
		}
		return "Subagent completed but produced no findings.", nil
	}

	agent := bountyagent.New(a.aiRegistry, scan, vals, platforms, store, oob, td, cfg)
	huntAgent = agent

	a.bountyMu.Lock()
	if a.bountyAgent != nil {
		a.bountyMu.Unlock()
		return fmt.Errorf("a hunt is already running — stop it before starting another")
	}
	a.bountyAgent = agent
	a.bountyMu.Unlock()

	// Run in background goroutine, stream steps via events
	go func() {
		var result *bountyagent.HuntResult
		var huntErr error

		// Whatever happens in the hunt — including a panic in a scanner check or
		// a tool — the agent slot is released and the UI is told it is over.
		defer func() {
			if r := recover(); r != nil {
				huntErr = fmt.Errorf("hunt crashed: %v", r)
				if result == nil {
					result = &bountyagent.HuntResult{Target: *target}
				}
				result.Status = bountyagent.StatusError
				result.Error = huntErr.Error()
			}

			a.bountyMu.Lock()
			a.bountyResult = result
			if a.bountyAgent == agent {
				a.bountyAgent = nil
			}
			a.bountyMu.Unlock()

			summary := BountyHuntSummary{Status: "error"}
			if result != nil {
				// The result's own status tells a user stop or a timeout
				// ("stopped") apart from a failure ("error").
				summary = BountyHuntSummary{
					Status:            string(result.Status),
					Duration:          result.Duration.Round(time.Second).String(),
					CrawledURLs:       len(result.CrawledURLs),
					RawFindings:       len(result.RawFindings),
					ValidatedFindings: len(result.ValidatedFindings),
					CritiquedFindings: len(result.CritiquedFindings),
					Reports:           len(result.Reports),
					Submissions:       len(result.Submissions),
					Error:             result.Error,
				}
			} else if huntErr != nil {
				summary.Error = huntErr.Error()
			}
			runtime.EventsEmit(a.ctx, "bounty:done", summary)
		}()

		result, huntErr = agent.Hunt(context.Background(), *target, func(step bountyagent.HuntStep) {
			runtime.EventsEmit(a.ctx, "bounty:step", BountyHuntStep{
				Phase:   string(step.Phase),
				Message: step.Message,
				Time:    step.Timestamp.Format("15:04:05"),
				Data:    step.Data,
			})
		})
	}()

	return nil
}

// ExportBountyFindings exports the full structured result of the current/last
// hunt to a JSON file — the confirmed/critiqued findings, generated reports,
// submissions, and raw findings — not just the noisy raw tier.
func (a *App) ExportBountyFindings(filePath string) error {
	a.bountyMu.Lock()
	res := a.bountyResult
	a.bountyMu.Unlock()

	if res == nil {
		return fmt.Errorf("no hunt results available to export")
	}

	data, err := json.MarshalIndent(buildBountyHuntResult(res), "", "  ")
	if err != nil {
		return fmt.Errorf("marshal findings: %w", err)
	}

	if strings.HasPrefix(filePath, "~/") {
		home, _ := os.UserHomeDir()
		filePath = filepath.Join(home, filePath[2:])
	}

	return os.WriteFile(filePath, data, 0644)
}

type BountyHuntConfig struct {
	OrchestratorProvider string `json:"orch_provider"`
	OrchestratorModel    string `json:"orch_model"`
	CritiqueProvider     string `json:"crit_provider"`
	CritiqueModel        string `json:"crit_model"`
	Profile              string `json:"profile"`
	Critique             bool   `json:"critique"`
	Discovery            bool   `json:"discovery"`
	AutoExport           bool   `json:"auto_export"`
	ExportPath           string `json:"export_path"`
	TieredModels         bool   `json:"tiered_models"`
	HuntTimeoutMinutes   int    `json:"hunt_timeout_minutes"`
	MinSeverity          string `json:"min_severity"`
	WebhookURL           string `json:"webhook_url"`
	ProviderTimeout      int    `json:"provider_timeout"`
	// MaxRequests caps discovery traffic per hunt (0 = unlimited).
	MaxRequests int `json:"max_requests"`
	// RequireApproval pauses the hunt after recon until the plan is approved.
	RequireApproval bool `json:"require_approval"`
	// ReportUnconfirmed also reports findings no validator confirmed.
	ReportUnconfirmed bool `json:"report_unconfirmed"`
}

func (a *App) GetBountyHuntConfig() BountyHuntConfig {
	home, _ := os.UserHomeDir()
	path := filepath.Join(home, ".pry", "bounty_hunt_config.json")

	// Providers default to the active AI provider and models to automatic
	// selection from that provider's live model list.
	cfg := BountyHuntConfig{
		OrchestratorProvider: "",
		OrchestratorModel:    ai.AutoModelFor(ai.RoleOrchestrator),
		CritiqueProvider:     "",
		CritiqueModel:        ai.AutoModelFor(ai.RoleCritique),
		Profile:              "deep",
		Critique:             true,
		Discovery:            false,
		ExportPath:           "findings.json",
		TieredModels:         false,
		HuntTimeoutMinutes:   180,
		ProviderTimeout:      0,
	}

	data, err := os.ReadFile(path)
	if err == nil {
		json.Unmarshal(data, &cfg)
	}
	// Model names earlier releases saved as defaults follow the provider's
	// current models instead.
	if cfg.OrchestratorModel == "" || bountyagent.IsLegacyRoleModel(cfg.OrchestratorModel) {
		cfg.OrchestratorModel = ai.AutoModelFor(ai.RoleOrchestrator)
	}
	if cfg.CritiqueModel == "" || bountyagent.IsLegacyRoleModel(cfg.CritiqueModel) {
		cfg.CritiqueModel = ai.AutoModelFor(ai.RoleCritique)
	}
	return cfg
}

// SetBountyHuntConfig saves the hunt configuration to ~/.pry/bounty_hunt_config.json.
func (a *App) SetBountyHuntConfig(cfg BountyHuntConfig) error {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".pry")
	os.MkdirAll(dir, 0755)

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "bounty_hunt_config.json"), data, 0644)
}

func (a *App) GetBountyProviderEndpoints() *bountyagent.ProviderEndpointsConfig {
	return bountyagent.LoadProviderEndpoints()
}

func (a *App) SaveBountyProviderEndpoints(cfg *bountyagent.ProviderEndpointsConfig) error {
	return bountyagent.SaveProviderEndpoints(cfg)
}

func (a *App) GetBountyPresets() []bountyagent.EngagementPreset {
	return bountyagent.DefaultPresets()
}

func (a *App) SaveBountyModelRoles(roles bountyagent.ModelRoles) error {
	return bountyagent.SaveModelRoles(roles)
}

func (a *App) ReconStart(domain string, subdomainEnum bool, techDetect bool, concurrency int) error {
	reconCfg := recon.Config{
		Domain:        domain,
		SubdomainEnum: subdomainEnum,
		TechDetect:    techDetect,
		Concurrency:   concurrency,
		OnSubdomainFound: func(sub string) {
			runtime.EventsEmit(a.ctx, "recon:subdomain", sub)
		},
	}
	ctx, done := beginReconContext()
	go func() {
		defer done()
		result, err := recon.Run(ctx, reconCfg)
		if err != nil {
			runtime.EventsEmit(a.ctx, "recon:done", map[string]interface{}{"error": err.Error()})
			return
		}
		runtime.EventsEmit(a.ctx, "recon:done", map[string]interface{}{
			"subdomains":  result.Subdomains,
			"live_hosts":  result.LiveHosts,
			"duration_ms": result.Duration.Milliseconds(),
		})
	}()
	return nil
}

func (a *App) RunSubdomainScan(domain string) error {
	reconCfg := recon.Config{
		Domain:        domain,
		SubdomainEnum: true,
		OnSubdomainFound: func(sub string) {
			runtime.EventsEmit(a.ctx, "scanner:discovery", sub)
		},
	}
	go func() {
		_, _ = recon.Run(context.Background(), reconCfg)
		runtime.EventsEmit(a.ctx, "scanner:discovery:done", domain)
	}()
	return nil
}

// StopBountyHunt cancels a running bounty hunt.
func (a *App) StopBountyHunt() {
	a.bountyMu.Lock()
	defer a.bountyMu.Unlock()
	if a.bountyAgent != nil {
		a.bountyAgent.Stop()
	}
}

// DecideBountyHunt approves or rejects the plan of a hunt that is awaiting
// approval. It does nothing when no hunt is waiting.
func (a *App) DecideBountyHunt(approve bool) error {
	a.bountyMu.Lock()
	agent := a.bountyAgent
	a.bountyMu.Unlock()
	if agent == nil {
		return fmt.Errorf("no hunt is running")
	}
	if approve {
		agent.Approve()
	} else {
		agent.Reject()
	}
	return nil
}

// GetBountyHuntStatus returns whether a hunt is running.
func (a *App) GetBountyHuntStatus() string {
	a.bountyMu.Lock()
	defer a.bountyMu.Unlock()
	if a.bountyAgent != nil {
		return string(a.bountyAgent.Status())
	}
	return "idle"
}

// GetBountyResult returns the full structured result of the last hunt —
// confirmed/critiqued findings (with validator proofs and PoCs), generated
// reports, submissions, and the raw-finding drill-down. Returns an
// Available:false placeholder when no hunt has run.
func (a *App) GetBountyResult() *BountyHuntResult {
	a.bountyMu.Lock()
	res := a.bountyResult
	a.bountyMu.Unlock()
	return buildBountyHuntResult(res)
}

// ValidateFinding runs deterministic validators against a finding.
func (a *App) ValidateFinding(findingJSON string) []BountyValidationResult {
	var finding scanner.Finding
	if err := json.Unmarshal([]byte(findingJSON), &finding); err != nil {
		return nil
	}

	a.collaboratorMu.Lock()
	oob := a.collaborator
	a.collaboratorMu.Unlock()

	var opts []validator.RegistryOption
	if oob != nil && oob.Registered() {
		opts = append(opts, validator.WithInteractsh(oob))
	}
	vals := validator.NewRegistry(opts...)

	results := vals.ValidateAll(context.Background(), finding)
	out := make([]BountyValidationResult, len(results))
	for i, r := range results {
		out[i] = BountyValidationResult{
			Validated:   r.Validated,
			ValidatorID: string(r.ValidatorID),
			Evidence:    r.Evidence,
			Confidence:  r.Confidence,
			Metadata:    r.Metadata,
		}
	}
	return out
}

// GetBountyConfig returns the current bounty platform configuration.
func (a *App) GetBountyConfig() bounty.Config {
	return bounty.LoadConfig()
}

// SetBountyConfig saves bounty platform configuration.
func (a *App) SetBountyConfig(cfg bounty.Config) error {
	return bounty.SaveConfig(cfg)
}

// GetBountyPlatforms returns configured platform names and their status.
func (a *App) GetBountyPlatforms() []map[string]interface{} {
	cfg := bounty.LoadConfig()
	var platforms []map[string]interface{}
	for name, pc := range cfg.Platforms {
		platforms = append(platforms, map[string]interface{}{
			"name":       name,
			"enabled":    pc.Enabled,
			"has_key":    pc.APIKey != "",
			"is_default": name == cfg.DefaultPlatform,
		})
	}
	return platforms
}

// GetBountyModelRoles returns the current role-specific model assignments.
func (a *App) GetBountyModelRoles() bountyagent.ModelRoles {
	return bountyagent.LoadModelRoles()
}

// SetBountyModelRole sets a model for a specific bounty agent role.
func (a *App) SetBountyModelRole(role, provider, model string) error {
	roles := bountyagent.LoadModelRoles()
	rc := bountyagent.RoleConfig{Provider: provider, Model: model}
	switch role {
	case "orchestrator":
		roles.Orchestrator = rc
	case "coder":
		roles.Coder = rc
	case "oracle":
		roles.Oracle = rc
	case "security":
		roles.Security = rc
	case "critique":
		roles.Critique = rc
	default:
		return fmt.Errorf("unknown role: %s", role)
	}
	return bountyagent.SaveModelRoles(roles)
}

// GetMarketplace returns all available extensions (built-in catalog).
// This is self-contained — no external registry required.
func (a *App) GetMarketplace() ([]marketplace.MarketplaceItem, error) {
	return a.marketClient.GetItems()
}

// InstallFromMarketplace downloads and installs an extension from the marketplace.
func (a *App) InstallFromMarketplace(id string) error {
	items, err := a.marketClient.GetItems()
	if err != nil {
		return err
	}

	var target *marketplace.MarketplaceItem
	for _, item := range items {
		if item.ID == id {
			target = &item
			break
		}
	}
	if target == nil {
		return fmt.Errorf("extension %s not found in marketplace", id)
	}

	home, _ := os.UserHomeDir()
	extDir := filepath.Join(home, ".pry", "extensions")
	path, err := a.marketClient.DownloadItem(*target, extDir)
	if err != nil {
		return err
	}

	return a.extRegistry.Load(path)
}

// ========== SEQUENCER ==========

// SequencerAnalyze runs token randomness analysis on the provided tokens.
func (a *App) SequencerAnalyze(tokens []string) (*sequencer.AnalysisResult, error) {
	return sequencer.AnalyzeTokens(tokens)
}

// SequencerCapture captures tokens from a URL by sending repeated requests.
func (a *App) SequencerCapture(url string, location string, count int) error {
	parts := strings.SplitN(location, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("location must be in format type:name (e.g., cookie:session)")
	}
	locType, locName := parts[0], parts[1]

	go func() {
		collector := sequencer.NewCollector()
		client := &http.Client{Timeout: 10 * time.Second}
		for i := 0; i < count; i++ {
			select {
			case <-a.ctx.Done():
				runtime.EventsEmit(a.ctx, "sequencer:capture:done", collector.Tokens())
				return
			default:
			}
			resp, err := client.Get(url)
			if err != nil {
				continue
			}
			var token string
			switch locType {
			case "cookie":
				for _, c := range resp.Cookies() {
					if c.Name == locName {
						token = c.Value
						break
					}
				}
			case "header":
				token = resp.Header.Get(locName)
			}
			resp.Body.Close()
			if token != "" {
				collector.Add(token)
				runtime.EventsEmit(a.ctx, "sequencer:capture:token", token)
			}
		}
		runtime.EventsEmit(a.ctx, "sequencer:capture:done", collector.Tokens())
	}()
	return nil
}

// ========== LOGGER ==========

// LoggerGetEntries returns filtered log entries.
func (a *App) LoggerGetEntries(limit, offset int) []logger.LogEntry {
	return a.logger.GetEntries(limit, offset)
}

// LoggerSetFilter sets the logger filter.
func (a *App) LoggerSetFilter(filter logger.LogFilter) {
	a.logger.SetFilter(filter)
}

// LoggerGetFilter returns the current logger filter.
func (a *App) LoggerGetFilter() logger.LogFilter {
	return a.logger.GetFilter()
}

// LoggerSearch searches log entries by text.
func (a *App) LoggerSearch(query string) []logger.LogEntry {
	return a.logger.Search(query)
}

// LoggerExport exports all log entries in the specified format.
func (a *App) LoggerExport(format string) (string, error) {
	data, err := a.logger.Export(format)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// LoggerClear removes all log entries.
func (a *App) LoggerClear() {
	a.logger.Clear()
}

// LoggerCount returns the total number of log entries.
func (a *App) LoggerCount() int {
	return a.logger.Count()
}

// ========== PROJECT ==========

// ProjectCreate creates a new .pry project file.
func (a *App) ProjectCreate(path, name string) error {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile != nil {
		a.projectFile.Close()
	}

	pf, err := project.CreateProject(path, name)
	if err != nil {
		return err
	}
	a.projectFile = pf
	return nil
}

// ProjectOpen opens an existing .pry project file.
func (a *App) ProjectOpen(path string) error {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile != nil {
		a.projectFile.Close()
	}

	pf, err := project.OpenProject(path)
	if err != nil {
		return err
	}
	a.projectFile = pf
	return nil
}

// ProjectClose closes the current project.
func (a *App) ProjectClose() error {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile == nil {
		return nil
	}
	err := a.projectFile.Close()
	a.projectFile = nil
	return err
}

// ProjectGetInfo returns info about the current project.
func (a *App) ProjectGetInfo() (*project.ProjectInfo, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile == nil {
		return nil, fmt.Errorf("no project open")
	}
	info := a.projectFile.GetInfo()
	return &info, nil
}

// SaveRepeaterTabs persists the state of all repeater tabs.
func (a *App) SaveRepeaterTabs(tabs []any) error {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile == nil {
		return nil // No project open, just don't save
	}
	return a.projectFile.SaveRepeaterTabs(tabs)
}

// LoadRepeaterTabs restores repeater tabs from the project.
func (a *App) LoadRepeaterTabs() ([]any, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile == nil {
		return []any{}, nil
	}
	return a.projectFile.LoadRepeaterTabs()
}

// LoadIntruderAttacks returns all persisted intruder attacks.
func (a *App) LoadIntruderAttacks() (map[string]any, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile == nil {
		return map[string]any{}, nil
	}
	return a.projectFile.LoadIntruderAttacks()
}

// LoadIntruderResults returns all results for a specific intruder attack.
func (a *App) LoadIntruderResults(attackID string) ([]any, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile == nil {
		return []any{}, nil
	}
	return a.projectFile.LoadIntruderResults(attackID)
}

// LoadProjectFindings returns scanner findings from the project.
func (a *App) LoadProjectFindings() ([]scanner.Finding, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()
	if a.projectFile == nil {
		return []scanner.Finding{}, nil
	}
	return a.projectFile.LoadFindings()
}

// ProjectSaveHistory saves proxy history entries to the project.
func (a *App) ProjectSaveHistory() error {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile == nil {
		return fmt.Errorf("no project open")
	}

	a.mu.RLock()
	db := a.historyDB
	a.mu.RUnlock()

	if db == nil {
		return fmt.Errorf("no history database")
	}

	entries, err := db.GetEntries(10000, 0)
	if err != nil {
		return err
	}
	return a.projectFile.SaveHistory(entries)
}

// ProjectLoadHistory loads history entries from the project.
func (a *App) ProjectLoadHistory(limit, offset int) ([]*proxy.RequestEntry, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile == nil {
		return nil, fmt.Errorf("no project open")
	}
	return a.projectFile.LoadHistory(limit, offset)
}

// ProjectSaveMetadata saves a key-value pair to project metadata.
func (a *App) ProjectSaveMetadata(key, value string) error {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile == nil {
		return fmt.Errorf("no project open")
	}
	return a.projectFile.SaveMetadata(key, value)
}

// ProjectLoadMetadata loads a metadata value by key.
func (a *App) ProjectLoadMetadata(key string) (string, error) {
	a.projectMu.Lock()
	defer a.projectMu.Unlock()

	if a.projectFile == nil {
		return "", fmt.Errorf("no project open")
	}
	return a.projectFile.LoadMetadata(key)
}

// ========== CRAWLER ==========

type GUICrawlResult struct {
	URL           string             `json:"URL"`
	StatusCode    int                `json:"StatusCode"`
	ContentType   string             `json:"ContentType"`
	Title         string             `json:"Title"`
	Depth         int                `json:"Depth"`
	Forms         []crawler.FormInfo `json:"Forms"`
	Links         []string           `json:"Links"`
	ExternalLinks []string           `json:"ExternalLinks"`
}

type GUICrawlLink struct {
	From string `json:"From"`
	To   string `json:"To"`
}

type GUICrawlGraph struct {
	Pages     []GUICrawlResult `json:"Pages"`
	Links     []GUICrawlLink   `json:"Links"`
	FormCount int              `json:"FormCount"`
	TotalURLs int              `json:"TotalURLs"`
}

// CrawlerStart launches a crawl asynchronously to avoid blocking the Wails UI
// thread. Returns an operation ID immediately. Results are emitted via
// "crawler:complete" (with {op_id, graph}) or "crawler:error" (with {op_id, error}).
func (a *App) CrawlerStart(seeds []string, maxDepth, maxPages, concurrency int, scopePatterns, excludePatterns []string) string {
	opID := fmt.Sprintf("crawl-%d", time.Now().UnixMilli())
	a.mu.RLock()
	crawlUA := a.settings.CrawlerUserAgent
	a.mu.RUnlock()
	go func() {
		config := crawler.CrawlConfig{
			Seeds:           seeds,
			MaxDepth:        maxDepth,
			MaxPages:        maxPages,
			Concurrency:     concurrency,
			Timeout:         10 * time.Second,
			ScopePatterns:   scopePatterns,
			ExcludePatterns: excludePatterns,
			FollowRedirects: true,
			MaxRedirects:    5,
			UserAgent:       crawlUA,
		}
		c := crawler.New(config)
		graph, err := c.Start(a.ctx)
		if err != nil {
			runtime.EventsEmit(a.ctx, "crawler:error", map[string]interface{}{
				"op_id": opID,
				"error": err.Error(),
			})
			return
		}

		result := &GUICrawlGraph{
			TotalURLs: len(graph.Nodes),
		}
		formCount := 0
		for _, node := range graph.Nodes {
			formCount += len(node.Forms)
			result.Pages = append(result.Pages, GUICrawlResult{
				URL:           node.URL,
				StatusCode:    node.StatusCode,
				ContentType:   node.ContentType,
				Title:         node.Title,
				Depth:         node.Depth,
				Forms:         node.Forms,
				Links:         node.Links,
				ExternalLinks: node.ExternalLinks,
			})
		}
		result.FormCount = formCount
		for from, tos := range graph.Edges {
			for _, to := range tos {
				result.Links = append(result.Links, GUICrawlLink{From: from, To: to})
			}
		}
		runtime.EventsEmit(a.ctx, "crawler:complete", map[string]interface{}{
			"op_id": opID,
			"graph": result,
		})
	}()
	return opID
}

// DomInvaderResult mirrors dominvader.Result for the Wails boundary.
type DomInvaderResult struct {
	URL  string           `json:"url"`
	Hits []dominvader.Hit `json:"hits"`
}

// DomInvaderScan loads the target in a headless browser with DOM sinks
// instrumented and canaries in every source, returning the observed DOM-XSS
// source→sink flows (innerHTML, document.write, eval, setTimeout(string), ...).
func (a *App) DomInvaderScan(targetURL string) (DomInvaderResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := dominvader.Scan(ctx, targetURL, "", 15*time.Second)
	if err != nil {
		return DomInvaderResult{}, err
	}
	return DomInvaderResult{URL: res.URL, Hits: res.Hits}, nil
}

// GetProxyURL returns the proxy's base URL (e.g. "http://127.0.0.1:8888") or "" if not running.
// GetVersion returns the build version shown in the status bar.
func (a *App) GetVersion() string { return version.String() }

func (a *App) GetProxyURL() string {
	a.mu.RLock()
	addr := a.settings.ProxyAddr
	port := a.settings.ProxyPort
	a.mu.RUnlock()
	if addr == "" {
		addr = proxy.DefaultProxyAddr
	}
	if port <= 0 {
		port = proxy.DefaultProxyPort
	}
	return fmt.Sprintf("http://%s:%d", addr, port)
}

func (a *App) CrawlerStartHeadless(seeds []string, maxDepth, maxPages int, scopePatterns []string) error {
	a.mu.RLock()
	crawlUA := a.settings.CrawlerUserAgent
	a.mu.RUnlock()
	go func() {
		browser := rod.New()
		if err := browser.Connect(); err != nil {
			runtime.EventsEmit(a.ctx, "crawler:headless:done", &GUICrawlGraph{})
			return
		}
		defer browser.Close()

		visited := make(map[string]bool)
		result := &GUICrawlGraph{}
		queue := seeds
		depth := 0
		formCount := 0

	crawlLoop:
		for depth <= maxDepth && len(result.Pages) < maxPages && len(queue) > 0 {
			select {
			case <-a.ctx.Done():
				break crawlLoop
			default:
			}

			nextQueue := []string{}
			for _, seedURL := range queue {
				if visited[seedURL] || len(result.Pages) >= maxPages {
					continue
				}
				visited[seedURL] = true

				if len(scopePatterns) > 0 {
					inScope := false
					for _, pattern := range scopePatterns {
						if matched, _ := regexp.MatchString(pattern, seedURL); matched {
							inScope = true
							break
						}
					}
					if !inScope {
						continue
					}
				}

				var page *rod.Page
				var err error
				if crawlUA != "" {
					// Create a blank page, override the UA, then navigate so the
					// configured user agent is sent on the initial request too.
					page, err = browser.Page(proto.TargetCreateTarget{})
					if err == nil {
						_ = page.SetUserAgent(&proto.NetworkSetUserAgentOverride{UserAgent: crawlUA})
						err = page.Navigate(seedURL)
					}
				} else {
					page, err = browser.Page(proto.TargetCreateTarget{URL: seedURL})
				}
				if err != nil {
					if page != nil {
						page.Close()
					}
					continue
				}
				if err := page.WaitLoad(); err != nil {
					page.Close()
					continue
				}

				titleVal, err := page.Eval(`() => document.title`)
				if err != nil {
					page.Close()
					continue
				}
				title := titleVal.Value.Str()
				statusCode := 200

				links := []string{}
				externalLinks := []string{}
				elements, _ := page.Elements("a[href]")
				baseURL, _ := url.Parse(seedURL)
				for _, el := range elements {
					href, _ := el.Attribute("href")
					if href == nil {
						continue
					}
					resolved := resolveHref(*href, baseURL)
					if resolved == "" {
						continue
					}
					parsedResolved, _ := url.Parse(resolved)
					if parsedResolved != nil && parsedResolved.Host != baseURL.Host {
						externalLinks = append(externalLinks, resolved)
					} else {
						links = append(links, resolved)
						if !visited[resolved] {
							nextQueue = append(nextQueue, resolved)
						}
					}
				}

				forms := []crawler.FormInfo{}
				formEls, _ := page.Elements("form")
				for _, formEl := range formEls {
					action, _ := formEl.Attribute("action")
					method, _ := formEl.Attribute("method")
					fi := crawler.FormInfo{
						Action: safeStr(action),
						Method: strings.ToUpper(safeStr(method)),
					}
					inputs, _ := formEl.Elements("input, select, textarea")
					for _, inp := range inputs {
						name, _ := inp.Attribute("name")
						typ, _ := inp.Attribute("type")
						val, _ := inp.Attribute("value")
						fi.Fields = append(fi.Fields, crawler.FormField{
							Name: safeStr(name), Type: safeStr(typ), Value: safeStr(val),
						})
					}
					forms = append(forms, fi)
					formCount++
				}

				crawlResult := GUICrawlResult{
					URL: seedURL, StatusCode: statusCode, Title: title,
					Depth: depth, Forms: forms, Links: links, ExternalLinks: externalLinks,
				}
				result.Pages = append(result.Pages, crawlResult)

				runtime.EventsEmit(a.ctx, "crawler:page", crawlResult)

				page.Close()
			}
			queue = nextQueue
			depth++
		}

		result.TotalURLs = len(result.Pages)
		result.FormCount = formCount
		runtime.EventsEmit(a.ctx, "crawler:headless:done", result)
	}()
	return nil
}

func resolveHref(href string, base *url.URL) string {
	if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(href, "javascript:") || strings.HasPrefix(href, "mailto:") {
		return ""
	}
	parsed, err := url.Parse(href)
	if err != nil {
		return ""
	}
	return base.ResolveReference(parsed).String()
}

func safeStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ========== MACROS ==========

func (a *App) MacroCreate(name string) *macro.Macro {
	return macro.NewMacro(name)
}

func (a *App) MacroExecute(m *macro.Macro) (*macro.MacroResult, error) {
	a.mu.RLock()
	stepTimeout := a.settings.MacroStepTimeout
	jarPath := a.settings.MacroCookieJarPath
	a.mu.RUnlock()
	// Apply the configured default step timeout to steps that don't set their own.
	// (macro_execution gates auto-run during scans, not manual runs, so it is not
	// enforced here — manual execution always works.)
	if stepTimeout > 0 && m != nil {
		for i := range m.Steps {
			if m.Steps[i].Timeout == 0 {
				m.Steps[i].Timeout = time.Duration(stepTimeout) * time.Second
			}
		}
	}
	client := &http.Client{Timeout: 30 * time.Second}

	// Persist the session cookie jar across runs when a path is configured.
	if jarPath != "" {
		jar, _ := cookiejar.New(nil)
		loadMacroCookies(jar, jarPath, m)
		client.Jar = jar
		defer saveMacroCookies(jar, jarPath, m)
	}

	return m.Execute(client)
}

// persistedCookie is the on-disk form of a macro session cookie.
type persistedCookie struct {
	URL    string `json:"url"`
	Name   string `json:"name"`
	Value  string `json:"value"`
	Path   string `json:"path,omitempty"`
	Domain string `json:"domain,omitempty"`
}

// macroStepURLs returns the unique step URLs of a macro for jar scoping.
func macroStepURLs(m *macro.Macro) []*url.URL {
	if m == nil {
		return nil
	}
	seen := make(map[string]bool)
	var urls []*url.URL
	for _, s := range m.Steps {
		if s.URL == "" || seen[s.URL] {
			continue
		}
		seen[s.URL] = true
		if u, err := url.Parse(s.URL); err == nil && u.Host != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

// loadMacroCookies reads persisted cookies and seeds the jar for the macro's hosts.
func loadMacroCookies(jar http.CookieJar, path string, m *macro.Macro) {
	path = expandUserPath(path)
	data, err := os.ReadFile(path)
	if err != nil {
		return // no prior jar; start fresh
	}
	var cookies []persistedCookie
	if json.Unmarshal(data, &cookies) != nil {
		return
	}
	byURL := make(map[string][]*http.Cookie)
	for _, c := range cookies {
		byURL[c.URL] = append(byURL[c.URL], &http.Cookie{Name: c.Name, Value: c.Value, Path: c.Path, Domain: c.Domain})
	}
	for rawURL, cs := range byURL {
		if u, err := url.Parse(rawURL); err == nil {
			jar.SetCookies(u, cs)
		}
	}
}

// saveMacroCookies writes the jar's cookies for the macro's hosts back to disk.
func saveMacroCookies(jar http.CookieJar, path string, m *macro.Macro) {
	path = expandUserPath(path)
	var out []persistedCookie
	for _, u := range macroStepURLs(m) {
		for _, c := range jar.Cookies(u) {
			out = append(out, persistedCookie{URL: u.Scheme + "://" + u.Host, Name: c.Name, Value: c.Value, Path: c.Path, Domain: c.Domain})
		}
	}
	if len(out) == 0 {
		return
	}
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0755)
	}
	if data, err := json.MarshalIndent(out, "", "  "); err == nil {
		_ = os.WriteFile(path, data, 0600) // 0600: cookies are sensitive
	}
}

// expandUserPath expands a leading ~/ to the user's home directory.
func expandUserPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func (a *App) MacroSave(m *macro.Macro, path string) error {
	return macro.SaveMacro(m, path)
}

func (a *App) MacroLoad(path string) (*macro.Macro, error) {
	return macro.LoadMacro(path)
}

func (a *App) MacroGetSessionHandler() *macro.SessionHandler {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.macroHandler == nil {
		a.macroHandler = macro.NewSessionHandler()
	}
	return a.macroHandler
}

// ========== SESSION HANDLING RULES ==========

// SessionHandlingConfig is the GUI-facing session-handling configuration.
type SessionHandlingConfig struct {
	Enabled    bool                `json:"enabled"`      // mirrors the macro_execution setting
	RetryOn401 bool                `json:"retry_on_401"` // auto re-auth + retry on 401/403
	Rules      []macro.SessionRule `json:"rules"`
}

func (a *App) sessionHandlingPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "session_handling.json")
}

// loadMacrosFromStore loads every macro (*.json) from the macro store so session
// rules can resolve their MacroID references.
func (a *App) loadMacrosFromStore() []*macro.Macro {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".pry", "macros")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var macros []*macro.Macro
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		if m, err := macro.LoadMacro(filepath.Join(dir, e.Name())); err == nil {
			macros = append(macros, m)
		}
	}
	return macros
}

// loadSessionHandling reads persisted rules + macros into the session handler.
// Called once at startup.
func (a *App) loadSessionHandling() {
	sh := a.MacroGetSessionHandler()
	sh.SetMacros(a.loadMacrosFromStore())

	var cfg SessionHandlingConfig
	if data, err := os.ReadFile(a.sessionHandlingPath()); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	sh.SetRules(cfg.Rules)
	sh.SetRetryOn401(cfg.RetryOn401)
}

// SessionMacroInfo describes a macro available for session rules.
type SessionMacroInfo struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Steps int    `json:"steps"`
}

// SessionHandlingListMacros lists macros from the disk store (~/.pry/macros)
// available to reference from session rules.
func (a *App) SessionHandlingListMacros() []SessionMacroInfo {
	out := []SessionMacroInfo{}
	for _, m := range a.loadMacrosFromStore() {
		out = append(out, SessionMacroInfo{ID: m.ID, Name: m.Name, Steps: len(m.Steps)})
	}
	return out
}

// SessionHandlingGetConfig returns the current session-handling configuration.
func (a *App) SessionHandlingGetConfig() SessionHandlingConfig {
	sh := a.MacroGetSessionHandler()
	rules, retry := sh.Snapshot()
	a.mu.RLock()
	enabled := a.settings.MacroExecution
	a.mu.RUnlock()
	return SessionHandlingConfig{Enabled: enabled, RetryOn401: retry, Rules: rules}
}

// SessionHandlingSetConfig replaces the session rules + retry setting, persists
// them, reloads the macro store, and re-applies the proxy hook.
func (a *App) SessionHandlingSetConfig(retryOn401 bool, rules []macro.SessionRule) error {
	sh := a.MacroGetSessionHandler()
	sh.SetMacros(a.loadMacrosFromStore())
	sh.SetRules(rules)
	sh.SetRetryOn401(retryOn401)

	cfg := SessionHandlingConfig{RetryOn401: retryOn401, Rules: rules}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal session handling: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(a.sessionHandlingPath()), 0755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	if err := os.WriteFile(a.sessionHandlingPath(), data, 0644); err != nil {
		return fmt.Errorf("write session handling: %w", err)
	}

	a.mu.Lock()
	a.applySessionHookLocked(a.proxyInst)
	a.mu.Unlock()
	return nil
}

// applySessionHookLocked installs the session-handling hook on the proxy when
// macro_execution is enabled, or clears it otherwise. Caller must hold a.mu.
func (a *App) applySessionHookLocked(p *proxy.Proxy) {
	if p == nil {
		return
	}
	if a.settings.MacroExecution && a.macroHandler != nil {
		sh := a.macroHandler
		p.SetSessionHook(func(req *http.Request, doRequest func(*http.Request) (*http.Response, error)) (*http.Response, error) {
			return sh.HandleRequestWithRetry(req, doRequest)
		})
	} else {
		p.SetSessionHook(nil)
	}
}

// ========== TRACKER ==========

func (a *App) TrackerOpen(dbPath string) error {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker != nil {
		a.tracker.Close()
	}

	t, err := tracker.OpenTracker(dbPath)
	if err != nil {
		return err
	}
	a.tracker = t
	return nil
}

func (a *App) TrackerClose() error {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return nil
	}
	err := a.tracker.Close()
	a.tracker = nil
	return err
}

func (a *App) TrackerListIssues(filter tracker.IssueFilter, limit, offset int) ([]tracker.Issue, error) {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	return a.tracker.ListIssues(filter, limit, offset)
}

func (a *App) TrackerUpdateStatus(id string, status tracker.IssueStatus, notes string) error {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return fmt.Errorf("no tracker open")
	}
	return a.tracker.UpdateStatus(id, status, notes)
}

func (a *App) TrackerMarkFalsePositive(id, reason string) error {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return fmt.Errorf("no tracker open")
	}
	return a.tracker.MarkFalsePositive(id, reason)
}

func (a *App) TrackerCountByStatus() (map[tracker.IssueStatus]int, error) {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	return a.tracker.CountByStatus()
}

func (a *App) TrackerCountBySeverity() (map[string]int, error) {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	return a.tracker.CountBySeverity()
}

func (a *App) TrackerSearch(query string) ([]tracker.Issue, error) {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	return a.tracker.Search(query)
}

func (a *App) TrackerClear() error {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()
	if a.tracker == nil {
		return fmt.Errorf("no tracker open")
	}
	return a.tracker.Clear()
}

func (a *App) TrackerAddIssue(finding scanner.Finding) error {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return fmt.Errorf("no tracker open — open a tracker database first in the Tracker tab")
	}
	return t.CreateIssue(tracker.Issue{
		CheckName:   finding.CheckName,
		Severity:    string(finding.Severity),
		Confidence:  "certain",
		URL:         finding.URL,
		Parameter:   finding.Parameter,
		Payload:     finding.Payload,
		Evidence:    finding.Evidence,
		Description: finding.Description,
	})
}

// TrackerExportToJira creates Jira issues for all current tracker issues.
// Returns a slice of created issue URLs.
func (a *App) TrackerExportToJira(cfg tracker.JiraConfig) ([]string, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return nil, err
	}
	issues = tracker.WithoutFalsePositives(issues)
	return tracker.ExportToJira(issues, cfg)
}

// TrackerExportToGitLab creates GitLab issues for all current tracker issues.
// Returns a slice of created issue URLs.
func (a *App) TrackerExportToGitLab(cfg tracker.GitLabConfig) ([]string, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return nil, err
	}
	issues = tracker.WithoutFalsePositives(issues)
	return tracker.ExportToGitLab(issues, cfg)
}

// TrackerExportToDefectDojo uploads all current tracker issues to DefectDojo via SARIF import.
// Returns the number of findings imported.
func (a *App) TrackerExportToDefectDojo(cfg tracker.DefectDojoConfig) (int, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return 0, fmt.Errorf("no tracker open")
	}
	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return 0, err
	}
	issues = tracker.WithoutFalsePositives(issues)
	return tracker.ExportToDefectDojo(issues, cfg)
}

// TrackerExportToFaraday creates vulnerabilities in Faraday for all current tracker issues.
// Returns the number of vulnerabilities created.
func (a *App) TrackerExportToFaraday(cfg tracker.FaradayConfig) (int, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return 0, fmt.Errorf("no tracker open")
	}
	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return 0, err
	}
	issues = tracker.WithoutFalsePositives(issues)
	return tracker.ExportToFaraday(issues, cfg)
}

// TrackerExportToPlexTrac creates flaws in PlexTrac for all current tracker issues.
// Returns the number of flaws created.
func (a *App) TrackerExportToPlexTrac(cfg tracker.PlexTracConfig) (int, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return 0, fmt.Errorf("no tracker open")
	}
	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return 0, err
	}
	issues = tracker.WithoutFalsePositives(issues)
	return tracker.ExportToPlexTrac(issues, cfg)
}

// TrackerGetIssue retrieves a single tracker issue by ID.
func (a *App) TrackerGetIssue(id string) (*tracker.Issue, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	return t.GetIssue(id)
}

// TrackerDeleteIssue permanently deletes a tracker issue by ID.
func (a *App) TrackerDeleteIssue(id string) error {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return fmt.Errorf("no tracker open")
	}
	return t.DeleteIssue(id)
}

// TrackerAddNote appends a timestamped note to a tracker issue.
func (a *App) TrackerAddNote(id, note string) error {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return fmt.Errorf("no tracker open")
	}
	return t.AddNote(id, note)
}

// TrackerAddTags adds one or more tags to a tracker issue.
func (a *App) TrackerAddTags(id string, tags []string) error {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return fmt.Errorf("no tracker open")
	}
	return t.AddTags(id, tags)
}

// TrackerRemoveTags removes one or more tags from a tracker issue.
func (a *App) TrackerRemoveTags(id string, tags []string) error {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return fmt.Errorf("no tracker open")
	}
	return t.RemoveTags(id, tags)
}

// TrackerGetAuditLog returns the full audit history for a tracker issue.
func (a *App) TrackerGetAuditLog(issueID string) ([]tracker.AuditLogEntry, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return nil, fmt.Errorf("no tracker open")
	}
	return t.GetAuditLog(issueID)
}

// TrackerBulkUpdateStatus updates the status of multiple issues in one call.
func (a *App) TrackerBulkUpdateStatus(ids []string, status tracker.IssueStatus) error {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return fmt.Errorf("no tracker open")
	}
	return t.BulkUpdateStatus(ids, status)
}

// TrackerImportFromScanner bulk-imports scanner findings into the tracker,
// deduplicating by URL+check name. Returns the number of new issues created.
func (a *App) TrackerImportFromScanner(findings []scanner.Finding) (int, error) {
	a.trackerMu.Lock()
	t := a.tracker
	a.trackerMu.Unlock()
	if t == nil {
		return 0, fmt.Errorf("no tracker open")
	}
	return t.ImportFromScanner(findings)
}

// ========== NOTEBOOK ==========

func (a *App) NotebookOpen(dbPath string) error {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook != nil {
		a.notebook.Close()
	}
	n, err := notebook.Open(dbPath)
	if err != nil {
		return err
	}
	a.notebook = n
	return nil
}

func (a *App) NotebookClose() error {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return nil
	}
	err := a.notebook.Close()
	a.notebook = nil
	return err
}

func (a *App) NotebookList(tag string) ([]notebook.Note, error) {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return nil, fmt.Errorf("no notebook open")
	}
	return a.notebook.List(tag)
}

func (a *App) NotebookGet(id string) (*notebook.Note, error) {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return nil, fmt.Errorf("no notebook open")
	}
	return a.notebook.Get(id)
}

func (a *App) NotebookCreate(note notebook.Note) (string, error) {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return "", fmt.Errorf("no notebook open")
	}
	return a.notebook.Create(note)
}

func (a *App) NotebookUpdate(id string, note notebook.Note) error {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return fmt.Errorf("no notebook open")
	}
	return a.notebook.Update(id, note)
}

func (a *App) NotebookDelete(id string) error {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return fmt.Errorf("no notebook open")
	}
	return a.notebook.Delete(id)
}

func (a *App) NotebookSearch(query string) ([]notebook.Note, error) {
	a.notebookMu.Lock()
	defer a.notebookMu.Unlock()
	if a.notebook == nil {
		return nil, fmt.Errorf("no notebook open")
	}
	return a.notebook.Search(query)
}

// ========== REPORT ==========

func (a *App) ReportGenerate(title, author, target string, format string) (string, error) {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return "", fmt.Errorf("no tracker open — import findings first")
	}

	issues, err := a.tracker.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return "", err
	}
	issues = tracker.WithoutFalsePositives(issues)

	a.mu.RLock()
	execSummary := a.settings.ReportExecutiveSummary
	a.mu.RUnlock()
	data := report.ReportData{
		Config: report.ReportConfig{
			Title:                   title,
			Author:                  author,
			Target:                  target,
			IncludeEvidence:         true,
			IncludeExecutiveSummary: execSummary,
		},
		Issues:     issues,
		ScanDate:   time.Now(),
		Statistics: report.ComputeStats(issues),
	}

	var output []byte
	switch format {
	case "json":
		output, err = report.GenerateJSON(data)
	case "csv":
		output, err = report.GenerateCSV(issues)
	default:
		output, err = report.GenerateHTML(data)
	}
	if err != nil {
		return "", err
	}
	return string(output), nil
}

// ReportGenerateEx generates a report with extended options.
// configJSON is a JSON object with fields: title, author, target, description,
// include_evidence, include_requests, severity_filter (array of strings).
func (a *App) ReportGenerateEx(configJSON string, format string) (string, error) {
	a.trackerMu.Lock()
	defer a.trackerMu.Unlock()

	if a.tracker == nil {
		return "", fmt.Errorf("no tracker open — import findings first")
	}

	var cfg report.ReportConfig
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return "", fmt.Errorf("invalid config: %w", err)
	}

	filter := tracker.IssueFilter{}
	// If severity filter is provided, filter issues after retrieval (IssueFilter.Severity is a single string)
	_ = cfg.SeverityFilter // used in post-filter below

	allIssues, err := a.tracker.ListIssues(filter, 10000, 0)
	if err != nil {
		return "", err
	}

	// Post-filter by severity if specified
	issues := allIssues
	if len(cfg.SeverityFilter) > 0 {
		allowed := make(map[string]bool, len(cfg.SeverityFilter))
		for _, s := range cfg.SeverityFilter {
			allowed[strings.ToLower(s)] = true
		}
		filtered := make([]tracker.Issue, 0, len(allIssues))
		for _, iss := range allIssues {
			if allowed[strings.ToLower(iss.Severity)] {
				filtered = append(filtered, iss)
			}
		}
		issues = filtered
	}

	data := report.ReportData{
		Config:     cfg,
		Issues:     issues,
		ScanDate:   time.Now(),
		Statistics: report.ComputeStats(issues),
	}

	var output []byte
	switch format {
	case "json":
		output, err = report.GenerateJSON(data)
	case "csv":
		output, err = report.GenerateCSV(issues)
	default:
		output, err = report.GenerateHTML(data)
	}
	if err != nil {
		return "", err
	}
	return string(output), nil
}

func (a *App) CIRun(targetURL string, profile string, crawl bool, depth int, authHeader string, cookie string, outputFormat string, failOn string, baseline string) (map[string]interface{}, error) {
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}

	var auth *scanner.AuthConfig
	if authHeader != "" || cookie != "" {
		auth = &scanner.AuthConfig{Headers: make(map[string]string)}
		if authHeader != "" {
			auth.Headers["Authorization"] = authHeader
		}
		if cookie != "" {
			auth.Headers["Cookie"] = cookie
		}
	}

	p := &pipeline.Pipeline{
		CrawlEnabled: crawl,
		ScanProfile:  profile,
		Auth:         auth,
	}
	if crawl {
		p.CrawlConfig = &crawler.CrawlConfig{
			Seeds:       []string{targetURL},
			MaxDepth:    depth,
			MaxPages:    500,
			Concurrency: 5,
		}
	}

	ctx, done := beginCIContext()
	defer done()
	result, err := p.Run(ctx, targetURL)
	if err != nil {
		return nil, err
	}

	output := map[string]interface{}{
		"crawled_urls":   len(result.CrawledURLs),
		"total_findings": len(result.Findings),
		"duration_ms":    result.Duration.Milliseconds(),
		"findings":       result.Findings,
		"crawled_list":   result.CrawledURLs,
	}

	if failOn != "" {
		threshold := parseSeverityThreshold(failOn)
		failCount := 0
		for _, f := range result.Findings {
			if severityRank(string(f.Severity)) >= threshold {
				failCount++
			}
		}
		output["fail_on"] = failOn
		output["fail_count"] = failCount
		output["passed"] = failCount == 0
	}

	return output, nil
}

func parseSeverityThreshold(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "info":
		return 0
	default:
		return -1
	}
}

func severityRank(sev string) int {
	return parseSeverityThreshold(sev)
}

// ========== WEBSOCKET ==========

// WSSetInterceptEnabled turns WebSocket frame interception on or off. While it
// is on, each text or binary frame is held and announced as "ws:intercepted"
// until WSInterceptDecide answers it. Turning it off releases held frames.
func (a *App) WSSetInterceptEnabled(enabled bool) {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		p.SetWSInterceptHandler(a.wsHoldFrame)
		p.SetWSInterceptEnabled(enabled)
	}
	if !enabled {
		wsReleaseAll()
	}
}

func (a *App) WSGetFrames(limit, offset int) []*proxy.WSFrame {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		return p.GetWSFrames(limit, offset)
	}
	return nil
}

func (a *App) WSClearFrames() {
	a.mu.RLock()
	p := a.proxyInst
	a.mu.RUnlock()
	if p != nil {
		p.ClearWSFrames()
	}
}

// WSRunIntruder starts a WebSocket fuzzing attack. Each result is emitted as
// "ws_intruder:result" (proxy.WSIntruderResult) and "ws_intruder:done" fires
// when the attack completes. Calling WSRunIntruder while an attack is running
// cancels the previous attack first.
func (a *App) WSRunIntruder(cfg proxy.WSIntruderConfig) error {
	a.wsIntruderMu.Lock()
	if a.wsIntruderCancel != nil {
		a.wsIntruderCancel()
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.wsIntruderCancel = cancel
	a.wsIntruderMu.Unlock()

	go func() {
		results, err := proxy.RunWSIntruder(ctx, cfg)
		if err != nil && ctx.Err() == nil {
			runtime.EventsEmit(a.ctx, "ws_intruder:error", err.Error())
			return
		}
		errCount := 0
		for _, r := range results {
			runtime.EventsEmit(a.ctx, "ws_intruder:result", r)
			if r.Error != "" {
				errCount++
			}
		}
		runtime.EventsEmit(a.ctx, "ws_intruder:done", map[string]interface{}{
			"total":  len(results),
			"errors": errCount,
		})
	}()
	return nil
}

// WSIntruderAbort cancels any in-progress WebSocket intruder attack.
func (a *App) WSIntruderAbort() {
	a.wsIntruderMu.Lock()
	defer a.wsIntruderMu.Unlock()
	if a.wsIntruderCancel != nil {
		a.wsIntruderCancel()
		a.wsIntruderCancel = nil
	}
}

// ========== SCAN PROFILES ==========

func (a *App) ScanWithProfile(url string, profileName string) ([]scanner.Finding, error) {
	s := scanner.New(5, 10*time.Second)
	return s.ScanWithProfile(url, profileName)
}

func (a *App) GetScanProfiles() []scanner.ScanProfile {
	return scanner.GetProfiles()
}

// ========== COLLABORATOR (OOB TESTING) ==========

type CollaboratorStatus struct {
	Registered    bool   `json:"registered"`
	ServerURL     string `json:"server_url"`
	CorrelationID string `json:"correlation_id"`
}

type CollaboratorInteraction struct {
	Protocol      string `json:"protocol"`
	FullID        string `json:"full_id"`
	UniqueID      string `json:"unique_id"`
	RawRequest    string `json:"raw_request"`
	RawResponse   string `json:"raw_response"`
	RemoteAddress string `json:"remote_address"`
	Timestamp     string `json:"timestamp"`
}

func (a *App) CollaboratorRegister(serverURL string) error {
	a.collaboratorMu.Lock()
	defer a.collaboratorMu.Unlock()

	// Fall back to the configured OOB server (Settings → the oob_server_url field)
	// when no explicit server is supplied, so that setting actually takes effect.
	if serverURL == "" {
		serverURL = a.settings.OOBServerURL
	}

	if a.collaborator != nil && a.collaborator.Registered() {
		a.collaborator.Deregister()
	}
	a.collaborator = interactsh.New(serverURL)
	return a.collaborator.Register()
}

func (a *App) CollaboratorDeregister() {
	a.collaboratorMu.Lock()
	defer a.collaboratorMu.Unlock()

	if a.collaborator != nil {
		a.collaborator.Deregister()
		a.collaborator = nil
	}
}

func (a *App) CollaboratorGetStatus() CollaboratorStatus {
	a.collaboratorMu.Lock()
	defer a.collaboratorMu.Unlock()

	if a.collaborator == nil {
		return CollaboratorStatus{}
	}
	return CollaboratorStatus{
		Registered:    a.collaborator.Registered(),
		ServerURL:     a.collaborator.ServerURL(),
		CorrelationID: a.collaborator.CorrelationID(),
	}
}

func (a *App) CollaboratorPoll() ([]CollaboratorInteraction, error) {
	a.collaboratorMu.Lock()
	c := a.collaborator
	a.collaboratorMu.Unlock()

	if c == nil {
		return nil, fmt.Errorf("collaborator not registered")
	}

	interactions, err := c.Poll()
	if err != nil {
		return nil, err
	}

	result := make([]CollaboratorInteraction, 0, len(interactions))
	for _, ix := range interactions {
		result = append(result, CollaboratorInteraction{
			Protocol:      ix.Protocol,
			FullID:        ix.FullID,
			UniqueID:      ix.UniqueID,
			RawRequest:    ix.RawRequest,
			RawResponse:   ix.RawResponse,
			RemoteAddress: ix.RemoteAddress,
			Timestamp:     ix.Timestamp.Format(time.RFC3339),
		})
	}
	return result, nil
}

func (a *App) CollaboratorGeneratePayload(protocol string) string {
	a.collaboratorMu.Lock()
	c := a.collaborator
	a.collaboratorMu.Unlock()

	if c == nil {
		return ""
	}
	return c.GeneratePayload(protocol)
}

func (a *App) CollaboratorGenerateAllPayloads() map[string]string {
	a.collaboratorMu.Lock()
	c := a.collaborator
	a.collaboratorMu.Unlock()

	if c == nil {
		return map[string]string{}
	}
	return c.GenerateAllPayloads()
}

// ========== SETTINGS PERSISTENCE ==========

func (a *App) settingsPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "settings.json")
}

func (a *App) SaveSettings(s AppSettings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal settings: %w", err)
	}
	dir := filepath.Dir(a.settingsPath())
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create settings dir: %w", err)
	}
	if err := os.WriteFile(a.settingsPath(), data, 0600); err != nil {
		return fmt.Errorf("write settings: %w", err)
	}
	// Protect a.settings — other bound methods (e.g. GetSettings, proxy startup)
	// read this field concurrently from the Wails event loop.
	a.mu.Lock()
	retentionChanged := a.settings.HistoryMaxEntries != s.HistoryMaxEntries
	a.settings = s
	a.passiveScan = s.PassiveScan
	a.autoFuzz = s.AutoFuzz
	if a.marketClient != nil {
		a.marketClient.SetRemoteURL(s.ExtensionsMarketplaceURL)
	}
	if retentionChanged {
		go a.pruneHistory()
	}
	// Re-apply intercept filter rules live so changes take effect without a
	// proxy restart.
	a.applyInterceptFiltersLocked(a.proxyInst)
	// Re-apply HTTP/2 negotiation, passive scan, auto-fuzz, and response modifications live.
	if a.proxyInst != nil {
		a.proxyInst.SetHTTP2(!s.DisableHTTP2)
		a.proxyInst.SetPassiveScan(s.PassiveScan)
		a.proxyInst.SetAutoFuzz(s.AutoFuzz)
		a.proxyInst.SetResponseModifications(s.ResponseModifications)
	}
	// Re-apply custom DNS live.
	if a.proxyInst != nil {
		if s.DNSMode == "custom" && s.CustomDNS != "" {
			a.proxyInst.SetDNSServer(s.CustomDNS)
		} else {
			a.proxyInst.SetDNSServer("")
		}
	}
	// Re-apply traffic-logging configuration live.
	a.applyLogging()
	// Re-apply cookie jar setting live.
	if a.proxyInst != nil {
		a.proxyInst.SetCookieJarEnabled(s.CookieJar)
	}
	// Re-apply the session-handling hook (macro_execution may have toggled).
	a.applySessionHookLocked(a.proxyInst)
	a.mu.Unlock()
	return nil
}

// applyLogging configures file-based traffic logging from a.settings. Safe to
// call whether or not the proxy is running; it only affects the logger's file
// sink. Caller may hold a.mu (it does not lock a.mu).
func (a *App) applyLogging() {
	if a.logger == nil {
		return
	}
	if a.settings.LogTraffic && a.settings.LogPath != "" {
		maxBytes := int64(a.settings.MaxLogSize) * 1024 * 1024 // MaxLogSize is in MB
		if err := a.logger.SetFileOutput(a.settings.LogPath, a.settings.LogFormat, a.settings.LogRequestBodies, a.settings.LogResponseBodies, maxBytes); err != nil {
			a.logger.CloseFile()
		}
	} else {
		a.logger.CloseFile()
	}
}

// extensionsToUpdate returns the marketplace items whose version differs from
// the installed extension of the same ID (i.e. an update is available). Items
// with no installed counterpart, no version, or an identical version are skipped.
func extensionsToUpdate(installed []*extensions.Extension, market []marketplace.MarketplaceItem) []marketplace.MarketplaceItem {
	byID := make(map[string]marketplace.MarketplaceItem, len(market))
	for _, it := range market {
		byID[it.ID] = it
	}
	var out []marketplace.MarketplaceItem
	for _, ext := range installed {
		// Bundled extensions ship with the binary and are always current;
		// downloading one would load a second copy next to it.
		if ext.Builtin {
			continue
		}
		item, ok := byID[marketplaceID(ext.ID)]
		if !ok || item.Version == "" || item.Version == ext.Version {
			continue
		}
		out = append(out, item)
	}
	return out
}

// marketplaceID maps an installed extension's ID (its file path, or the file
// name for bundled ones) to the catalog ID: "/x/ext/jwt_editor.js" → "jwt_editor".
func marketplaceID(extID string) string {
	return strings.TrimSuffix(filepath.Base(extID), ".js")
}

// autoUpdateExtensions checks installed extensions against the marketplace and
// re-downloads any whose version differs, then reloads from disk. Best-effort:
// failures are logged, never fatal. Intended to run in the background.
func (a *App) autoUpdateExtensions(ctx context.Context, extDir string) {
	items, err := a.marketClient.GetItems()
	if err != nil {
		runtime.LogWarningf(ctx, "extension auto-update: marketplace fetch failed: %v", err)
		return
	}
	updated := 0
	for _, item := range extensionsToUpdate(a.extRegistry.List(), items) {
		if _, derr := a.marketClient.DownloadItem(item, extDir); derr != nil {
			runtime.LogWarningf(ctx, "extension auto-update: download %s failed: %v", item.ID, derr)
			continue
		}
		updated++
	}
	if updated > 0 {
		if err := a.extRegistry.LoadFromDir(extDir); err != nil {
			runtime.LogWarningf(ctx, "extension auto-update: reload failed: %v", err)
			return
		}
		runtime.LogInfof(ctx, "extension auto-update: updated %d extension(s)", updated)
	}
}

// applyInterceptFiltersLocked pushes the configured request/response intercept
// filter rules from a.settings into the proxy. Caller must hold a.mu.
func (a *App) applyInterceptFiltersLocked(p *proxy.Proxy) {
	if p == nil {
		return
	}
	var reqF []proxy.InterceptFilter
	for _, r := range a.settings.RequestFilterRules {
		if !r.Enabled {
			continue
		}
		reqF = append(reqF, proxy.InterceptFilter{
			Method: r.Method, Host: r.Host, Path: r.Path, ContentType: r.ContentType,
			Regex: r.Regex, Extensions: r.Extensions, Skip: r.Skip,
		})
	}
	var respF []proxy.ResponseInterceptFilter
	for _, r := range a.settings.ResponseFilterRules {
		if !r.Enabled {
			continue
		}
		respF = append(respF, proxy.ResponseInterceptFilter{StatusFrom: r.StatusFrom, StatusTo: r.StatusTo, ContentType: r.ContentType})
	}
	p.SetInterceptFilters(reqF)
	p.SetResponseInterceptFilters(respF)
}

func (a *App) LoadSettings() AppSettings {
	defaults := AppSettings{
		ProxyAddr:       "127.0.0.1",
		ProxyPort:       8888,
		ScanConcurrency: 10,
		ScanTimeout:     30,
		FindingsLimit:   50000,
		SSLVerify:       false,
		FollowRedirects: true,
		MaxRedirects:    10,
		CookieJar:       false,
		SessionTokens:   []string{"session", "token", "csrf"},
		RequestTimeout:  30,
		MaxConnections:  10,
		DNSMode:         "system",
		CustomDNS:       "8.8.8.8",
		FontSize:        13,
		ShowTimestamps:  true,
		AutoScroll:      true,

		IntruderDetailBudgetMB: 1024,
	}

	data, err := os.ReadFile(a.settingsPath())
	if err != nil {
		// Protect a.settings — other bound methods read this field concurrently.
		a.mu.Lock()
		a.settings = defaults
		a.mu.Unlock()
		return defaults
	}

	// Unmarshal over a copy of defaults so fields absent from the file
	// keep their default values (prevents zero-values on settings upgrades).
	s := defaults
	if err := json.Unmarshal(data, &s); err != nil {
		a.mu.Lock()
		a.settings = defaults
		a.mu.Unlock()
		return defaults
	}

	a.mu.Lock()
	a.settings = s
	a.mu.Unlock()
	return s
}

// ========== BCHECK MANAGEMENT ==========

type BCheckInfo struct {
	Name        string   `json:"name"`
	Author      string   `json:"author"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
	Enabled     bool     `json:"enabled"`
	FilePath    string   `json:"file_path"`
}

func (a *App) GetBChecks() []BCheckInfo {
	a.bcheckMu.RLock()
	defer a.bcheckMu.RUnlock()

	result := make([]BCheckInfo, 0, len(a.bchecks))
	for _, bc := range a.bchecks {
		tags := bc.Metadata.Tags
		if tags == nil {
			tags = []string{}
		}

		enabled := a.bcheckEnabled[bc.Metadata.Name]
		fp := a.bcheckFiles[bc.Metadata.Name]

		result = append(result, BCheckInfo{
			Name:        bc.Metadata.Name,
			Author:      bc.Metadata.Author,
			Description: bc.Metadata.Description,
			Tags:        tags,
			Enabled:     enabled,
			FilePath:    fp,
		})
	}
	return result
}

func (a *App) bcheckDestDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "bchecks")
}

func (a *App) copyFileToBCheckDir(src string) (string, error) {
	destDir := a.bcheckDestDir()
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", fmt.Errorf("create bchecks dir: %w", err)
	}

	srcFile, err := os.Open(src)
	if err != nil {
		return "", fmt.Errorf("open source: %w", err)
	}
	defer srcFile.Close()

	destPath := filepath.Join(destDir, filepath.Base(src))
	destFile, err := os.Create(destPath)
	if err != nil {
		return "", fmt.Errorf("create dest: %w", err)
	}
	defer destFile.Close()

	if _, err := io.Copy(destFile, srcFile); err != nil {
		return "", fmt.Errorf("copy file: %w", err)
	}
	return destPath, nil
}

// BCheckImportResult holds the result of a BCheck import operation.
type BCheckImportResult struct {
	Imported int      `json:"imported"`
	Failed   int      `json:"failed"`
	Errors   []string `json:"errors"`
}

func (a *App) ImportBCheckFiles() (*BCheckImportResult, error) {
	files, err := runtime.OpenMultipleFilesDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select BCheck Files",
		Filters: []runtime.FileFilter{
			{DisplayName: "BCheck Files (*.bcheck, *.yaml, *.yml)", Pattern: "*.bcheck *.yaml *.yml"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("file dialog: %w", err)
	}
	if len(files) == 0 {
		return &BCheckImportResult{}, nil
	}

	result := &BCheckImportResult{}
	a.bcheckMu.Lock()
	defer a.bcheckMu.Unlock()

	for _, f := range files {
		bc, perr := bcheck.ParseFile(f)
		if perr != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(f), perr))
			continue
		}
		if bc.Metadata.Name == "" {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: missing metadata.name field", filepath.Base(f)))
			continue
		}
		destPath, cerr := a.copyFileToBCheckDir(f)
		if cerr != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", filepath.Base(f), cerr))
			continue
		}
		a.bchecks = append(a.bchecks, bc)
		a.bcheckEnabled[bc.Metadata.Name] = true
		a.bcheckFiles[bc.Metadata.Name] = destPath
		result.Imported++
	}
	return result, nil
}

func (a *App) ImportBCheckDir() (*BCheckImportResult, error) {
	dir, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Select BCheck Directory",
	})
	if err != nil {
		return nil, fmt.Errorf("directory dialog: %w", err)
	}
	if dir == "" {
		return &BCheckImportResult{}, nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir: %w", err)
	}

	result := &BCheckImportResult{}
	a.bcheckMu.Lock()
	defer a.bcheckMu.Unlock()

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := strings.ToLower(entry.Name())
		if !strings.HasSuffix(name, ".bcheck") && !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		fp := filepath.Join(dir, entry.Name())
		bc, perr := bcheck.ParseFile(fp)
		if perr != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", entry.Name(), perr))
			continue
		}
		if bc.Metadata.Name == "" {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: missing metadata.name field", entry.Name()))
			continue
		}
		destPath, cerr := a.copyFileToBCheckDir(fp)
		if cerr != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("%s: %v", entry.Name(), cerr))
			continue
		}
		a.bchecks = append(a.bchecks, bc)
		a.bcheckEnabled[bc.Metadata.Name] = true
		a.bcheckFiles[bc.Metadata.Name] = destPath
		result.Imported++
	}
	return result, nil
}

func (a *App) ToggleBCheck(name string, enabled bool) {
	a.bcheckMu.Lock()
	defer a.bcheckMu.Unlock()
	a.bcheckEnabled[name] = enabled
}

func (a *App) DeleteBCheck(name string) error {
	a.bcheckMu.Lock()
	defer a.bcheckMu.Unlock()

	idx := -1
	for i, bc := range a.bchecks {
		if bc.Metadata.Name == name {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("bcheck not found: %s", name)
	}

	a.bchecks = append(a.bchecks[:idx], a.bchecks[idx+1:]...)

	if fp, ok := a.bcheckFiles[name]; ok {
		os.Remove(fp)
		delete(a.bcheckFiles, name)
	}
	delete(a.bcheckEnabled, name)

	return nil
}

func (a *App) SaveBCheck(name string, content string) error {
	destDir := a.bcheckDestDir()
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return fmt.Errorf("create bchecks dir: %w", err)
	}

	bc, err := bcheck.Parse([]byte(content))
	if err != nil {
		return fmt.Errorf("invalid BCheck YAML: %w", err)
	}
	if bc.Metadata.Name == "" {
		bc.Metadata.Name = name
	}

	safe := strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == '*' || r == '?' || r == '"' || r == '<' || r == '>' || r == '|' {
			return '_'
		}
		return r
	}, name)
	fileName := safe + ".bcheck"
	destPath := filepath.Join(destDir, fileName)

	if err := os.WriteFile(destPath, []byte(content), 0600); err != nil {
		return fmt.Errorf("write bcheck file: %w", err)
	}

	a.bcheckMu.Lock()
	defer a.bcheckMu.Unlock()

	replaced := false
	for i, existing := range a.bchecks {
		if existing.Metadata.Name == bc.Metadata.Name {
			a.bchecks[i] = bc
			replaced = true
			break
		}
	}
	if !replaced {
		a.bchecks = append(a.bchecks, bc)
	}
	a.bcheckEnabled[bc.Metadata.Name] = true
	a.bcheckFiles[bc.Metadata.Name] = destPath

	return nil
}

// ========== WORDLISTS ==========

func (a *App) GetWordlists() []wordlists.WordlistInfo {
	return wordlists.ListWordlists()
}

func (a *App) GetWordlistContent(name string) (string, error) {
	return wordlists.GetWordlist(name)
}

// ========== DOM EDITOR ==========

// DomGetRules returns all DOM manipulation rules.
func (a *App) DomGetRules() []dom.Rule {
	a.domRulesMu.Lock()
	defer a.domRulesMu.Unlock()

	if a.domRules == nil {
		return []dom.Rule{}
	}
	result := make([]dom.Rule, len(a.domRules))
	copy(result, a.domRules)
	return result
}

// DomAddRule adds a new DOM manipulation rule and returns its assigned ID.
func (a *App) DomAddRule(rule dom.Rule) int {
	a.domRulesMu.Lock()
	defer a.domRulesMu.Unlock()

	a.domNextID++
	rule.ID = a.domNextID
	a.domRules = append(a.domRules, rule)
	a.domSaveLocked()
	return rule.ID
}

// DomUpdateRule updates an existing DOM rule by ID.
func (a *App) DomUpdateRule(rule dom.Rule) error {
	a.domRulesMu.Lock()
	defer a.domRulesMu.Unlock()

	for i, r := range a.domRules {
		if r.ID == rule.ID {
			a.domRules[i] = rule
			a.domSaveLocked()
			return nil
		}
	}
	return fmt.Errorf("dom rule %d not found", rule.ID)
}

func (a *App) DomDeleteRule(id int) error {
	a.domRulesMu.Lock()
	defer a.domRulesMu.Unlock()

	for i, r := range a.domRules {
		if r.ID == id {
			a.domRules = append(a.domRules[:i], a.domRules[i+1:]...)
			a.domSaveLocked()
			return nil
		}
	}
	return fmt.Errorf("dom rule %d not found", id)
}

func (a *App) DomToggleRule(id int, enabled bool) error {
	a.domRulesMu.Lock()
	defer a.domRulesMu.Unlock()

	for i, r := range a.domRules {
		if r.ID == id {
			a.domRules[i].Enabled = enabled
			a.domSaveLocked()
			return nil
		}
	}
	return fmt.Errorf("dom rule %d not found", id)
}

func (a *App) domSaveLocked() {
	if a.domRulesPath == "" {
		return
	}
	if err := dom.SaveRules(a.domRulesPath, a.domRules); err != nil {
		runtime.LogWarningf(a.ctx, "dom save: %v", err)
	}
}

func (a *App) DomGetPresets() []dom.Preset {
	return dom.GetPresets()
}

// DomApplyRules applies all enabled DOM rules to the given HTML content and URL.
func (a *App) DomApplyRules(htmlContent string, url string) dom.ApplyResult {
	a.domRulesMu.Lock()
	rules := make([]dom.Rule, len(a.domRules))
	copy(rules, a.domRules)
	a.domRulesMu.Unlock()

	return dom.ApplyRules(htmlContent, url, rules)
}

// DomDetectInjectionPoints finds potential injection points in a response body.
func (a *App) DomDetectInjectionPoints(responseBody string, targetURL string) []dom.InjectionPoint {
	return dom.DetectInjectionPoints(responseBody, targetURL)
}

// DomAddPreset creates a new rule from a preset template.
func (a *App) DomAddPreset(presetName string) (int, error) {
	presets := dom.GetPresets()
	for _, p := range presets {
		if p.Name == presetName {
			rule := dom.Rule{
				Name:     p.Name,
				RuleType: p.RuleType,
				Action:   p.Action,
				Payload:  p.Payload,
				Position: p.Position,
				Enabled:  true,
			}
			if p.Description != "" {
				rule.Description = p.Description
			}
			return a.DomAddRule(rule), nil
		}
	}
	return 0, fmt.Errorf("preset %q not found", presetName)
}

// ========== AI ASSISTANT ==========

func (a *App) AiChat(providerName, model, userMessage string, history []ai.Message) error {
	provider := a.aiRegistry.Get(providerName)
	if provider == nil {
		provider = a.aiRegistry.Active()
	}
	if provider == nil {
		return fmt.Errorf("no AI provider configured")
	}

	cfg := a.aiRegistry.Config()
	messages := []ai.Message{{Role: "system", Content: cfg.SystemPrompt}}
	messages = append(messages, history...)
	messages = append(messages, ai.Message{Role: "user", Content: userMessage})

	// An empty or "auto" model is resolved by the registry: the provider's
	// configured model, or the best model it currently offers.
	// Use a per-chunk inactivity watchdog (60s) so active streams can run
	// beyond 90s while a stalled response body cancels cleanly.
	const streamIdleTimeout = 60 * time.Second
	chatCtx, chatCancel := context.WithCancel(a.ctx)
	defer chatCancel()
	idleTimer := time.AfterFunc(streamIdleTimeout, chatCancel)
	defer idleTimer.Stop()

	return provider.Chat(chatCtx, messages, model, func(chunk ai.StreamChunk) {
		idleTimer.Reset(streamIdleTimeout)
		runtime.EventsEmit(a.ctx, "ai:chunk", chunk)
	})
}

func (a *App) AiListModels(providerName string) ([]string, error) {
	provider := a.aiRegistry.Get(providerName)
	if provider == nil {
		return nil, fmt.Errorf("provider '%s' not configured — check AI settings", providerName)
	}
	// Chat-capable models only (no embedding, speech or image models), best
	// first, fetched fresh from the provider.
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	models, err := a.aiRegistry.ChatModels(ctx, providerName, ai.RoleChat, true)
	if err != nil {
		cfg := a.aiRegistry.Config()
		if pc, ok := cfg.Providers[providerName]; ok && pc.Model != "" {
			if auto, _ := ai.ParseAutoModel(pc.Model); !auto {
				return []string{pc.Model}, nil
			}
		}
		return nil, fmt.Errorf("cannot reach %s — is the service running? (%v)", providerName, err)
	}
	return models, nil
}

// AiTestProvider asks a configured provider for its model list and reports
// the real outcome. Unlike AiListModels it does not fall back to the
// configured model name, so a wrong URL or key shows up as an error.
func (a *App) AiTestProvider(providerName string) ([]string, error) {
	provider := a.aiRegistry.Get(providerName)
	if provider == nil {
		return nil, fmt.Errorf("provider %q is not configured, or its type is not supported", providerName)
	}
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	models, err := provider.ListModels(ctx)
	if err != nil {
		return nil, err
	}
	return models, nil
}

func (a *App) AiGetConfig() ai.Config {
	return a.aiRegistry.Config()
}

func (a *App) AiSaveConfig(cfg ai.Config) error {
	a.aiRegistry.SetConfig(cfg)
	a.aiRegistry.InitProviders()
	pryDir, _ := os.UserHomeDir()
	pryDir = filepath.Join(pryDir, ".pry")
	return a.aiRegistry.SaveConfig(pryDir)
}

// ========== AI INVESTIGATION (AGENT) ==========

// AiInvestigate starts an autonomous AI investigation of a finding.
// Steps and thinking are emitted as Wails events in real-time.
func (a *App) AiInvestigate(findingJSON string, providerName string, model string) error {
	// Build tool deps from existing app methods
	deps := ai.ToolDeps{
		// The model chooses these URLs; keep it inside the target scope the
		// user configured (excludes always apply).
		SendRequest: func(method, url string, headers map[string]string, body string) (int, map[string][]string, string, int64, error) {
			if !a.TestScope(url) {
				return 0, nil, "", 0, fmt.Errorf("%s is out of scope; not sent", url)
			}
			rr := proxy.RepeatRequest{
				Method:  method,
				URL:     url,
				Headers: headers,
				Body:    body,
				Timeout: 10,
			}
			resp, err := proxy.Repeat(rr)
			if err != nil {
				return 0, nil, "", 0, err
			}
			return resp.Status, resp.Headers, resp.Body, resp.DurationMs, nil
		},
		ScanURL: func(url string) (string, error) {
			if !a.TestScope(url) {
				return "", fmt.Errorf("%s is out of scope; not scanned", url)
			}
			sc := scanner.New(4, 10*time.Second)
			findings := sc.Scan(url)
			if len(findings) == 0 {
				return "No vulnerabilities found.", nil
			}
			data, _ := json.MarshalIndent(findings, "", "  ")
			return string(data), nil
		},
		SearchHistory: func(host, pathContains string) (string, error) {
			entries := a.GetHistory(200, 0)
			var matches []string
			for _, e := range entries {
				if e == nil {
					continue
				}
				u, err := url.Parse(e.URL)
				if err != nil {
					continue
				}
				if host != "" && u.Host != host {
					continue
				}
				if pathContains != "" && !strings.Contains(u.Path, pathContains) {
					continue
				}
				matches = append(matches, fmt.Sprintf("%s %s → %d", e.Method, e.URL, e.ResponseStatus))
				if len(matches) >= 20 {
					break
				}
			}
			if len(matches) == 0 {
				return "No matching history entries found.", nil
			}
			return fmt.Sprintf("Found %d matching requests:\n%s", len(matches), strings.Join(matches, "\n")), nil
		},
		RunExtension: func(extID, targetURL string) (string, error) {
			if !a.TestScope(targetURL) {
				return "", fmt.Errorf("%s is out of scope; not scanned", targetURL)
			}
			if extID == "" {
				// Run all enabled extensions
				results := a.RunExtensionScansOnURL(targetURL)
				if len(results) == 0 {
					return "No findings from extension scans.", nil
				}
				data, _ := json.MarshalIndent(results, "", "  ")
				return string(data), nil
			}
			results := a.RunSingleExtensionOnURL(extID, targetURL)
			if len(results) == 0 {
				return fmt.Sprintf("Extension %s found no issues.", extID), nil
			}
			data, _ := json.MarshalIndent(results, "", "  ")
			return string(data), nil
		},
		ListExtensions: func() (string, error) {
			exts := a.GetExtensions()
			var lines []string
			for _, e := range exts {
				status := "disabled"
				if e.Enabled {
					status = "enabled"
				}
				lines = append(lines, fmt.Sprintf("- %s (%s): %s [%s]", e.Name, e.ID, e.Description, status))
			}
			if len(lines) == 0 {
				return "No extensions loaded.", nil
			}
			return fmt.Sprintf("%d extensions:\n%s", len(lines), strings.Join(lines, "\n")), nil
		},
		RunExternalTools: func(targetURL string) (string, error) {
			if !a.TestScope(targetURL) {
				return "", fmt.Errorf("URL %s is out of scope — external tools are restricted to in-scope targets", targetURL)
			}
			return a.runExternalToolsForAgent(targetURL)
		},
		AthenaSearch: func(query string) (string, error) {
			cfg := a.GetToolchainConfig()
			return toolchain.AthenaSearch(cfg.Athena, query)
		},
		SidekickQuery: func(hostIP string) (string, error) {
			cfg := a.GetToolchainConfig()
			return toolchain.SidekickQueryVulns(cfg.Sidekick, hostIP)
		},
	}

	// SpawnSubagent is set after deps is defined to avoid circular reference
	deps.SpawnSubagent = func(ctx context.Context, goal string, subProvider string, subModel string) (string, error) {
		// Subagent gets the same basic tools but no external tools or subagent spawning (prevent recursion)
		subDeps := ai.ToolDeps{
			SendRequest:    deps.SendRequest,
			ScanURL:        deps.ScanURL,
			SearchHistory:  deps.SearchHistory,
			RunExtension:   deps.RunExtension,
			ListExtensions: deps.ListExtensions,
		}
		subTools := ai.BuildTools(subDeps)
		subAgent := ai.NewAgent(a.aiRegistry, subTools, 8)

		if subProvider == "" {
			subProvider = providerName
		}
		if subModel == "" {
			subModel = model
		}

		result := subAgent.Investigate(
			ctx,
			fmt.Sprintf("SUBAGENT TASK: %s\n\nYou are a focused subagent. Complete this specific task and report. Be concise.", goal),
			subProvider,
			subModel,
			func(step ai.InvestigationStep) {
				step.Action = "subagent:" + step.Action
				runtime.EventsEmit(a.ctx, "ai:investigate:step", step)
			},
			func(chunk ai.StreamChunk) {},
		)

		if result.Summary != "" {
			return fmt.Sprintf("Subagent completed:\n\n%s", result.Summary), nil
		}
		if result.Error != "" {
			return "", fmt.Errorf("subagent error: %s", result.Error)
		}
		var parts []string
		for _, s := range result.Steps {
			if s.Output != "" {
				parts = append(parts, fmt.Sprintf("[%s] %s", s.Action, truncateForSubagent(s.Output, 500)))
			}
		}
		if len(parts) > 0 {
			return fmt.Sprintf("Subagent completed %d steps:\n%s", len(result.Steps), strings.Join(parts, "\n")), nil
		}
		return "Subagent completed but produced no findings.", nil
	}

	tools := ai.BuildTools(deps)
	agent := ai.NewAgent(a.aiRegistry, tools, 15, a.aiTracer)

	a.mu.Lock()
	a.aiAgent = agent
	a.mu.Unlock()

	// Run investigation in background goroutine
	go func() {
		result := agent.Investigate(
			a.ctx,
			findingJSON,
			providerName,
			model,
			func(step ai.InvestigationStep) {
				runtime.EventsEmit(a.ctx, "ai:investigate:step", step)
			},
			func(chunk ai.StreamChunk) {
				runtime.EventsEmit(a.ctx, "ai:investigate:thinking", chunk)
			},
		)
		runtime.EventsEmit(a.ctx, "ai:investigate:done", result)
	}()

	return nil
}

// AiInvestigateStop cancels a running investigation.
func (a *App) AiInvestigateStop() {
	a.mu.RLock()
	agent := a.aiAgent
	a.mu.RUnlock()
	if agent != nil {
		agent.Stop()
	}
}

// AiInvestigateStatus returns the current investigation status.
func (a *App) AiInvestigateStatus() string {
	a.mu.RLock()
	agent := a.aiAgent
	a.mu.RUnlock()
	if agent == nil {
		return "idle"
	}
	return string(agent.Status())
}

// AiTraceEnabled returns whether trace logging is active.
func (a *App) AiTraceEnabled() bool {
	if a.aiTracer == nil {
		return false
	}
	return a.aiTracer.IsEnabled()
}

// AiSetTraceEnabled toggles trace logging for SFT training data collection.
func (a *App) AiSetTraceEnabled(enabled bool) {
	if a.aiTracer != nil {
		a.aiTracer.SetEnabled(enabled)
	}
}

// AiTraceStats returns stats about accumulated training data.
func (a *App) AiTraceStats() map[string]interface{} {
	if a.aiTracer == nil {
		return map[string]interface{}{"examples": 0, "size_bytes": 0, "path": ""}
	}
	examples, sizeBytes, _ := a.aiTracer.TrainingDataStats()
	return map[string]interface{}{
		"examples":   examples,
		"size_bytes": sizeBytes,
		"path":       a.aiTracer.GetTrainingDataPath(),
	}
}

// AiListTraces returns metadata for all saved investigation traces.
func (a *App) AiListTraces() []ai.TraceSessionMeta {
	if a.aiTracer == nil {
		return []ai.TraceSessionMeta{}
	}
	traces, _ := a.aiTracer.ListTraces()
	return traces
}

func truncateForSubagent(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// ========== EXTENSION ON-DEMAND SCAN ==========

// ExtensionFinding is a finding produced by a JS extension scanner check.
type ExtensionFinding struct {
	Name        string `json:"name"`
	Detail      string `json:"detail"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Remediation string `json:"remediation"`
	URL         string `json:"url"`
	Extension   string `json:"extension"`
}

// RunExtensionScansOnURL fires all enabled extension scanner checks against a URL
// using a minimal synthetic request/response. Results surface in the Scanner view.
func (a *App) RunExtensionScansOnURL(targetURL string) []ExtensionFinding {
	// Build proper RequestInfo from parsed URL.
	parsedURL, urlErr := url.Parse(targetURL)
	reqInfo := extensions.RequestInfo{
		Method: "GET",
		URL:    targetURL,
		Host:   targetURL,
		Path:   "/",
	}
	if urlErr == nil {
		reqInfo.Host = parsedURL.Host
		reqInfo.Path = parsedURL.Path
		if reqInfo.Path == "" {
			reqInfo.Path = "/"
		}
		if parsedURL.RawQuery != "" {
			reqInfo.Path += "?" + parsedURL.RawQuery
		}
	}

	// Actually fetch the URL so extensions have real response data to analyze.
	respInfo := extensions.ResponseInfo{Status: 0, Body: ""}
	httpResp, fetchErr := proxy.Repeat(proxy.RepeatRequest{
		Method:          "GET",
		URL:             targetURL,
		Timeout:         10,
		FollowRedirects: true,
		MaxRedirects:    5,
	})
	if fetchErr == nil && httpResp != nil {
		respInfo.Status = httpResp.Status
		respInfo.Body = httpResp.Body
		hdrs := make(map[string]string)
		for k, vals := range httpResp.Headers {
			if len(vals) > 0 {
				hdrs[k] = vals[0]
			}
		}
		respInfo.Headers = hdrs
		// Also populate request headers from the response (Go client doesn't expose sent headers)
		reqInfo.Headers = map[string]string{
			"Host":       reqInfo.Host,
			"User-Agent": "Go-http-client/1.1",
		}
	}

	issues := a.extRegistry.RunPassiveScanChecks(reqInfo, respInfo)

	results := make([]ExtensionFinding, 0, len(issues))
	for _, iss := range issues {
		u := iss.URL
		if u == "" {
			u = targetURL
		}
		results = append(results, ExtensionFinding{
			Name:        iss.Name,
			Detail:      iss.Detail,
			Severity:    iss.Severity,
			Confidence:  iss.Confidence,
			Remediation: iss.Remediation,
			URL:         u,
		})
	}
	return results
}

// ========== TURBOINTRUDER ==========

// TurboAttackRequest mirrors the frontend store fields.
type TurboAttackRequest struct {
	Script      string `json:"script"`
	RawRequest  string `json:"raw_request"`
	TargetURL   string `json:"target_url"`
	Engine      string `json:"engine"`
	Concurrency int    `json:"concurrency"`
	Payloads    string `json:"payloads"`
}

// TurboAttack starts a TurboIntruder attack. Results are streamed via
// "turbo:result" events (turbo.Result) and "turbo:done" (turbo.Stats).
func (a *App) TurboAttack(req TurboAttackRequest) error {
	a.turboMu.Lock()
	if a.turboCancel != nil {
		a.turboCancel()
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.turboCancel = cancel
	a.turboMu.Unlock()

	if req.Concurrency <= 0 {
		req.Concurrency = 10
	}

	eng := turbo.NewEngine(
		func(r turbo.Result) {
			runtime.EventsEmit(a.ctx, "turbo:result", r)
		},
		func(s turbo.Stats) {
			runtime.EventsEmit(a.ctx, "turbo:done", s)
		},
	)

	go func() {
		if err := eng.Run(ctx, turbo.AttackRequest{
			Script:      req.Script,
			RawRequest:  req.RawRequest,
			TargetURL:   req.TargetURL,
			Engine:      req.Engine,
			Concurrency: req.Concurrency,
			Payloads:    req.Payloads,
		}); err != nil {
			runtime.EventsEmit(a.ctx, "turbo:error", err.Error())
		}
	}()
	return nil
}

// TurboAbort cancels any in-progress TurboIntruder attack.
func (a *App) TurboAbort() {
	a.turboMu.Lock()
	defer a.turboMu.Unlock()
	if a.turboCancel != nil {
		a.turboCancel()
		a.turboCancel = nil
	}
}

// DiscoverContent launches a quick shallow crawler against the target URL
// to discover linked pages, directories, and form endpoints.
func (a *App) DiscoverContent(targetURL string) error {
	if targetURL == "" {
		return fmt.Errorf("target URL is required")
	}
	seeds := []string{targetURL}
	// CrawlerStart is now async (returns opID string); results arrive via
	// "crawler:complete" event. No error is returned synchronously.
	a.CrawlerStart(seeds, 2, 50, 5, []string{}, []string{})
	return nil
}

// ========== MCP SERVER TOGGLE ==========

// McpServerRunning returns whether the MCP server is active.
func (a *App) McpServerRunning() bool {
	a.mcpMu.Lock()
	defer a.mcpMu.Unlock()
	return a.mcpRunning
}

// McpServerStart starts the MCP server on TCP port 9876 for external MCP clients.
func (a *App) McpServerStart() error {
	a.mcpMu.Lock()
	defer a.mcpMu.Unlock()
	if a.mcpRunning {
		return fmt.Errorf("MCP server already running")
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.mu.RLock()
	liveProxy := a.proxyInst
	a.mu.RUnlock()
	var histDB *proxy.HistoryDB
	if a.historyDB != nil {
		histDB = a.historyDB
	}
	ln, err := mcp.ServeTCPWithProxy(ctx, "127.0.0.1:9876", liveProxy, histDB)
	if err != nil {
		cancel()
		return err
	}

	a.mcpCancel = cancel
	a.mcpRunning = true
	_ = ln // listener managed by context cancellation
	return nil
}

// McpServerStop cancels the MCP server context if running.
func (a *App) McpServerStop() {
	a.mcpMu.Lock()
	defer a.mcpMu.Unlock()
	if a.mcpCancel != nil {
		a.mcpCancel()
		a.mcpCancel = nil
		a.mcpRunning = false
	}
}

// ========== AUTO-INVESTIGATE ON FINDINGS ==========

// severityOrder returns numeric severity rank (lower = more severe).
func severityOrder(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

// SetAutoInvestigateSeverity sets the auto-investigate threshold.
// Valid values: "disabled", "critical", "high", "medium", "low".
func (a *App) SetAutoInvestigateSeverity(severity string) {
	a.autoInvestigateMu.Lock()
	a.autoInvestigateSeverity = severity
	a.autoInvestigateMu.Unlock()

	// Persist
	home, err := os.UserHomeDir()
	if err == nil {
		dir := filepath.Join(home, ".pry")
		os.MkdirAll(dir, 0755)
		data, _ := json.Marshal(map[string]string{"severity": severity})
		os.WriteFile(filepath.Join(dir, "auto_investigate.json"), data, 0644)
	}
}

// GetAutoInvestigateSeverity returns the current auto-investigate threshold.
func (a *App) GetAutoInvestigateSeverity() string {
	a.autoInvestigateMu.RLock()
	defer a.autoInvestigateMu.RUnlock()
	if a.autoInvestigateSeverity == "" {
		return "disabled"
	}
	return a.autoInvestigateSeverity
}

// maybeAutoInvestigate checks if a finding meets the auto-investigate threshold
// and, if so, starts an investigation in a goroutine.
func (a *App) maybeAutoInvestigate(f scanner.Finding) {
	a.autoInvestigateMu.RLock()
	threshold := a.autoInvestigateSeverity
	a.autoInvestigateMu.RUnlock()
	if threshold == "" || threshold == "disabled" {
		return
	}
	thresholdOrder := severityOrder(threshold)
	findingOrder := severityOrder(string(f.Severity))
	if findingOrder > thresholdOrder {
		return // Finding is less severe than threshold
	}

	findingJSON, err := json.Marshal(f)
	if err != nil {
		return
	}
	select {
	case a.aiInvestigateSem <- struct{}{}:
		go func() {
			defer func() { <-a.aiInvestigateSem }()
			if err := a.AiInvestigate(string(findingJSON), "", ""); err != nil {
				runtime.EventsEmit(a.ctx, "ai:error", fmt.Sprintf("auto-investigate failed: %v", err))
			}
		}()
	default:
		// At capacity, skip this investigation
	}
}

// ========== SYSREPTOR INTEGRATION ==========

// SysReptorConfig holds configuration for SysReptor report integration.
type SysReptorConfig struct {
	Enabled   bool   `json:"enabled"`
	BaseURL   string `json:"base_url"` // e.g. "https://sysreptor.local/api/v1"
	APIToken  string `json:"api_token"`
	ProjectID string `json:"project_id"`
}

// GetSysReptorConfig returns the current SysReptor configuration.
func (a *App) GetSysReptorConfig() SysReptorConfig {
	a.sysReptorMu.RLock()
	defer a.sysReptorMu.RUnlock()
	return a.sysReptorConfig
}

// SetSysReptorConfig saves the SysReptor configuration.
func (a *App) SetSysReptorConfig(cfg SysReptorConfig) error {
	a.sysReptorMu.Lock()
	a.sysReptorConfig = cfg
	a.sysReptorMu.Unlock()

	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".pry")
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal sysreptor config: %w", err)
	}
	return os.WriteFile(filepath.Join(dir, "sysreptor.json"), data, 0600)
}

// PushFindingToSysReptor sends a finding with AI analysis to a SysReptor project.
func (a *App) PushFindingToSysReptor(findingJSON string, aiAnalysis string) error {
	a.sysReptorMu.RLock()
	cfg := a.sysReptorConfig
	a.sysReptorMu.RUnlock()
	if !cfg.Enabled {
		return fmt.Errorf("SysReptor integration is not enabled")
	}
	if cfg.BaseURL == "" || cfg.APIToken == "" || cfg.ProjectID == "" {
		return fmt.Errorf("SysReptor configuration is incomplete (need base_url, api_token, project_id)")
	}

	var finding struct {
		CheckName   string `json:"check_name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Remediation string `json:"remediation"`
		CVSS        string `json:"cvss_string"`
	}
	if err := json.Unmarshal([]byte(findingJSON), &finding); err != nil {
		return fmt.Errorf("invalid finding JSON: %w", err)
	}

	description := finding.Description
	if aiAnalysis != "" {
		description += "\n\n## AI Analysis\n\n" + aiAnalysis
	}

	body := map[string]interface{}{
		"data": map[string]interface{}{
			"title":          finding.CheckName,
			"cvss":           finding.CVSS,
			"severity":       finding.Severity,
			"description":    description,
			"recommendation": finding.Remediation,
		},
	}

	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal request body: %w", err)
	}

	apiURL := strings.TrimRight(cfg.BaseURL, "/") + "/pentestprojects/" + cfg.ProjectID + "/findings/"
	req, err := http.NewRequest("POST", apiURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("SysReptor API request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("SysReptor API returned %d: %s", resp.StatusCode, string(respBody))
	}

	return nil
}

// SysReptorHealthCheck tests connectivity to the SysReptor API and returns status info.
func (a *App) SysReptorHealthCheck() (map[string]interface{}, error) {
	a.sysReptorMu.RLock()
	cfg := a.sysReptorConfig
	a.sysReptorMu.RUnlock()
	if !cfg.Enabled {
		return map[string]interface{}{"connected": false, "error": "SysReptor is disabled"}, nil
	}
	if cfg.BaseURL == "" || cfg.APIToken == "" {
		return map[string]interface{}{"connected": false, "error": "Missing base URL or API token"}, nil
	}

	// Try to list project types as a connectivity test
	apiURL := strings.TrimRight(cfg.BaseURL, "/") + "/pentestprojects/"
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+cfg.APIToken)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return map[string]interface{}{"connected": false, "error": fmt.Sprintf("Connection failed: %v", err)}, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return map[string]interface{}{"connected": false, "error": "Authentication failed (check API token)"}, nil
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		result := map[string]interface{}{
			"connected":  true,
			"project_id": cfg.ProjectID,
			"base_url":   cfg.BaseURL,
		}
		if cfg.ProjectID != "" {
			result["detail"] = "Project: " + cfg.ProjectID
		}
		return result, nil
	}

	return map[string]interface{}{"connected": false, "error": fmt.Sprintf("API returned %d", resp.StatusCode)}, nil
}

// maybeAutoPush forwards a scanner finding to Sidekick and SysReptor when
// their auto-push switches (Data Flow → Auto-Sync) are on.
func (a *App) maybeAutoPush(f scanner.Finding) {
	a.sysReptorMu.RLock()
	sysReptorOn := a.sysReptorConfig.Enabled
	a.sysReptorMu.RUnlock()
	if sysReptorOn {
		if data, err := json.Marshal(f); err == nil {
			go func() {
				if err := a.PushFindingToSysReptor(string(data), ""); err != nil {
					log.Printf("sysreptor auto-push: %v", err)
				}
			}()
		}
	}

	cfg := a.GetToolchainConfig()
	if !cfg.Sidekick.Enabled {
		return
	}
	findingMap := map[string]interface{}{
		"check_name":  f.CheckName,
		"severity":    string(f.Severity),
		"url":         f.URL,
		"description": f.Description,
		"parameter":   f.Parameter,
		"evidence":    f.Evidence,
	}
	go toolchain.SidekickPushFinding(cfg.Sidekick, findingMap, "")
}

// ========== TOOLCHAIN INTEGRATIONS (Burrow, Wraith, Scry) ==========

func (a *App) toolchainConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "toolchain.json")
}

// GetToolchainConfig returns the current toolchain configuration.
func (a *App) GetToolchainConfig() toolchain.ToolchainConfig {
	a.toolchainMu.RLock()
	defer a.toolchainMu.RUnlock()
	return a.toolchainConfig
}

// SetToolchainConfig updates and persists the toolchain configuration.
func (a *App) SetToolchainConfig(cfg toolchain.ToolchainConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal toolchain config: %w", err)
	}
	dir := filepath.Dir(a.toolchainConfigPath())
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create toolchain config dir: %w", err)
	}
	if err := os.WriteFile(a.toolchainConfigPath(), data, 0644); err != nil {
		return fmt.Errorf("write toolchain config: %w", err)
	}
	a.toolchainMu.Lock()
	a.toolchainConfig = cfg
	a.toolchainMu.Unlock()
	return nil
}

// --- Burrow ---

// BurrowStatus returns the current Burrow tunnel status.
func (a *App) BurrowStatus() (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.BurrowStatus(cfg.BurrowAPIURL)
}

// BurrowCreateSOCKS creates a SOCKS5 listener via Burrow.
func (a *App) BurrowCreateSOCKS(listenAddr string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.BurrowCreateSOCKS(cfg.BurrowAPIURL, listenAddr)
}

// BurrowCreateRelay creates a relay via Burrow.
func (a *App) BurrowCreateRelay(localAddr, remoteAddr string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.BurrowCreateRelay(cfg.BurrowAPIURL, localAddr, remoteAddr)
}

// BurrowListSessions returns all active Burrow sessions.
func (a *App) BurrowListSessions() ([]map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.BurrowListSessions(cfg.BurrowAPIURL)
}

// BurrowGenerateConfig generates a Burrow forward proxy config YAML for the given target.
func (a *App) BurrowGenerateConfig(targetHost string, listenPort int) string {
	return toolchain.GenerateForwardProxyConfig(targetHost, listenPort)
}

// --- Wraith ---

// WraithStatus returns the current Wraith service status.
func (a *App) WraithStatus() (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.WraithStatus(cfg.WraithURL)
}

// WraithRunProbe triggers an AI security probe run.
func (a *App) WraithRunProbe(targetModel, probeType string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.WraithRunProbe(cfg.WraithURL, targetModel, probeType)
}

// WraithListProbes returns all available AI security probes from Wraith.
func (a *App) WraithListProbes() ([]map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.WraithListProbes(cfg.WraithURL)
}

// WraithATLASLookup retrieves ATLAS technique details by technique ID from Wraith.
func (a *App) WraithATLASLookup(techniqueID string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.WraithATLASLookup(cfg.WraithURL, techniqueID)
}

// --- Scry (TLS) ---

// TLSAssess triggers a TLS/SSL assessment scan.
func (a *App) TLSAssess(targetHost string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.TLSAssess(cfg.ScryURL, targetHost)
}

// TLSStatus returns the current Scry service status.
func (a *App) TLSStatus() (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.TLSStatus(cfg.ScryURL)
}

// TLSGetReport retrieves the results of a completed TLS scan by scan ID.
func (a *App) TLSGetReport(scanID string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.TLSGetReport(cfg.ScryURL, scanID)
}

// --- Sidekick (knowledge base) ---

// SidekickPushFinding pushes a scanner finding to the Sidekick knowledge base.
func (a *App) SidekickPushFinding(findingJSON, aiAnalysis string) error {
	var finding map[string]interface{}
	if err := json.Unmarshal([]byte(findingJSON), &finding); err != nil {
		return fmt.Errorf("invalid finding JSON: %w", err)
	}
	cfg := a.GetToolchainConfig()
	return toolchain.SidekickPushFinding(cfg.Sidekick, finding, aiAnalysis)
}

// SidekickQueryVulns queries existing vulnerabilities for a host from the Sidekick knowledge base.
func (a *App) SidekickQueryVulns(hostIP string) (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.SidekickQueryVulns(cfg.Sidekick, hostIP)
}

// SidekickPushHost pushes a discovered host to the Sidekick knowledge base.
func (a *App) SidekickPushHost(ip, hostname string) error {
	cfg := a.GetToolchainConfig()
	return toolchain.SidekickPushHost(cfg.Sidekick, ip, hostname)
}

// --- Athena (offensive wiki) ---

// AthenaSearch searches the Athena offensive wiki for techniques matching a query.
func (a *App) AthenaSearch(query string) (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.AthenaSearch(cfg.Athena, query)
}

// AthenaGetTechnique gets details about a specific item/technique by ID from Athena.
func (a *App) AthenaGetTechnique(id string) (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.AthenaGetTechnique(cfg.Athena, id)
}

// AthenaListSources lists all registered sources from Athena.
func (a *App) AthenaListSources() (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.AthenaListSources(cfg.Athena)
}

// AthenaGetStats returns knowledge base statistics from Athena.
func (a *App) AthenaGetStats() (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.AthenaGetStats(cfg.Athena)
}

// AthenaLoadPresets triggers loading of preset security wiki sources in Athena.
func (a *App) AthenaLoadPresets() (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.AthenaLoadPresets(cfg.Athena)
}

// AthenaHealth checks if the Athena service is reachable.
func (a *App) AthenaHealth() error {
	cfg := a.GetToolchainConfig()
	return toolchain.AthenaHealth(cfg.Athena)
}

// --- Marshald (multi-agent orchestration) ---

// MarshaldRegisterAll registers Pry, Sentinel, and Athena as agents in Marshald.
func (a *App) MarshaldRegisterAll() (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.MarshaldRegisterAll(cfg.Marshald)
}

// MarshaldListAgents lists all registered agents from Marshald.
func (a *App) MarshaldListAgents() (string, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.MarshaldListAgents(cfg.Marshald)
}

// MarshaldSubmitTask submits a task to an agent via Marshald.
func (a *App) MarshaldSubmitTask(agentName, description string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.MarshaldSubmitTask(cfg.Marshald, agentName, description)
}

// MarshaldGetTaskStatus gets the status of an Marshald task.
func (a *App) MarshaldGetTaskStatus(taskID string) (map[string]interface{}, error) {
	cfg := a.GetToolchainConfig()
	return toolchain.MarshaldGetTaskStatus(cfg.Marshald, taskID)
}

// buildSiteMapForExtensions groups proxy history entries by host and path,
// returning a structure consumable by JS extensions via helpers.getSiteMap().
// Called from the GetSiteMap provider wired at startup (line 382).
func (a *App) buildSiteMapForExtensions() []map[string]interface{} {
	entries := a.GetHistory(5000, 0)
	if len(entries) == 0 {
		return []map[string]interface{}{}
	}

	type pathInfo struct {
		methods map[string]bool
		count   int
	}
	hostMap := make(map[string]map[string]*pathInfo)

	for _, e := range entries {
		host := e.Host
		if host == "" {
			host = "unknown"
		}
		p := e.Path
		if p == "" {
			p = "/"
		}
		if _, ok := hostMap[host]; !ok {
			hostMap[host] = make(map[string]*pathInfo)
		}
		pi, ok := hostMap[host][p]
		if !ok {
			pi = &pathInfo{methods: make(map[string]bool)}
			hostMap[host][p] = pi
		}
		pi.methods[e.Method] = true
		pi.count++
	}

	result := make([]map[string]interface{}, 0, len(hostMap))
	for host, paths := range hostMap {
		pathList := make([]map[string]interface{}, 0, len(paths))
		for p, pi := range paths {
			methods := make([]string, 0, len(pi.methods))
			for m := range pi.methods {
				methods = append(methods, m)
			}
			pathList = append(pathList, map[string]interface{}{
				"path":    p,
				"methods": methods,
				"count":   pi.count,
			})
		}
		result = append(result, map[string]interface{}{
			"host":  host,
			"paths": pathList,
		})
	}
	return result
}

// ========== HISTORY RETENTION ==========

// pruneHistory applies the retention budget from settings to the history
// database and returns how many entries were removed.
func (a *App) pruneHistory() int64 {
	a.mu.RLock()
	db, limit := a.historyDB, a.settings.HistoryMaxEntries
	a.mu.RUnlock()
	if db == nil || limit <= 0 {
		return 0
	}
	removed, err := db.Prune(limit)
	if err != nil {
		if a.ctx != nil {
			runtime.LogErrorf(a.ctx, "History retention: %v", err)
		}
		return 0
	}
	if removed > 0 && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "history:pruned", removed)
	}
	return removed
}

// historyRetentionLoop prunes shortly after startup (once settings are
// loaded) and then every ten minutes until the app exits.
func (a *App) historyRetentionLoop(ctx context.Context) {
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			a.pruneHistory()
			timer.Reset(10 * time.Minute)
		}
	}
}

// HistoryStats reports how many requests are stored and the retention budget.
func (a *App) HistoryStats() map[string]int {
	a.mu.RLock()
	db, limit := a.historyDB, a.settings.HistoryMaxEntries
	a.mu.RUnlock()
	stats := map[string]int{"entries": 0, "max_entries": limit}
	if db != nil {
		if n, err := db.Count(); err == nil {
			stats["entries"] = n
		}
	}
	return stats
}

// contextActionRequestData builds the second argument extension context-menu
// handlers receive. When the URL is in proxy history the captured request is
// included, so active checks replay it with the user's session (cookies,
// Authorization) and body rather than as an anonymous GET.
//
// The bundled extensions read requestData.headers and requestData.body; the
// request_* / response_* names are kept for extensions written against them.
func contextActionRequestData(targetURL string, history []*proxy.RequestEntry) map[string]interface{} {
	data := map[string]interface{}{"url": targetURL}
	for _, e := range history {
		if e == nil || e.URL != targetURL {
			continue
		}
		reqHeaders := flattenHeaders(e.RequestHeaders)
		respHeaders := flattenHeaders(e.ResponseHeaders)
		data["method"] = e.Method
		data["host"] = e.Host
		data["path"] = e.Path
		data["status"] = e.ResponseStatus
		data["headers"] = reqHeaders
		data["body"] = string(e.RequestBody)
		data["request_headers"] = reqHeaders
		data["request_body"] = string(e.RequestBody)
		data["response_headers"] = respHeaders
		data["response_body"] = string(e.ResponseBody)
		break
	}
	return data
}
