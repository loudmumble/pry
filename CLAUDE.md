# pry

## Verification Protocol
When I say 'verify' or 'run a loop', systematically: 1) Build the project first, 2) Test each feature end-to-end, 3) Only claim 'done' after actual verification with evidence. NEVER claim something works without running it.

## Environment
- Primary language: Go. Ensure `go` is on PATH before starting work.
- Always check for existing tokens/credentials in environment variables before asking the user.
- Build ALL targets in Makefile, not a subset.

## Communication Rules
- Do NOT speculate about causes (VPN, routing, etc.) — investigate actual code first.
- Do NOT add licenses, co-author attributions, or other metadata without explicit permission.
- When asked to make a simple change, make the change immediately. Do not explore the codebase first.

Web testing proxy with intercept, repeat, and analysis — CLI + GUI desktop app.

## Architecture

- **Language**: Go 1.25+, static CLI binary (CGO_ENABLED=0)
- **CLI Module**: `github.com/loudmumble/pry`
- **GUI Module**: `pry-gui` (separate module in `gui/`, Wails v2 desktop app)
- **Go Workspace**: `go.work` links both modules (`use . ./gui`)
- **CLI**: Cobra command framework (33 commands)
- **GUI**: Wails v2 + React/TypeScript (Burp Suite Pro-equivalent desktop app)

## Project Structure

```
pry/
  main.go                       # CLI entry point
  go.mod / go.work              # Module + workspace config
  Makefile                      # Build targets (see below)
  cmd/pry/cmd/                  # Cobra commands (33 total: proxy, repeat, encode, scan, crawl, macro, tracker, report, ci, recon, serve, notebook, bounty, etc.)
  internal/proxy/               # Proxy engine, repeater, intruder, encoder, comparer, HTTP/2 MITM, WebSocket editing
    ws_intruder.go              # WebSocket message fuzzing
    sse.go                      # SSE interception and parsing
    grpc.go                     # gRPC/protobuf decoding
  internal/scanner/             # Active/passive vulnerability scanner (127 checks + 5 scan profiles + GraphQL + OOB/blind + timing + external tools)
    queue.go                    # Scan queue with pause/resume/stop
    authz.go                    # BOLA/AuthZ testing engine
    diff.go                     # Differential scanning
    domxss.go                   # DOM XSS verification stub
  internal/pipeline/            # Crawl->Scan->Report pipeline engine
  internal/toolbridge/          # External tool bridges: sqlmap, ghauri, commix, trufflehog, arjun, nuclei
  internal/sequencer/           # Token randomness analysis (FIPS 140-2, Shannon entropy)
  internal/project/             # .pry project file save/load (SQLite)
  internal/logger/              # Cross-tool traffic capture with ring buffer + filtering
  internal/crawler/             # Web crawler/spider (scope-aware, form extraction, crawl graph, robots.txt)
  internal/macro/               # Session handling macros (record/replay, variable extraction, cookie jar)
  internal/tracker/             # Issue tracker (SQLite, status workflow, false positive marking)
    export.go                   # Jira/GitLab issue export
  internal/report/              # Report generation (HTML, JSON, CSV, PDF with executive summary)
    narrative.go                # AI report narrative generation
    compliance.go               # OWASP/CWE/PCI DSS compliance mapping
    templates/                  # Embeddable report templates
  internal/ai/                  # AI assistant integration
    payloads.go                 # AI-powered payload generation
    triage.go                   # AI auto-triage and severity re-scoring
    chains.go                   # AI attack chain discovery
    remediation.go              # AI remediation code generation
    wafbypass.go                # AI WAF bypass payload generation
    intelligence.go             # Passive traffic intelligence engine
  internal/apiserver/           # REST API server (`pry serve`)
  internal/recon/               # Pre-scan reconnaissance (subdomain enum, tech fingerprinting)
  internal/notebook/            # Engagement notebook (markdown notes with finding/request links)
  internal/burp/                # Burp/ZAP/SARIF import/export
  internal/config/              # Default configuration constants
    file.go                     # Config file + env var loading
  internal/dom/                 # DOM manipulation rules
  internal/historydb/           # SQLite history database layer
  internal/interactsh/          # OOB testing client
  internal/mcp/                 # MCP (Model Context Protocol) server (22 tools)
  internal/output/              # CLI output formatting
    table.go                    # Shared table formatter
  internal/toolchain/           # External tool detection and management
  internal/validator/           # Deterministic finding validators (XBOW-style zero-FP proof)
    sqli_timing.go              # SQL injection timing oracle (MySQL/PG/MSSQL/Oracle/SQLite)
    xss_headless.go             # Headless browser XSS confirmation via go-rod
    ssrf_callback.go            # SSRF via Interactsh OOB callbacks
    rce_canary.go               # RCE via DNS callback (Interactsh)
    lfi_canary.go               # LFI via canary file or known-content markers
    authz_canary.go             # Authorization bypass via cross-user comparison
    idor_canary.go              # IDOR via numeric ID manipulation
    cache_poison.go             # Cache poisoning via clean-session verification
    open_redirect.go            # Redirect chain follower
  internal/targets/             # Bug bounty target management (SQLite-backed)
    docker.go                   # Docker container lifecycle, canary planting, exec
  internal/bounty/              # Bug bounty platform integration
    hackerone.go                # HackerOne API v1 client
    bugcrowd.go                 # Bugcrowd REST API client
    hackenproof.go              # Hackenproof API client
    config.go                   # ~/.pry/bounty.json + PRY_* env var loading
    registry.go                 # Platform registry (load from config)
  internal/bountyagent/         # Autonomous bounty hunting agent (XBOW + Carlini hybrid)
    bountyagent.go              # 8-step hunt loop: recon->hypothesis->explore->scan->validate->critique->report->submit
    critique.go                 # Carlini-style independent reproduction on clean session
    phantom.go                  # Phantom static analysis bridge (subprocess)
  internal/wasm/                # WebAssembly binary analysis
  pkg/proxy/                    # Public re-export of internal/proxy (for GUI)
  pkg/scanner/                  # Public re-export of internal/scanner (for GUI)
  pkg/toolbridge/               # Public re-export of internal/toolbridge (for GUI)
  pkg/sequencer/                # Public re-export of internal/sequencer (for GUI)
  pkg/project/                  # Public re-export of internal/project (for GUI)
  pkg/logger/                   # Public re-export of internal/logger (for GUI)
  pkg/crawler/                  # Public re-export of internal/crawler (for GUI)
  pkg/macro/                    # Public re-export of internal/macro (for GUI)
  pkg/tracker/                  # Public re-export of internal/tracker (for GUI)
  pkg/report/                   # Public re-export of internal/report (for GUI)
  pkg/ai/                       # Public re-export of internal/ai (for GUI)
  pkg/dom/                      # Public re-export of internal/dom (for GUI)
  pkg/interactsh/               # Public re-export of internal/interactsh (for GUI)
  pkg/mcp/                      # Public re-export of internal/mcp (for GUI)
  pkg/toolchain/                # Public re-export of internal/toolchain (for GUI)
  pkg/validator/                # Public re-export of internal/validator (for GUI)
  pkg/targets/                  # Public re-export of internal/targets (for GUI)
  pkg/bounty/                   # Public re-export of internal/bounty (for GUI)
  pkg/bountyagent/              # Public re-export of internal/bountyagent (for GUI)
  gui/                          # Wails v2 desktop app (separate Go module: pry-gui)
    main.go / app.go            # Wails entry + 219 bound backend methods
    go.mod                      # module: pry-gui
    frontend/src/               # React 18 + TypeScript components
    frontend/dist/              # Built frontend (embedded into binary via go:embed)
    internal/extensions/        # goja JS extension runtime + 43 default embedded extensions + 7 preset profiles
    internal/wordlists/         # Embedded wordlists (27 total: 16 production lists + 11 AI security)
    internal/bcheck/            # BCheck YAML parser + runner
    internal/marketplace/       # Extension marketplace client
  node-legacy/                  # ARCHIVED — do not modify
```

## Build Commands

### CLI (CGO_ENABLED=0, fully static)
```bash
make build-local               # Build CLI for current OS -> build/pry
make build-linux               # Cross-compile Linux amd64/arm64
make build-darwin              # Cross-compile Darwin amd64/arm64
CGO_ENABLED=0 go build -o build/pry .  # Manual
```

### GUI (Wails v2 desktop app)
```bash
# IMPORTANT: Do NOT run `go build ./gui/...` from repo root.
# gui/ is a separate Go module. These are the correct commands:

# One-time: install Linux system deps (auto-detects webkit version)
make install-gui-deps          # Installs libgtk-3-dev + libwebkit2gtk-4.0-dev or 4.1-dev

# Build GUI (auto-detects webkit version, builds React frontend then Go binary)
make build-gui                 # -> build/pry-gui

# Manual steps:
cd gui/frontend && npm install && npm run build
cd gui && go build -tags desktop,production -o ../build/pry-gui .
# On Kali/Ubuntu 24+ (only webkit2gtk-4.1 available):
cd gui && go build -tags desktop,production,webkit2_41 -o ../build/pry-gui .

# Alternative (Wails CLI):
go install github.com/wailsapp/wails/v2/cmd/wails@v2.11.0
cd gui && $(go env GOPATH)/bin/wails build
# On Kali/Ubuntu 24+ add: -tags webkit2_41
cd gui && $(go env GOPATH)/bin/wails build -tags webkit2_41
```

### Test + Clean
```bash
go test ./cmd/... ./internal/... ./pkg/... -v -count=1
make test
make clean
```

## GUI Details

- 219 Go methods bound to frontend via Wails (`gui/app.go`)
- Wails events: `proxy:request`, `proxy:status`, `intercept:queued`, `intercept:cleared`, `intercept:response:queued`, `intercept:response:cleared`, `scanner:finding`, `scanner:complete`, `intruder:result:{id}`, `extension:output`, `repeater:complete`, `tools:complete`, `crawler:complete`, `crawler:page`, `engagement:complete`, `logger:entry`, `sequencer:capture:token`, `sequencer:capture:done`, `turbo:result`, `turbo:done`, `ai:chunk`, `ai:investigate:step`
- GUI imports all `pkg/*` re-exports (`proxy`, `scanner`, `toolbridge`, `sequencer`, `logger`, `project`, `crawler`, `macro`, `tracker`, `report`, `ai`, `dom`, `interactsh`, `mcp`, `toolchain`) -- NOT `internal/` directly (Go internal pkg rule)
- `gui/frontend/wailsjs/` is AUTO-GENERATED by Wails -- manual additions (e.g. GetAutoFuzzEnabled, SetAutoFuzzEnabled) must match Go method signatures in `gui/app.go`

## Intruder (Burp Pro Parity)

16 payload generators: Numbers, Dates, Brute Force, Usernames, Null Payloads, Recursive Grep, Char Substitution, Case Modification, Runtime File, Character Frobber, Bit Flipper, Custom Iterator, ECB Block Shuffler, Extension-generated, Copy Other Payload, Illegal Unicode. Default payload lists (simple list) are handled via the IntruderConfig.Payloads field directly.

8 processing rules: prefix, suffix, match/replace, encode, decode, hash, skip-if-matches, URL-encode.

Attack options: 4 attack types (Sniper, Battering Ram, Pitchfork, Cluster Bomb), resource pool (max concurrency, request delay, delay increment, random jitter), grep match/extract with offset-based extraction, custom headers, request groups, TurboIntruder (3 engines: pipeline, race, single-packet). Streaming payload iteration for Sniper/Battering Ram (memory proportional to concurrency, not payload count). TurboRace parallel connection setup for race condition testing. WebSocket message fuzzing via `ws_intruder.go`.

## Proxy Features (Burp Pro Parity)

- HTTP/HTTPS MITM interception with on-the-fly cert generation (ECDSA P256)
- HTTP/1.1, HTTP/2 (ALPN negotiation), WebSocket support with frame interception
- Upstream proxy: HTTP CONNECT + SOCKS5 (with authentication)
- TLS pass-through rules: skip MITM for specified host patterns
- Configurable timeouts, connection pool settings (idle conns, per-host limits)
- Header stripping: remove specified request/response headers
- Response modifications: unhide hidden fields, enable disabled fields, remove JS, remove maxlength, remove form validation, remove object/embed tags, convert HTTPS->HTTP, remove Secure cookie flag
- Client certificate (mTLS) support for upstream targets
- Match/replace rules engine for request/response modification
- Scope enforcement with include/exclude regex patterns
- Passive security analysis and auto-fuzzing (concurrency limited to 3 via MaxAutoFuzzConcurrency)
- Persistent SQLite history database with search/filter
- Engagement tools: find comments, scripts, emails, hidden fields, password fields, external links, server errors
- Brotli (`br`) and Zstandard (`zstd`) decompression
- Accept-Encoding rewriting to supported encodings (`gzip, deflate, br, zstd`)
- Response streaming for bodies >10 MB (metadata-only history for oversized responses)
- History entry highlighting (colors) and comments for triage
- Saved search filters/views (SavedFilter with named filter presets)
- SSE (Server-Sent Events) detection and event parsing (`sse.go`)
- gRPC/protobuf raw wire format decoding without .proto files (`grpc.go`)
- Extension request modifier pipeline (extensions can modify requests in-flight via `registerRequestModifier()`)
- Extension response modifier pipeline (extensions can modify responses via `registerResponseModifier()`)
- Graceful shutdown with 30s connection drain

## Scanner Features

- 127 checks + 5 scan profiles (quick, standard, deep, api, passive)
- Authenticated scanning (AuthConfig with static headers)
- Scan queue with pause/resume/stop and max concurrent scans (`queue.go`)
- Progress callback (per-check progress events via ProgressCallback)
- Scope enforcement in scanner
- Content-Type-specific payloads (query, form, JSON)
- Parameter discovery from HTML forms and response body
- BOLA/AuthZ testing: 3-way auth comparison (high-priv, low-priv, unauthenticated) via `authz.go`
- Differential scanning: DiffFindings for baseline comparison (`diff.go`)
- H2.CL and H2.TE request smuggling/desync checks
- BFLA (Broken Function Level Authorization) check
- DOM XSS verification stub for headless browser in GUI (`domxss.go`)
- AI-powered context-aware payload generation (`internal/ai/payloads.go`)
- AI auto-triage: context-aware severity re-scoring with false-positive detection (`triage.go`)
- AI attack chain discovery: identifies multi-step exploit paths from findings (`chains.go`)
- AI remediation code generator: framework-specific fix code (Django, Express, Spring, etc.) (`remediation.go`)
- AI WAF bypass generator: WAF-specific evasion payloads (`wafbypass.go`)
- Cloud scanner module: 12 checks (AWS IMDS, Azure/GCP metadata, K8s, Docker, Firebase, S3/Blob/GCS, env vars, debug endpoints)
- GraphQL schema-aware fuzzing: type-aware payload generation from introspection
- Nuclei template runner via toolbridge (`nuclei.go`)
- Findings panel: full response in Monaco with Ctrl+F search, dismiss per-finding and per-check-type

## Report Features

- HTML, JSON, CSV, PDF (via wkhtmltopdf)
- CVSS scores per finding + aggregate risk score (AverageScore, HighestScore)
- Risk grade (A-F) based on severity distribution
- Remediation guidance per finding
- Compliance mapping: 95 checks mapped to OWASP/CWE/PCI DSS (`compliance.go`)
- Custom template support (embedded default template + override path)
- AI narrative generation: executive summary, attack narrative, prioritized remediation (`narrative.go`)

## Crawler Features

- Scope-aware crawling with configurable max depth and max pages
- Form submission with intelligent field defaults (`formFieldDefault`)
- JavaScript endpoint extraction (fetch/axios/XHR patterns via `extractJSEndpoints`)
- sitemap.xml + sitemap_index.xml parsing
- Session management (cookie jar, cookies config)
- Rate limiting with 429 backoff and delay doubling
- robots.txt wildcard and anchor support
- Redirect scope enforcement (blocks out-of-scope redirects)

## Macro Features

- Record/replay session handling macros
- Variable extraction with regex from headers/body
- JSON Path extraction (`$.data.token`) via `evaluateJSONPath`
- Conditional branching: `status_equals`, `body_contains` with abort/jump actions
- Auto re-authentication on 401/403 (RetryOn401 flag)
- Proxy traffic recording
- Shared cookie jar with proxy
- Explicit ApplyAs field on extractions (header, cookie, query param)

## CI/CD

- `pry ci <url>` command for pipeline integration
- Output formats: SARIF, JSON, HTML
- `--fail-on` severity threshold with exit codes (0 = clean, 1 = findings above threshold)
- `--baseline` for differential scanning (filters out known findings)
- `--auth-header` and `--cookie` for authenticated scans
- `--profile` to select scan profile (quick, standard, deep, api)

## MCP (Model Context Protocol)

- 22 tools: repeat, encode, decode, hash, smart-decode, compare, analyze, scope-add, scope-check, match-replace-add, match-replace-list, match-replace-remove, match-replace-toggle, match-replace-test, intruder, scan, crawler-start, sequencer-analyze, tracker-list, tracker-import, report-generate, history-search
- Resources support: `pry://history` (proxy history)
- 5-minute tool timeout per invocation

## Config

- `~/.pry/config.yaml` (preferred) or `~/.pry/config.json` (fallback)
- Environment variable overrides: PRY_PROXY_PORT, PRY_PROXY_ADDR, PRY_TIMEOUT, PRY_LOG_LEVEL, PRY_INTERACTSH_SERVER

## Tracker Features

- SQLite-backed issue tracking with status workflow
- Fields: CVSS, remediation, PoC, CVEs, references preserved
- Status transition state machine (new -> confirmed -> fixed/false_positive/accepted -> retest)
- Audit log for all status changes
- FTS5 full-text search (best-effort; degrades gracefully without FTS5)
- Jira and GitLab issue export (`export.go`)

## Import/Export

- SARIF v2.1.0 compliant export (with locations, rule metadata, properties)
- Burp XML import AND export (`ExportFindingsBurpXML`)
- ZAP XML import (with URI preservation) and ZAP JSON import
- Request/response evidence preservation in findings

## Project Files

- Schema versioning with migration (`migrateSchema` handles v1->v2+)
- Stores: history, findings, scope, match/replace rules, tracker issues, macros
- Export to JSON (`ExportData` struct with full project dump)
- Merge two project files (`Merge(dst, src)` with deduplication)

## Extensions

- goja JS runtime with 43 default embedded extensions + 7 preset profiles (all 43 in profiles, 155 context menu handlers verified invocable)
- `TagFieldNameMapper("json")` on goja VM — Go struct fields accessible as lowercase `req.url`, `resp.status`, etc.
- All 43 extensions have real active testing via `registerContextMenuHandler` + `makeHttpRequest()`
- Context menu actions dispatch to `RunExtensionContextAction` (not `RunSingleExtensionOnURL`)
- Request modifiers tracked per-extension ID, filtered by enabled state on every request
- Response modifiers: `registerResponseModifier()` for modifying responses in proxy pipeline
- API helpers: `makeHttpRequest()`, `registerRequestModifier()`, `registerResponseModifier()`, `getProxyHistory()`, `getScanIssues()`, `getSiteMap()`, `createIssue()`, `reportFinding()`, `getResponseBody()`, `generateCollaboratorPayload()`, `pollCollaboratorInteractions()`, `getConfig()`, `setConfig()`
- Per-extension persistent config storage at `~/.pry/extension_config.json`
- Extension capabilities flags: HasPassiveScanner, HasActiveScanner, HasContextMenuItems, HasRequestModifier, HasResponseModifier
- Collaborator Everywhere v3: real Interactsh OOB payload injection via request modifier + interaction polling
- BCheck YAML runner with operators: `or`, `not contains`, `<`, `>`, `<=`, `contains`

## REST API Server

- `pry serve --port 8899` exposes all capabilities via JSON API
- Endpoints: proxy control, repeat, scan, crawl, history, tracker, encode/decode, report
- CORS headers for browser/script access

## Recon

- `pry recon <domain>` for pre-scan reconnaissance
- Subdomain enumeration via subfinder (if installed)
- Live host probing with concurrent HTTP checks
- Technology fingerprinting: 20+ frameworks (WordPress, Django, Express, React, Angular, Next.js, Laravel, Spring, Flask, etc.)
- JSON output for pipeline integration

## Notebook

- `pry notebook` CLI with add/list/view/search/export subcommands
- SQLite-backed with FTS5 full-text search
- Markdown content with tags
- Finding and request cross-references
- Export to markdown or JSON

## Vulnerability Management Integrations

- DefectDojo export via SARIF import endpoint
- Faraday export via REST API
- PlexTrac export via REST API
- SysReptor integration (in GUI)

## Autonomous Bug Bounty Platform

XBOW-style deterministic validation + Carlini-style multi-agent critique for zero-false-positive autonomous bug bounty hunting.

### Deterministic Validators (`internal/validator/`)
- 9 validator types: SQLi timing oracle, XSS headless (go-rod), SSRF callback (Interactsh), RCE canary (DNS callback), LFI canary (file content), AuthZ canary (cross-user), IDOR canary (ID manipulation), cache poisoning (clean session), open redirect (chain follower)
- `Validator` interface with `CanValidate(Finding)` + `Validate(ctx, Finding)`
- `Registry` with `ValidateAll()` and `ValidateFirst()` dispatch
- `ValidationResult` with Validated bool, Evidence, Confidence float64, RawProof, Metadata

### Target Management (`internal/targets/`)
- `Target` struct with scope, auth profiles, platform info, Docker support
- `TargetStore` (SQLite-backed CRUD with list/filter/export/import)
- `ScopeConfig` with regex-based `IsInScope()` enforcement
- `DockerManager` for container lifecycle, canary planting, command exec
- `AuthProfile` supporting bearer, cookie, basic, oauth2, api_key types

### Bug Bounty Platforms (`internal/bounty/`)
- `Platform` interface: ListPrograms, GetScope, SubmitReport, GetReport, ListReports, GetReputation
- HackerOne API v1, Bugcrowd REST API, Hackenproof API clients
- Config at `~/.pry/bounty.json` + `PRY_*` env var overrides
- Registry pattern with auto-registration from config
- Human review by default (`auto_submit: false`)

### Autonomous Agent (`internal/bountyagent/`)
- 8-step autonomous loop: Recon → Hypothesis → Explore → Scan → Validate → Critique → Report → Submit
- `BountyAgent.Hunt(ctx, target, onStep)` with real-time step callbacks
- **AI-driven hypothesis**: orchestrator model generates attack theories from crawl data
- **AI-driven exploration**: coder model generates targeted payloads before scanning
- **AI-driven critique**: critique model (different family) independently reproduces findings
- Both HTTP reproduction AND AI critique must confirm when critique enabled
- Graceful degradation: scanner-only mode when AI/Ollama not available
- Phantom bridge for static analysis via subprocess
- Proven E2E: live AI hunt via Ollama qwen3.5:9b against httpbin.org
- Configurable: max steps, scan profile, engagement presets, model roles, auto-submit

### Multi-Model Role System
- 5 roles: orchestrator (planning), coder (payloads), oracle (validation), security (analysis), critique (reproduction)
- Critique agent MUST use different model family than orchestrator (Carlini requirement)
- Config: `~/.pry/bounty_models.json` + `PRY_BOUNTY_*` env var overrides
- 7 engagement presets: Web App, API/REST, SPA/JS, Mobile, Source Code, WASM, Speed Run
- CLI: `pry bounty models show/set/example`

### Bug Bounty Platform Config
- `CustomHeaders` per platform — injected into ALL requests for program identification
- API keys from `~/.pry/bounty.json` or `PRY_HACKERONE_API_KEY` etc.
- Human review by default (`auto_submit: false`)

### Bounty CLI Commands
```bash
pry bounty hunt <target-id> [--critique] [--auto-submit] [--profile deep] [--json]
pry bounty target add <url> --name "..." --platform hackerone --program "..."
pry bounty target list
pry bounty validate '<finding-json>'
pry bounty platforms list
pry bounty config show | set <key> <value>
pry bounty models show | set <role> <provider> <model> | example
```

### GUI Bounty Panel
- 4 tabs: Targets, Hunt, Validation, Platforms
- In-app Quick Start Guide (? button in tab bar) — 7-section workflow reference
- Target editor with scope, auth profiles, Docker/source config
- Hunt tab with target selector, profile picker, critique toggle, real-time step streaming
- Validation tab with quick templates, canary UUID support
- Platforms tab with API key configuration from GUI

### WASM Analysis (`internal/wasm/`)
- WASM binary format parser (sections, imports, exports, memory)
- Disassembler with 80+ opcodes, WAT-format output
- Control flow graph builder (basic blocks, edges, loops, DOT visualization)
- Function signature fuzzer (boundary/overflow/zero/max/special inputs)
- JS-to-WASM bridge analyzer (data flow tracking from user input to WASM exports)
- String extraction and sensitive pattern detection (passwords, API keys, private keys)
- Enhanced findings: unguarded division, unbounded memory.grow, type reinterpretation, indirect calls

## Status Bar

Bottom status bar includes: proxy address, request count, Passive Scan toggle, Auto Fuzz toggle.

## Testing

915 tests across 25 packages. All pass without external dependencies.

## Hard Rules

- No CGO for CLI -- static binary (CGO_ENABLED=0)
- GUI needs GTK3 + WebKit2GTK on Linux (4.0 or 4.1 -- use `-tags webkit2_41` for 4.1)
- No Docker -- runs directly on host
- No Python -- Go only
- Secrets from env only
- GitLab only -- no GitHub
- `node-legacy/` is archived -- do not modify
- `gui/frontend/wailsjs/` is auto-generated -- manual binding additions must match Go method signatures in `gui/app.go`
- Do NOT `go build ./gui/...` from repo root -- use `make build-gui` or `cd gui && go build .`
