# Proteus Architecture

## Overview

Proteus is a Go CLI web testing proxy inspired by Burp Suite. It provides HTTP/HTTPS interception with TLS MITM, request repeating, intruder fuzzing, encoding/decoding, passive security analysis, match/replace rules, Burp/ZAP/SARIF import/export, DOM manipulation, and out-of-band testing via Interactsh. An MCP server enables AI agent integration.

## Module Structure

```
github.com/loudmumble/proteus
├── main.go                          Entry point → cmd/proteus/cmd.Execute()
├── cmd/proteus/cmd/                 CLI layer (Cobra commands)
│   ├── root.go                      Root command, version
│   ├── proxy.go                     proxy (intercepting proxy)
│   ├── intercept.go                 intercept (proxy with request editing)
│   ├── repeat.go                    repeat (HTTP repeater)
│   ├── encode.go                    encode/decode/hash/smart-decode
│   ├── analyze.go                   analyze (passive security analysis)
│   ├── scan.go                      scan (vulnerability scanner)
│   ├── burp_import.go               burp-import (Burp/ZAP/SARIF import)
│   ├── burp_export.go               burp-export (SARIF export)
│   ├── dom_inject.go                dom-inject (DOM manipulation)
│   ├── interactsh.go                interactsh (OOB testing)
│   ├── mcp.go                       mcp (MCP stdio server)
│   └── cmd_test.go                  CLI command tests
├── internal/
│   ├── config/config.go             Build-time version, default ports, timeouts
│   ├── proxy/
│   │   ├── proxy.go                 Core proxy engine with TLS MITM interception
│   │   ├── mitm.go                  TLS certificate generation for MITM
│   │   ├── history.go               SQLite-backed request/response history
│   │   ├── repeater.go              HTTP request repeater (Repeat, RepeatFromHistory)
│   │   ├── encoder.go               Encode, Decode, Hash, SmartDecode
│   │   ├── comparer.go              DiffLines, DiffBytes, ComparerStore
│   │   ├── analysis.go              Passive security analysis (headers, tech, cookies, CORS)
│   │   ├── scope.go                 URL scope filter (include/exclude regex patterns)
│   │   ├── matchreplace.go          Match/replace rules engine for request/response modification
│   │   ├── intruder.go              Fuzzing engine with payload positions and wordlists
│   │   ├── intercept_editor.go      Interactive request editor for intercept mode
│   │   └── websocket.go             WebSocket relay for proxied connections
│   ├── mcp/
│   │   ├── mcp.go                   MCP JSON-RPC stdio server (16 tools)
│   │   └── mcp_test.go              MCP server tests
│   ├── burp/                        Burp Suite XML, ZAP XML, and SARIF import/export
│   ├── dom/                         DOM manipulation rule engine
│   ├── interactsh/                  Interactsh OOB testing client (RSA polling)
│   └── scanner/                     Vulnerability scanner (21 active checks)
└── node-legacy/                     Original Node.js codebase (preserved, not used)
└── cmd/proteus/cmd/intruder.go      intruder (fuzzer CLI command)
```

## Key Design Decisions

### Static Binary
- `CGO_ENABLED=0` — no C dependencies, single binary deployment
- No Docker — runs directly on host
- SQLite history uses pure-Go driver (no cgo)

### Proxy Architecture
The proxy engine is a full HTTP/HTTPS intercepting proxy with TLS MITM:

```
Client → Proteus Proxy → Target Server
              ↓
         TLS MITM (dynamic cert generation)
              ↓
         History (SQLite)
              ↓
         Scope Filter → Match/Replace → Intercept Editor
```

1. Client connects to proxy (HTTP or CONNECT for HTTPS)
2. For HTTPS: proxy generates a TLS certificate signed by its CA
3. Request passes through scope filter (include/exclude patterns)
4. Match/replace rules modify request headers, body, or URL
5. In intercept mode: request paused for manual editing
6. Request forwarded to target server
7. Response passes through match/replace rules (response targets)
8. Request/response pair stored in SQLite history

### Repeater
The repeater sends standalone HTTP requests outside the proxy flow. Supports custom method, headers, body, and timeout. `RepeatFromHistory` replays a request from the history store.

### Encoder System
Layered encoding/decoding with smart detection:
- `Encode(input, encoding)` / `Decode(input, encoding)` — single-layer transforms
- `SmartDecode(input)` — recursive auto-detection, returns each decoding step
- Supported: base64, base64url, URL, HTML entities, hex, ASCII hex, unicode, gzip, deflate
- `Hash(input, algorithm)` — MD5, SHA1, SHA256, SHA384, SHA512

### Passive Analysis
`PerformPassiveAnalysis(entry)` examines HTTP responses for:
- **Technologies**: Server headers, X-Powered-By, framework fingerprints
- **Security Headers**: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, etc.
- **Cookies**: Secure/HttpOnly/SameSite flags, path, domain
- **CORS**: Access-Control-Allow-Origin, credentials, methods
- **Sensitive Data**: API keys, tokens, emails, IPs in response bodies
- **Findings**: Aggregated security observations with severity levels

### Match/Replace Engine
Rules modify HTTP traffic in real-time:

| Target | What Gets Modified |
|--------|-------------------|
| `request_url` | Request URL string |
| `request_header` | Request header values (specific header or all) |
| `request_body` | Request body content |
| `response_header` | Response header values (specific header or all) |
| `response_body` | Response body content |

Rules support literal string matching and regex patterns. Each rule can be individually enabled/disabled. The `TestRule` method validates patterns against sample input without creating persistent rules.

### Scope Filter
URL filtering using include/exclude regex patterns:
- Include patterns: URL must match at least one (whitelist)
- Exclude patterns: URL must not match any (blacklist)
- Exclude takes precedence over include
- Empty include list means all URLs included (only exclude applies)

### Intruder
Fuzzing engine with configurable payload positions, wordlists, and concurrent workers. Supports sniper, battering ram, pitchfork, and cluster bomb attack types. Available as both a CLI command (`proteus intruder`) and an MCP tool.

```bash
proteus intruder --url "https://example.com/api?q=§test§" --payload admin --payload root --type sniper
```

### Vulnerability Scanner
Active vulnerability scanner with 65+ checks across 17 categories including XSS, SQL injection, path traversal, command injection, open redirect, SSTI, CRLF injection, CORS misconfiguration, information disclosure, GraphQL introspection, OOB/blind injection, and timing-based detection. Five scan profiles: Quick (~8 checks, ~30s), Normal (balanced), Deep (all checks), API (REST/GraphQL focused), Passive (no active requests). Available as both a CLI command (`proteus scan`) and an MCP tool.

### BChecks
Burp-compatible YAML scan checks loaded from `~/.proteus/bchecks/`. Parsed by `gui/internal/bcheck/` (parser + runner). When passive scan is enabled in the GUI, all loaded BChecks are run against every request that flows through the proxy, emitting `scanner:finding` events alongside extension passive scan checks.

### Bambdas
User-authored JavaScript filter scripts stored in Zustand (`bambdaStore`). Each bambda is a `function bambda(request, response) { return bool }` evaluated against every proxied request using `Function()` in the browser context. Enabled bambdas that match an entry annotate it with a yellow highlight in HTTP history.

### Extensions System
JS extension runtime (`gui/internal/extensions/`) using goja. Two integration points:
1. **Passive scan checks** — `RunPassiveScanChecks(req, resp)` called in the proxy pipeline goroutine (same pass as BChecks) when passive scan is enabled
2. **On-demand scans** — `RunExtensionScansOnURL(url)` called from the "Extensions >" context menu submenu across all tools
### GUI Context Menus
All tool tables (Proxy HttpHistory, Repeater, Intruder Results, Scanner Findings) share a consistent context menu via `gui/frontend/src/utils/contextMenuItems.tsx`:
- **Extensions >** submenu — calls `RunExtensionScansOnURL` for on-demand extension scans
- **Open in DOM-Editor** — routes the URL to DomEditorTool via `pendingDomUrl` in `navigationStore`
- **Open in Browser** — calls Wails `BrowserOpenURL`
- **Send to** — Repeater, Intruder, Scanner
- **Copy As** — cURL, fetch, Python requests
- **Engagement Tools** — Discover Content, Generate PoC, Search
- **Scope** — Add to / Check scope

### GUI Extensions Drawer
`TitleBar.tsx` renders a permanent `ExtensionsDrawer` component anchored to a button in the top bar. Shows enabled/errored extension counts, per-extension toggle switches, profile selector, and recent extension output log. Dismisses on outside click. State sourced from `extensionStore`.

### MCP Server
The MCP server enables AI agents to use Proteus tools over stdin/stdout using JSON-RPC 2.0. It exposes 16 tools:

| Tool | Description |
|------|-------------|
| `repeat` | Send HTTP request with method, headers, body, timeout |
| `encode` | Encode data (base64, URL, hex, HTML, gzip, etc.) |
| `decode` | Decode data |
| `hash` | Hash data (MD5, SHA1, SHA256, SHA384, SHA512) |
| `smart-decode` | Auto-detect and recursively decode encoding layers |
| `compare` | Line-by-line or byte-level diff |
| `analyze` | Passive security analysis of a URL |
| `scope-add` | Add include/exclude regex pattern to scope |
| `scope-check` | Check if URL is in scope |
| `match-replace-add` | Create match/replace rule |
| `match-replace-list` | List all rules |
| `match-replace-remove` | Remove rule by ID |
| `match-replace-toggle` | Enable/disable rule |
| `match-replace-test` | Test pattern against sample input |
| `intruder` | Run fuzzer attacks (sniper, battering-ram, pitchfork, cluster-bomb) |
| `scan` | Active vulnerability scanner (65+ checks, 17 categories, 5 profiles) |
### Burp Integration
Import from Burp Suite XML, OWASP ZAP XML, and SARIF formats. Export findings as SARIF for CI/CD integration.

### Interactsh Client
Out-of-band testing using Interactsh servers. Generates unique payload URLs, polls for interactions using RSA key pairs, and reports DNS/HTTP/SMTP callbacks.

## Data Flow

```
User → CLI (Cobra) → Internal Package → Network / File Storage
                  ↘ MCP Server → AI Agent (stdin/stdout JSON-RPC)
```

## GUI Module (`proteus-gui`)

Separate Go module in `gui/` — do not build with `go build ./gui/...` from repo root.

```
gui/
  app.go                    95+ Wails-bound methods; proxy event pipeline; BCheck + extension passive scan goroutine
  gui/internal/
    extensions/registry.go  goja JS runtime; RunPassiveScanChecks; RunExtensionScansOnURL
    bcheck/parser.go         Burp-compatible YAML BCheck parser
    bcheck/runner.go         RunCheck(check, url, method, body, headers) → RunResult
    wordlists/               11 embedded production wordlists
    marketplace/             Extension marketplace HTTP client
  gui/frontend/src/
    App.tsx                  Wails event subscriptions; bambda auto-evaluation on proxy:request
    store/bambdaStore.ts     Zustand — user-authored JS filter scripts (enabled → auto-eval)
    store/navigationStore.ts pendingDomUrl for context-menu → DomEditor routing
    utils/contextMenuItems.tsx  Shared context menu factory for all tool tables
    components/Layout/TitleBar.tsx  ExtensionsDrawer permanent dropdown
    components/Scanner/ScannerTool.tsx  PROFILE_DESCRIPTIONS tooltip + modal description panel
```

### Passive Proxy Pipeline

When `passiveScan = true`, every proxied request triggers a goroutine that:
1. Calls `extRegistry.RunPassiveScanChecks(req, resp)` — runs all enabled JS extensions
2. Iterates `a.bchecks` — calls `bcheck.RunCheck` for each loaded BCheck
3. Emits `scanner:finding` Wails events and persists to tracker for all findings

### Bambda Auto-Evaluation

On every `proxy:request` event in `App.tsx`:
1. Get all enabled bambdas from `useBambdaStore`
2. Evaluate each via `Function('request', 'response', code + '\nreturn bambda(...)')` with typed `proxy.RequestEntry` fields
3. First match → `setAnnotation(entryId, 'yellow')` in `proxyStore`

## Persistence

- **History**: SQLite database (in-memory or file-based)
- **Bambdas**: `localStorage` via Zustand persist (`proteus-bambdas`)
- **BChecks**: YAML files in `~/.proteus/bchecks/`
- **Scope/Match-Replace**: In-memory (session-scoped)
- **Burp Import/Export**: File-based (XML, SARIF)
- **Interactsh**: In-memory RSA keys, network polling
