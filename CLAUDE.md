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

- **Language**: Go 1.24+, static CLI binary (CGO_ENABLED=0)
- **CLI Module**: `github.com/loudmumble/pry`
- **GUI Module**: `pry-gui` (separate module in `gui/`, Wails v2 desktop app)
- **Go Workspace**: `go.work` links both modules (`use . ./gui`)
- **CLI**: Cobra command framework
- **GUI**: Wails v2 + React/TypeScript (Burp Suite Pro-equivalent desktop app)

## Project Structure

```
pry/
  main.go                       # CLI entry point
  go.mod / go.work              # Module + workspace config
  Makefile                      # Build targets (see below)
  cmd/pry/cmd/                  # Cobra commands (proxy, repeat, encode, scan, crawl, macro, tracker, report, etc.)
  internal/proxy/               # Proxy engine, repeater, intruder, encoder, comparer, HTTP/2 MITM, WebSocket editing
  internal/scanner/             # Active/passive vulnerability scanner (114 checks + 5 scan profiles + GraphQL + OOB/blind + timing + external tools)
  internal/toolbridge/          # External tool bridges: sqlmap, ghauri, commix, trufflehog, arjun
  internal/sequencer/           # Token randomness analysis (FIPS 140-2, Shannon entropy)
  internal/project/             # .pry project file save/load (SQLite)
  internal/logger/              # Cross-tool traffic capture with ring buffer + filtering
  internal/crawler/             # Web crawler/spider (scope-aware, form extraction, crawl graph, robots.txt)
  internal/macro/               # Session handling macros (record/replay, variable extraction, cookie jar)
  internal/tracker/             # Issue tracker (SQLite, status workflow, false positive marking)
  internal/report/              # Report generation (HTML, JSON, CSV with executive summary)
  internal/ai/                  # AI assistant integration
  internal/burp/                # Burp/ZAP/SARIF import/export
  internal/config/              # Default configuration constants
  internal/dom/                 # DOM manipulation rules
  internal/historydb/           # SQLite history database layer
  internal/interactsh/          # OOB testing client
  internal/mcp/                 # MCP (Model Context Protocol) server
  internal/output/              # CLI output formatting
  internal/toolchain/           # External tool detection and management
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
  gui/                          # Wails v2 desktop app (separate Go module: pry-gui)
    main.go / app.go            # Wails entry + 184 bound backend methods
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
make build-local               # Build CLI for current OS → build/pry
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
make build-gui                 # → build/pry-gui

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

- 184 Go methods bound to frontend via Wails (`gui/app.go`)
- Wails events: `proxy:request`, `intercept:queued`, `intercept:cleared`, `intercept:response:queued`, `intercept:response:cleared`, `scanner:finding`, `intruder:result:{id}`, `extension:output`
- GUI imports all `pkg/*` re-exports (`proxy`, `scanner`, `toolbridge`, `sequencer`, `logger`, `project`, `crawler`, `macro`, `tracker`, `report`, `ai`, `dom`, `interactsh`, `mcp`, `toolchain`) — NOT `internal/` directly (Go internal pkg rule)
- `gui/frontend/wailsjs/` is AUTO-GENERATED by Wails — manual additions (e.g. GetAutoFuzzEnabled, SetAutoFuzzEnabled) must match Go method signatures in `gui/app.go`

## Intruder (Burp Pro Parity)

16 payload generators: Numbers, Dates, Brute Force, Usernames, Null Payloads, Recursive Grep, Char Substitution, Case Modification, Runtime File, Character Frobber, Bit Flipper, Custom Iterator, ECB Block Shuffler, Extension-generated, Copy Other Payload, Illegal Unicode. Default payload lists (simple list) are handled via the IntruderConfig.Payloads field directly.

8 processing rules: prefix, suffix, match/replace, encode, decode, hash, skip-if-matches, URL-encode.

Attack options: 4 attack types (Sniper, Battering Ram, Pitchfork, Cluster Bomb), resource pool (max concurrency, request delay, delay increment, random jitter), grep match/extract with offset-based extraction, custom headers, request groups, TurboIntruder (3 engines: pipeline, race, single-packet).

## Proxy Features (Burp Pro Parity)

- HTTP/HTTPS MITM interception with on-the-fly cert generation (ECDSA P256)
- HTTP/1.1, HTTP/2 (ALPN negotiation), WebSocket support with frame interception
- Upstream proxy: HTTP CONNECT + SOCKS5 (with authentication)
- TLS pass-through rules: skip MITM for specified host patterns
- Configurable timeouts, connection pool settings (idle conns, per-host limits)
- Header stripping: remove specified request/response headers
- Response modifications: unhide hidden fields, enable disabled fields, remove JS, remove maxlength, remove form validation, remove object/embed tags, convert HTTPS→HTTP, remove Secure cookie flag
- Client certificate (mTLS) support for upstream targets
- Match/replace rules engine for request/response modification
- Scope enforcement with include/exclude regex patterns
- Passive security analysis and auto-fuzzing
- Persistent SQLite history database with search/filter
- Engagement tools: find comments, scripts, emails, hidden fields, password fields, external links, server errors

## Status Bar

Bottom status bar includes: proxy address, request count, Passive Scan toggle, Auto Fuzz toggle.

## Testing

682 tests across 16 packages. All pass without external dependencies.

## Hard Rules

- No CGO for CLI — static binary (CGO_ENABLED=0)
- GUI needs GTK3 + WebKit2GTK on Linux (4.0 or 4.1 — use `-tags webkit2_41` for 4.1)
- No Docker — runs directly on host
- No Python — Go only
- Secrets from env only
- GitLab only — no GitHub
- `node-legacy/` is archived — do not modify
- `gui/frontend/wailsjs/` is auto-generated — manual binding additions must match Go method signatures in `gui/app.go`
- Do NOT `go build ./gui/...` from repo root — use `make build-gui` or `cd gui && go build .`
