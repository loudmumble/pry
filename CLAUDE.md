# Proteus

Web testing proxy with intercept, repeat, and analysis — CLI + GUI desktop app.

## Architecture

- **Language**: Go 1.24+, static CLI binary (CGO_ENABLED=0)
- **CLI Module**: `github.com/loudmumble/proteus`
- **GUI Module**: `proteus-gui` (separate module in `gui/`, Wails v2 desktop app)
- **Go Workspace**: `go.work` links both modules (`use . ./gui`)
- **CLI**: Cobra command framework
- **GUI**: Wails v2 + React/TypeScript (Burp Suite Pro-equivalent desktop app)

## Project Structure

```
proteus/
  main.go                       # CLI entry point
  go.mod / go.work              # Module + workspace config
  Makefile                      # Build targets (see below)
  cmd/proteus/cmd/              # Cobra commands (proxy, repeat, encode, scan, crawl, macro, tracker, report, etc.)
  internal/proxy/               # Proxy engine, repeater, intruder, encoder, comparer, HTTP/2 MITM, WebSocket editing
  internal/scanner/             # Active/passive vulnerability scanner (65 checks + 4 scan profiles + GraphQL introspection + OOB/blind + timing-based)
  internal/sequencer/           # Token randomness analysis (FIPS 140-2, Shannon entropy)
  internal/project/             # .proteus project file save/load (SQLite)
  internal/logger/              # Cross-tool traffic capture with ring buffer + filtering
  internal/crawler/             # Web crawler/spider (scope-aware, form extraction, crawl graph, robots.txt)
  internal/macro/               # Session handling macros (record/replay, variable extraction, cookie jar)
  internal/tracker/             # Issue tracker (SQLite, status workflow, false positive marking)
  internal/report/              # Report generation (HTML, JSON, CSV with executive summary)
  internal/burp/                # Burp/ZAP/SARIF import/export
  internal/dom/                 # DOM manipulation rules
  internal/interactsh/          # OOB testing client
  pkg/proxy/                    # Public re-export of internal/proxy (for GUI)
  pkg/scanner/                  # Public re-export of internal/scanner (for GUI)
  pkg/sequencer/                # Public re-export of internal/sequencer (for GUI)
  pkg/project/                  # Public re-export of internal/project (for GUI)
  pkg/logger/                   # Public re-export of internal/logger (for GUI)
  pkg/crawler/                  # Public re-export of internal/crawler (for GUI)
  pkg/macro/                    # Public re-export of internal/macro (for GUI)
  pkg/tracker/                  # Public re-export of internal/tracker (for GUI)
  pkg/report/                   # Public re-export of internal/report (for GUI)
  gui/                          # Wails v2 desktop app (separate Go module: proteus-gui)
    main.go / app.go            # Wails entry + 90 bound backend methods
    go.mod                      # module: proteus-gui
    frontend/src/               # React 18 + TypeScript components
    frontend/dist/              # Built frontend (embedded into binary via go:embed)
    internal/extensions/        # goja JS extension runtime + 43 default embedded extensions + 7 preset profiles
    internal/wordlists/         # Embedded wordlists (11 production lists: dirs, files, params, passwords, usernames, subdomains, payloads)
    internal/bcheck/            # BCheck YAML parser + runner
    internal/marketplace/       # Extension marketplace client
  node-legacy/                  # ARCHIVED — do not modify
```

## Build Commands

### CLI (CGO_ENABLED=0, fully static)
```bash
make build-local               # Build CLI for current OS → build/proteus
make build-linux               # Cross-compile Linux amd64/arm64
make build-darwin              # Cross-compile Darwin amd64/arm64
CGO_ENABLED=0 go build -o build/proteus .  # Manual
```

### GUI (Wails v2 desktop app)
```bash
# IMPORTANT: Do NOT run `go build ./gui/...` from repo root.
# gui/ is a separate Go module. These are the correct commands:

# One-time: install Linux system deps (auto-detects webkit version)
make install-gui-deps          # Installs libgtk-3-dev + libwebkit2gtk-4.0-dev or 4.1-dev

# Build GUI (auto-detects webkit version, builds React frontend then Go binary)
make build-gui                 # → build/proteus-gui

# Manual steps:
cd gui/frontend && npm install && npm run build
cd gui && go build -tags desktop,production -o ../build/proteus-gui .
# On Kali/Ubuntu 24+ (only webkit2gtk-4.1 available):
cd gui && go build -tags desktop,production,webkit2_41 -o ../build/proteus-gui .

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

- 95+ Go methods bound to frontend via Wails (`gui/app.go`)
- Wails events: `proxy:request`, `intercept:queued`, `intercept:cleared`, `intercept:response:queued`, `intercept:response:cleared`, `scanner:finding`, `intruder:result:{id}`, `extension:output`
- GUI imports `pkg/proxy` + `pkg/scanner` + `pkg/sequencer` + `pkg/logger` + `pkg/project` + `pkg/crawler` + `pkg/macro` + `pkg/tracker` + `pkg/report` (public re-exports) — NOT `internal/` directly (Go internal pkg rule)
- `gui/frontend/wailsjs/` is AUTO-GENERATED by Wails — do not edit

## Testing

525+ tests across 17 packages. All pass without external dependencies.

## Hard Rules

- No CGO for CLI — static binary (CGO_ENABLED=0)
- GUI needs GTK3 + WebKit2GTK on Linux (4.0 or 4.1 — use `-tags webkit2_41` for 4.1)
- No Docker — runs directly on host
- No Python — Go only
- Secrets from env only
- GitLab only — no GitHub
- `node-legacy/` is archived — do not modify
- `gui/frontend/wailsjs/` is auto-generated — do not modify
- Do NOT `go build ./gui/...` from repo root — use `make build-gui` or `cd gui && go build .`
