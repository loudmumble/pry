# Proteus

Web testing proxy with HTTP/HTTPS interception, request repeating, encoding/decoding, intruder fuzzing, passive security analysis, match/replace rules, Burp Suite import/export, DOM manipulation, and OOB testing via Interactsh. Includes a modern React/Vite Desktop GUI and an MCP server for AI agent integration.

## Build

### Quick install (recommended)

Builds the GUI (primary) and CLI (secondary) in a single run. Auto-detects your distro and installs all required system dependencies.

```bash
./install.sh
```

Requires Go 1.25+. Supports Arch/Manjaro/EndeavourOS and Debian/Ubuntu/Kali/Parrot.

Outputs:
- `build/proteus-gui` — desktop application (primary)
- `build/proteus`     — CLI static binary (secondary)

---

### Manual build — Arch / Manjaro / EndeavourOS

> **Note**: The GUI is a separate Go module in `gui/`. Do **not** run `go build ./gui/...` from the repo root — it will fail because `gui/` is its own module (`proteus-gui`). Use the commands below or `install.sh`.

**1. Install prerequisites**

```bash
# Go 1.25+
sudo pacman -S --needed go

# Node.js (for frontend)
sudo pacman -S --needed nodejs npm

# GTK3 + WebKit system deps (webkit2gtk-4.1 required on Arch — 4.0 is not available)
sudo pacman -S --needed webkit2gtk-4.1 gtk3 base-devel nss
```

**2. Install Wails CLI**

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.11.0
```

**3. Build frontend**

```bash
cd gui/frontend && npm install && npm run build && cd ../..
```

**4. Build GUI binary** (webkit2_41 tag required on Arch)

```bash
cd gui && go build -tags "desktop,production,webkit2_41" -ldflags "-s -w" -o ../build/proteus-gui . && cd ..
```

**5. Build CLI** (fully static, no GTK needed)

```bash
CGO_ENABLED=0 go build -ldflags "-s -w" -o build/proteus .
```

**6. Verify**

```bash
./build/proteus-gui &
./build/proteus --version
```

---

### Manual build — Debian / Ubuntu (before 24.04) / older Kali

> **Note**: The GUI is a separate Go module in `gui/`. Do **not** run `go build ./gui/...` from the repo root — it will fail because `gui/` is its own module (`proteus-gui`). Use the commands below or `install.sh`.

**1. Install prerequisites**

```bash
# Go 1.25+ (download from https://go.dev/dl/ or use your distro package)
# Verify: go version

# Node.js 20+
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# GTK3 + WebKit system deps (webkit2gtk-4.0 available on Debian 12 / Ubuntu 22.04 and earlier)
sudo apt install -y libgtk-3-dev libwebkit2gtk-4.0-dev libayatana-appindicator3-dev
```

**2. Install Wails CLI**

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.11.0
```

**3. Build frontend**

```bash
cd gui/frontend && npm install && npm run build && cd ../..
```

**4. Build GUI binary** (no webkit2_41 tag needed when 4.0 is available)

```bash
cd gui && go build -tags "desktop,production" -ldflags "-s -w" -o ../build/proteus-gui . && cd ..
```

**5. Build CLI** (fully static, no GTK needed)

```bash
CGO_ENABLED=0 go build -ldflags "-s -w" -o build/proteus .
```

**6. Verify**

```bash
./build/proteus-gui &
./build/proteus --version
```

---

### Manual build — Kali (2024+) / Ubuntu 24.04+ (webkit2gtk-4.0 not available)

> **Note**: The GUI is a separate Go module in `gui/`. Do **not** run `go build ./gui/...` from the repo root — it will fail because `gui/` is its own module (`proteus-gui`). Use the commands below or `install.sh`.

> Check which webkit is available: `apt-cache show libwebkit2gtk-4.0-dev 2>/dev/null && echo "4.0 available" || echo "use 4.1"`

**1. Install prerequisites**

```bash
# Go 1.25+ (download from https://go.dev/dl/ or use your distro package)
# Verify: go version

# Node.js 20+
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs

# GTK3 + WebKit system deps (webkit2gtk-4.0 is gone on Kali 2024+ and Ubuntu 24.04+, use 4.1)
sudo apt install -y libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev
```

**2. Install Wails CLI**

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.11.0
```

**3. Build frontend**

```bash
cd gui/frontend && npm install && npm run build && cd ../..
```

**4. Build GUI binary** (webkit2_41 tag required)

```bash
cd gui && go build -tags "desktop,production,webkit2_41" -ldflags "-s -w" -o ../build/proteus-gui . && cd ..
```

**5. Build CLI** (fully static, no GTK needed)

```bash
CGO_ENABLED=0 go build -ldflags "-s -w" -o build/proteus .
```

**6. Verify**

```bash
./build/proteus-gui &
./build/proteus --version
```

---

### System install (app menu / taskbar / panel shortcut)

After building, install both binaries system-wide with a `.desktop` entry and icon:

```bash
./install.sh --install   # build + install (requires sudo mid-run)
# or
make install-gui         # same via make
```

This installs:
- `/usr/local/bin/proteus-gui` — Wayland-first launcher wrapper
- `/usr/local/bin/proteus-gui.bin` — real GUI binary
- `/usr/local/bin/proteus` — CLI static binary
- `/usr/share/applications/proteus-gui.desktop` — app menu / panel entry
- `/usr/share/pixmaps/proteus-gui.png` — application icon

After install, Proteus appears in your application launcher. For Hyprland add a keybind:

```
bind = $mainMod, P, exec, proteus-gui
```

---

### Make targets (auto-detects webkit version and distro)

```bash
make build-gui          # GUI (auto-detects webkit version)
make build-local        # CLI, current OS
make build-linux        # Cross-compile CLI: Linux amd64/arm64
make build-darwin       # Cross-compile CLI: Darwin amd64/arm64
make all                # GUI first, then CLI
make install-gui        # Build + install system-wide (requires sudo)
make install            # Install CLI only to /usr/local/bin
make test               # Run all tests
make clean              # Remove build artifacts
```

GUI features:
- **Proxy Dashboard**: Real-time traffic interception with modify/drop/forward, HTTP/2 MITM (ALPN negotiation), WebSocket frame editing
- **Extensions Drawer**: Always-visible dropdown in the top bar — toggle extensions on/off, switch profiles, view live output logs without leaving any tool
- **Intruder**: Visual payload configuration for Sniper, Battering-Ram, Pitchfork, and Cluster-Bomb attacks
- **Repeater**: Tabbed interface for request manipulation and replay
- **Decoder**: Multi-layer smart decoding (Base64, URL, Hex, HTML, JWT, etc.)
- **Scanner**: Active/passive vulnerability scanner (65+ checks across 17 categories + GraphQL introspection + OOB/blind + timing-based), 5 scan profiles (Quick/Normal/Deep/API/Passive) with inline descriptions; BChecks and JS extensions run automatically during scans
- **Comparer**: Side-by-side request/response diffing
- **Sequencer**: Token randomness analysis (FIPS 140-2, Shannon entropy, chi-squared, Monte Carlo)
- **Crawler/Spider**: Scope-aware web crawler with form extraction, crawl graph, and robots.txt support
- **Session Macros**: Record/replay session handling with variable extraction and cookie jar
- **Issue Tracker**: SQLite-backed issue management with status workflow and false positive marking
- **Report Generator**: HTML, JSON, and CSV report generation with executive summary
- **DOM Editor**: DOM manipulation rule editor with "Open in DOM-Editor" available from every context menu
- **BChecks**: Import and run Burp-compatible YAML scan checks — auto-run passively on all proxied traffic when passive scan is enabled
- **Bambdas**: JavaScript request/response filter scripts — auto-evaluated on every proxied request; matching entries highlighted in HTTP history
- **Context Menus**: Full context menus on all tools (Proxy, Repeater, Intruder, Scanner) — "Extensions >" submenu, "Open in DOM-Editor", "Open in Browser", Send to Repeater/Intruder/Scanner, Engagement Tools (Discover Content, Generate PoC, Search), Copy As (cURL, fetch, Python), scope management, highlight/annotation

The CLI (`proteus`) and GUI (`proteus-gui`) are independent binaries — build either or both.

## Command Reference

### Proxy

```bash
proteus proxy -p 8080                      # Start intercepting proxy on port 8080
proteus proxy --mitm                       # Enable TLS MITM interception
proteus proxy --passive-scan               # Auto-scan proxied responses for vulns
proteus proxy --auto-fuzz                  # Auto-fuzz POST/PUT/PATCH parameters
proteus proxy --passive-scan --auto-fuzz   # Both modes combined
proteus intercept -p 8080                  # Proxy with request interception enabled
```

### Repeater

```bash
proteus repeat -u https://example.com      # Send GET request
proteus repeat -u URL -m POST -b '{"key":"val"}' -H "Content-Type: application/json"
```

### Encoder / Decoder / Hasher

```bash
proteus encode -t base64 "hello world"     # Encode data
proteus decode -t base64 "aGVsbG8gd29ybGQ=" # Decode data
proteus hash -a sha256 "hello world"       # Hash data
proteus smart-decode "aGVsbG8gd29ybGQ="    # Auto-detect encoding layers
```

Supported encodings (14): `base64`, `base64url`, `url`, `url_all`, `html`, `hex`, `ascii_hex`, `unicode`, `gzip`, `deflate`, `octal`, `binary`, `decimal`, `morse`.

Supported hash algorithms: `md5`, `sha1`, `sha256`, `sha384`, `sha512`.

### Security Analysis

```bash
proteus analyze -u https://example.com     # Passive security analysis
```

Detects: security headers, technologies, cookies, CORS configuration, sensitive data exposure.

### Request Comparison

```bash
proteus compare "response1" "response2"    # Line-by-line diff
```

### Scanning

```bash
proteus scan -u https://example.com                   # Vulnerability scan (normal profile)
proteus scan -u https://example.com --profile deep    # Deep scan (all 65+ checks)
proteus scan -u https://example.com --profile quick   # Quick scan (~8 critical checks, ~30s)
proteus scan -u https://example.com --profile api     # API-focused scan
proteus scan profiles                                 # List available scan profiles
```

### Intruder (Fuzzer)

```bash
proteus intruder --url "https://example.com/login?user=§admin§" --payload admin --payload root --type sniper
proteus intruder --url "https://example.com/api?id=§1§" -P 1 -P 2 -P 3 --type battering-ram --output json
proteus intruder --url URL --method POST --body '{"user":"§test§"}' -P admin -P root --threads 20
```

Attack types: `sniper` (one position at a time), `battering-ram` (same payload in all positions), `pitchfork` (lockstep iteration), `cluster-bomb` (cartesian product).

Output formats: `table` (default), `json`, `csv`.

### Crawler / Spider

```bash
proteus crawl -u https://example.com                 # Crawl with default settings
proteus crawl -u https://example.com --depth 5       # Set max crawl depth
proteus crawl -u https://example.com --scope strict   # Strict same-origin scope
```

### Session Macros

```bash
proteus macro list                                    # List saved macros
proteus macro run --name login-flow                   # Execute a saved macro
proteus macro record --name login-flow                # Record a new macro
```

### Issue Tracker

```bash
proteus tracker list                                  # List all tracked issues
proteus tracker add --title "XSS in /search"          # Add a new issue
proteus tracker update --id 1 --status confirmed      # Update issue status
proteus tracker export --format json                  # Export issues
```

### Report Generation

```bash
proteus report generate --format html                 # Generate HTML report
proteus report generate --format json                 # Generate JSON report
proteus report generate --format csv                  # Generate CSV report
```

### History

```bash
proteus history                             # List recent proxy history
proteus history -q example.com             # Search by URL/host/path
proteus history -m POST --min-status 400   # Filter by method and status
proteus history -b "password"               # Search in response body content
proteus history -f json                    # Output as JSON
proteus history count                      # Show total entry count
proteus history clear                      # Clear all history
```

History is stored in SQLite at `~/.proteus/history.db`.

### Burp Suite Integration

```bash
proteus burp-import -f findings.xml        # Import Burp/ZAP/SARIF findings
proteus burp-export -f output.sarif        # Export findings as SARIF
```

### DOM Manipulation

```bash
proteus dom-inject -f rules.json           # Apply DOM manipulation rules
```

### OOB Testing (Interactsh)

```bash
proteus interactsh                         # Generate OOB payloads
proteus interactsh --poll                  # Generate payloads and continuously poll for interactions
proteus interactsh --poll --interval 10    # Poll every 10 seconds
```

### CA Certificate Management

```bash
proteus cert export                        # Print MITM CA cert in PEM format
proteus cert export > proteus-ca.pem       # Save CA cert to file
proteus cert import --file upstream-ca.pem  # Import trusted upstream CA
```

### MCP Server

```bash
proteus mcp                                # Start MCP stdio server
```

The MCP server exposes Proteus tools via the Model Context Protocol (JSON-RPC over stdio) for AI agent integration. Available tools:

- `repeat` — Send HTTP requests with custom method, headers, body, timeout
- `encode` / `decode` — Encode/decode data (base64, URL, hex, HTML, gzip, etc.)
- `hash` — Hash data (MD5, SHA1, SHA256, SHA384, SHA512)
- `smart-decode` — Auto-detect and decode nested encoding layers
- `compare` — Line-by-line or byte-level diff of two strings
- `analyze` — Passive security analysis (headers, technologies, cookies, CORS)
- `scope-add` / `scope-check` — Manage and query URL scope filters
- `match-replace-add` / `match-replace-list` / `match-replace-remove` / `match-replace-toggle` / `match-replace-test` — Match/replace rules for request/response modification
- `intruder` — Run intruder/fuzzer attacks with sniper, battering-ram, pitchfork, and cluster-bomb modes
- `scan` — Active vulnerability scanner (XSS, SQLi, traversal, command injection, CORS, SSTI, CRLF, redirects, info disclosure)

## Match/Replace Rules

Match/replace rules modify HTTP requests and responses in transit. Rules can target:

| Target | Description |
|--------|-------------|
| `request_header` | Request header values (specific or all) |
| `request_body` | Request body content |
| `request_url` | Request URL |
| `response_header` | Response header values (specific or all) |
| `response_body` | Response body content |

Rules support both literal string matching and regex patterns. Use the `match-replace-test` MCP tool to validate patterns before creating rules.

## Scope Filtering

Scope filters control which URLs the proxy processes. Add include patterns (whitelist) and exclude patterns (blacklist) using regex:

```
scope-add pattern=".*\\.example\\.com" type="include"
scope-add pattern=".*\\.cdn\\..*" type="exclude"
scope-check url="https://api.example.com/users"  # → inScope: true
```

## Testing

```bash
make test              # Run all tests
go test ./...          # Direct
```

525+ tests across 17 packages.

## Security Warning

This tool is designed exclusively for **authorized security testing and penetration testing engagements**. Unauthorized use against systems you do not own or have explicit written permission to test is illegal and unethical.

Always:
- Obtain written authorization before any engagement
- Follow your organization's rules of engagement
- Handle intercepted traffic and credentials responsibly
- Report findings through proper channels

## License

Proprietary. Internal use only.

## Sprint History

| Sprint | Changes |
|--------|---------|
| 1 | Proxy engine, interceptor, repeater, intruder, passive scanner, Wails GUI (46 bound methods) |
| 2 | BCheck YAML runner, goja JS extension runtime, extension marketplace client |
| 3 | SQLite-backed historydb for persistent proxy request/response storage (modernc.org/sqlite, CGO_ENABLED=0 safe) |
| 4 | Sequencer (token randomness analysis), scanner expansion (36 active checks), intruder enhancements (cluster-bomb, pitchfork), project save/load (SQLite), cross-tool logger |
| 5 | Sprint 1 frontend — full GUI panels for Proxy, Intruder, Repeater, Scanner, Decoder, Comparer, Sequencer, Target SiteMap, Extensions, Logger, Project (84 bound methods) |
| 6 | Crawler/spider, session macros, HTTP/2 MITM, WebSocket frame editing, issue tracker, report generation, scan profiles (Quick/Normal/Deep/API), GraphQL introspection scanner |
| 7 | Sprint 2 frontend — Crawler, Macro, Tracker, Report panels, WebSocket history tab, scan profiles dropdown |
| 8 | Extensions drawer (always-visible TitleBar dropdown with toggles, profile selector, output log); unified context menus across all tools — "Extensions >" submenu, "Open in DOM-Editor", working Discover Content / Generate PoC / Open in Browser; bambda import fix (Burp .js/.bambda format); scanner profile descriptions/tooltips (toolbar + Configure Scan modal); `RunExtensionScansOnURL` + `DiscoverContent` backend methods; BChecks auto-run in passive proxy pipeline; bambda auto-evaluation on every proxied request (matching entries highlighted yellow); system installer (`./install.sh --install` / `make install-gui`) with `.desktop` entry, icon, and `update-desktop-database` registration; Hyprland/panel shortcut support |
