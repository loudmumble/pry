# pry

Web testing proxy with HTTP/HTTPS interception, request repeating, encoding/decoding, intruder fuzzing, passive security analysis, match/replace rules, Burp Suite import/export, DOM manipulation, and OOB testing via Interactsh. Includes a modern React/Vite Desktop GUI and an MCP server for AI agent integration.

## Build

### Quick install (recommended)

Builds the GUI (primary) and CLI (secondary) in a single run. Auto-detects your distro and installs all required system dependencies.

```bash
./install.sh
```

Requires Go 1.25+. Supports Arch/Manjaro/EndeavourOS and Debian/Ubuntu/Kali/Parrot.

`install.sh` is the only install script: one run sets up everything the app can use. Besides building Pry it installs the external tools that some features call (nuclei and subfinder for the bounty agent's recon and template scans; sqlmap, commix, ghauri, arjun and trufflehog for the tool bridge; Docker and Chromium where the package manager has them). Each tool is optional at run time, and the summary at the end lists anything that could not be installed. Flags can be combined in any order:

| Flag | Effect |
|---|---|
| `--install` | Build, then install system-wide with a menu entry (asks for sudo) |
| `--no-tools` | Build Pry only; skip the external tools |
| `--test` | Run the test suites after building |
| `--upgrade` | `git pull`, rebuild and reinstall |
| `--uninstall` | Remove the system-wide install |

Outputs:
- `build/pry-gui` — desktop application (primary)
- `build/pry`     — CLI static binary (secondary)

### Upgrade

Already installed? Pull the latest and rebuild:

```bash
make upgrade
```

That's it — pulls, builds, and reinstalls the binaries. No dependency reinstall needed.

---

### Manual build — Arch / Manjaro / EndeavourOS

> **Note**: The GUI is a separate Go module in `gui/`. Do **not** run `go build ./gui/...` from the repo root — it will fail because `gui/` is its own module (`pry-gui`). Use the commands below or `install.sh`.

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
cd gui && go build -tags "desktop,production,webkit2_41" -ldflags "-s -w" -o ../build/pry-gui . && cd ..
```

**5. Build CLI** (fully static, no GTK needed)

```bash
CGO_ENABLED=0 go build -ldflags "-s -w" -o build/pry .
```

**6. Verify**

```bash
./build/pry-gui &
./build/pry --version
```

---

### Manual build — Debian / Ubuntu (before 24.04) / older Kali

> **Note**: The GUI is a separate Go module in `gui/`. Do **not** run `go build ./gui/...` from the repo root — it will fail because `gui/` is its own module (`pry-gui`). Use the commands below or `install.sh`.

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
cd gui && go build -tags "desktop,production" -ldflags "-s -w" -o ../build/pry-gui . && cd ..
```

**5. Build CLI** (fully static, no GTK needed)

```bash
CGO_ENABLED=0 go build -ldflags "-s -w" -o build/pry .
```

**6. Verify**

```bash
./build/pry-gui &
./build/pry --version
```

---

### Manual build — Kali (2024+) / Ubuntu 24.04+ (webkit2gtk-4.0 not available)

> **Note**: The GUI is a separate Go module in `gui/`. Do **not** run `go build ./gui/...` from the repo root — it will fail because `gui/` is its own module (`pry-gui`). Use the commands below or `install.sh`.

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
cd gui && go build -tags "desktop,production,webkit2_41" -ldflags "-s -w" -o ../build/pry-gui . && cd ..
```

**5. Build CLI** (fully static, no GTK needed)

```bash
CGO_ENABLED=0 go build -ldflags "-s -w" -o build/pry .
```

**6. Verify**

```bash
./build/pry-gui &
./build/pry --version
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
- `/usr/local/bin/pry-gui` — Wayland-first launcher wrapper
- `/usr/local/bin/pry-gui.bin` — real GUI binary
- `/usr/local/bin/pry` — CLI static binary
- `/usr/share/applications/pry-gui.desktop` — app menu / panel entry
- `/usr/share/pixmaps/pry-gui.png` — application icon

After install, pry appears in your application launcher. For Hyprland add a keybind:

```
bind = $mainMod, P, exec, pry-gui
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
make verify-evidence    # Regenerate per-feature end-to-end evidence into ./evidence/
make clean              # Remove build artifacts
```

GUI features:
- **Proxy Dashboard**: Real-time traffic interception with modify/drop/forward, HTTP/2 MITM (ALPN negotiation), WebSocket frame editing
- **Proxy Options & Settings**: Upstream proxy (HTTP/SOCKS5), TLS-verify, follow-redirects, connection limits/timeouts, **intercept filter rules** (scope which requests are held by method/host/path/content-type and response status/content-type), **custom DNS resolver** (`dns_mode`/`custom_dns`), a Burp-style **shared cookie jar**, and **file traffic logging** (JSON/plain, with size-capped rotation) — all driven from Settings
- **Settings**: Every control is wired to live behavior — display (font size, timestamps, auto-scroll), per-tool defaults (crawler, intruder), sessions, logging, DOM, tracker, report, extensions; changes apply without restart
- **Extensions Drawer**: Always-visible dropdown in the top bar — toggle extensions on/off, switch profiles, view live output logs without leaving any tool; optional startup auto-update against the marketplace
- **Intruder**: Visual payload configuration for Sniper, Battering-Ram, Pitchfork, and Cluster-Bomb attacks
- **Repeater**: Tabbed interface for request manipulation and replay
- **Decoder**: Multi-layer smart decoding (Base64, URL, Hex, HTML, JWT, etc.)
- **Scanner**: Active/passive vulnerability scanner (127 checks across 29 categories + GraphQL introspection + OOB/blind + timing-based), 5 scan profiles (Quick/Normal/Deep/API/Passive) with inline descriptions; BChecks and JS extensions run automatically during scans; per-scan configuration (user-agent, custom headers, rate limit, TLS verification, concurrency, timeout) fully applied to every scan; findings limit user-configurable in Settings (default 50,000). The CLI pre-flights target reachability so an unreachable host errors clearly instead of reporting a false "clean"
- **Comparer**: Side-by-side request/response diffing
- **Sequencer**: Token randomness analysis (FIPS 140-2, Shannon entropy, chi-squared, Monte Carlo)
- **Crawler/Spider**: Scope-aware web crawler with form extraction, crawl graph, and robots.txt support
- **Session Macros**: Record/replay session handling with variable extraction and cookie jar
- **Session Handling Rules**: Scope-matched rules that auto-run a macro to refresh authentication for matching proxy requests (with optional re-auth + retry on 401/403), configured in Settings → Sessions
- **Issue Tracker**: SQLite-backed issue management with status workflow and false positive marking
- **Report Generator**: HTML, JSON, and CSV report generation with executive summary
- **DOM Editor**: DOM manipulation rule editor with "Open in DOM-Editor" available from every context menu
- **BChecks**: Import and run Burp-compatible YAML scan checks — auto-run passively on all proxied traffic when passive scan is enabled
- **Bambdas**: JavaScript request/response filter scripts — auto-evaluated on every proxied request; matching entries highlighted in HTTP history
- **Context Menus**: Full context menus on all tools (Proxy, Repeater, Intruder, Scanner) — "Extensions >" submenu, "Open in DOM-Editor", "Open in Browser", Send to Repeater/Intruder/Scanner, Engagement Tools (Discover Content, Generate PoC, Search), Copy As (cURL, fetch, Python), scope management, highlight/annotation

The CLI (`pry`) and GUI (`pry-gui`) are independent binaries — build either or both.

## Working with requests and responses

Every place that shows a message (Proxy history, Intercept, Repeater, Intruder results, Site map, Scanner, Logger) uses the same viewer, so a tab behaves the same wherever you meet it. Tabs that only make sense for some messages appear only for those.

| Tab | Shows | Editable |
|---|---|---|
| Pretty | Headers plus an indented body (JSON when editable; also HTML, XML and forms when read-only) | Where the message is |
| Raw | The message as text, with HTTP highlighting and search | Where the message is |
| Hex | Offset / hex / text grid of the real bytes. Click a byte and type; Tab switches between the hex and text columns; Insert adds a byte, Delete removes one | Where the message is, as long as the result is valid UTF-8 |
| Headers | Name / value table that keeps order and duplicates | Yes |
| Params (request) | Query, cookie and form parameters | Yes |
| Cookies (response) | `Set-Cookie` attributes, one row per cookie | No |
| Render (response) | HTML in a sandboxed frame: no scripts, no network | No |
| JWT | Any token in the message: decoded header and claims, expiry, re-sign with an HMAC secret or `alg: none` | Yes |
| GraphQL (request) | Query and variables side by side | Yes |
| Events (response) | `text/event-stream` bodies, one row per event | No |
| Protobuf | gRPC and protobuf bodies decoded without a schema (field numbers and inferred types) | No |

**Repeater** sends byte-exact by default ("Raw/exact"): header order, casing, duplicates and a hand-set `Content-Length` go out as written, and the body is not touched. Tick **HTTP/2** as well and Pry writes the HTTP/2 frames itself, with the header list in editor order; **Unmodified HTTP/2 headers** stops it tidying the list (lower-casing names, dropping `Connection` and `Transfer-Encoding`), and a line such as `:path: /x` then sets a pseudo-header directly. That is the mode for HTTP/2 downgrade tests. **Import** loads requests from a HAR file, a Postman collection or an OpenAPI / Swagger JSON document; HTTP history exports HAR and CSV.

**Intercept rules** (Proxy → Options) decide which requests are held. Each rule matches on method, host, path, content type and file extension; host and path can be regular expressions. A rule either holds matching requests or is a "Never hold" rule, which always wins — "Skip static files" adds one for images, scripts, styles and fonts.

**WebSockets.** Proxy → WebSockets History lists frames as they pass, and "Intercept frames" holds each text or binary frame so it can be edited, forwarded or dropped. Proxy → WebSocket Repeater opens its own connection to an endpoint (with whatever upgrade headers you give it) so frames can be written, re-sent and inspected by hand; "Send to WebSocket Repeater" on a history frame carries its URL and payload over. Pry does not negotiate `permessage-deflate` when relaying, so frames stay readable.

**Authorization tester** (sidebar → Authz) replays requests chosen from history with a second session's headers, and optionally with no credentials, and compares each answer with the original: *bypass* when the other session gets the same content, *enforced* when it is refused, *public* when even the anonymous request succeeds.

**User scripts** — Bambdas and Intruder payload generators — run in a separate worker thread with no access to the app, the Go backend or the network, and are stopped if they do not return (a Bambda that hangs is switched off).

**History retention** (Proxy → Options, or Settings): keep only the newest N requests on disk. Highlighted and commented requests are always kept.

## Bounty agent

The **Bounty** tool runs an autonomous hunt against a target you define and are
authorised to test. It is available in the GUI and as `pry bounty` on the CLI.

A hunt moves through fixed phases: recon (crawl, optional subdomain and
JavaScript endpoint discovery) → AI hypothesis and exploration → active scan
(plus Nuclei when installed) → cross-user authorisation comparison when the
target has two or more auth profiles → deterministic validation → attack-chain
composition → an independent AI critique → PoC and report generation.

Controls that keep it accountable:

- **Scope.** Every request the agent or its models send is checked against the
  target's scope. A target with no in-scope patterns is limited to the hosts of
  its seed URLs and their subdomains; out-of-scope patterns always apply.
- **Plan approval.** With *Approve plan before testing* on, the hunt stops after
  recon, shows the endpoints it intends to test, and waits for Approve or Reject.
- **Request budget.** *Request budget* caps discovery traffic (model tool
  requests, cross-user comparison requests, scanned endpoints). Confirming
  findings that were already made is not capped, so a hunt that runs out of
  budget still reports what it found.
- **Request ledger.** Each hunt writes what it sent to
  `~/.pry/hunts/<target>-<time>.jsonl`; totals appear with the results.
- **Stop and resume.** Stop cancels the request in flight and saves a
  checkpoint; starting the same target again within 24 hours resumes the scan
  where it stopped.
- **Validation first.** Only findings confirmed by a deterministic validator are
  reported unless validation is switched off, and reports below the minimum
  severity are not written or submitted.

```bash
pry bounty target add https://app.example.com --name example
pry bounty target list
pry bounty hunt <target-id>
pry bounty resume <target-id>
pry bounty models show
```

## Keyboard shortcuts

| Keys | Action | Where |
|---|---|---|
| `Ctrl+K` | Command palette | Everywhere |
| `Ctrl+Shift+P` / `T` / `R` / `I` / `S` / `L` / `B` / `A` | Go to Proxy / Target / Repeater / Intruder / Scanner / Logger / Bounty / AI | Everywhere |
| `Ctrl+Enter` | Send request | Repeater |
| `Ctrl+Shift+F` | Forward intercepted message | Proxy → Intercept |
| `Ctrl+Shift+D` | Drop intercepted message | Proxy → Intercept |
| `Ctrl+R` | Send selected request to Repeater | Proxy → HTTP history |
| `Ctrl+I` | Send selected request to Intruder | Proxy → HTTP history |

`Ctrl+F` searches inside any request or response editor. On macOS, Command works in place of Ctrl.

## Command Reference

### Proxy

```bash
pry proxy -p 8080                      # Start intercepting proxy on port 8080
pry proxy --mitm                       # Enable TLS MITM interception
pry proxy --passive-scan               # Auto-scan proxied responses for vulns
pry proxy --auto-fuzz                  # Auto-fuzz POST/PUT/PATCH parameters
pry proxy --passive-scan --auto-fuzz   # Both modes combined
pry intercept -p 8080                  # Proxy with request interception enabled
```

### Repeater

```bash
pry repeat -u https://example.com      # Send GET request
pry repeat -u URL -m POST -b '{"key":"val"}' -H "Content-Type: application/json"
```

### Encoder / Decoder / Hasher

```bash
pry encode --encoding base64 -i "hello world"      # Encode data
pry decode --encoding base64 -i "aGVsbG8gd29ybGQ=" # Decode data
pry hash --algorithm sha256 -i "hello world"       # Hash data
pry smart-decode -i "aGVsbG8gd29ybGQ="             # Auto-detect encoding layers
```

Supported encodings (16): `base64`, `base64url`, `url`, `url_all`, `html`, `html_decimal`, `html_hex`, `hex`, `ascii_hex`, `unicode`, `octal`, `binary`, `decimal`, `gzip`, `deflate`, `morse`.

Supported hash algorithms: `md5`, `sha1`, `sha256`, `sha384`, `sha512`.

### Security Analysis

```bash
pry analyze -u https://example.com     # Passive security analysis
```

Detects: security headers, technologies, cookies, CORS configuration, sensitive data exposure.

### Request Comparison

```bash
pry compare --item1 "response1" --item2 "response2"   # Line-by-line diff
```

### Scanning

```bash
pry scan https://example.com                      # Vulnerability scan (normal profile, 49 checks)
pry scan https://example.com --profile deep       # Deep scan (all 111 checks)
pry scan https://example.com --profile quick      # Quick scan (16 checks)
pry scan https://example.com --profile api        # API-focused scan (35 checks)
pry scan profiles                                 # List available scan profiles
```

### Intruder (Fuzzer)

```bash
pry intruder --url "https://example.com/login?user=§admin§" --payload admin --payload root --type sniper
pry intruder --url "https://example.com/api?id=§1§" -P 1 -P 2 -P 3 --type battering-ram --output json
pry intruder --url URL --method POST --body '{"user":"§test§"}' -P admin -P root --threads 20
```

Attack types: `sniper` (one position at a time), `battering-ram` (same payload in all positions), `pitchfork` (lockstep iteration), `cluster-bomb` (cartesian product).

Output formats: `table` (default), `json`, `csv`.

### Crawler / Spider

```bash
pry crawl --url https://example.com               # Crawl with default settings
pry crawl --url https://example.com --depth 5     # Set max crawl depth
pry crawl --url https://example.com --scope strict # Strict same-origin scope
```

### Session Macros

```bash
pry macro list                                    # List saved macros (~/.pry/macros)
pry macro record --name login-flow --host example.com  # Record a macro from proxy history
pry macro run --file login-flow.json              # Execute a saved macro
pry macro create --name login-flow --output login-flow.json  # Scaffold a macro template
```

### Issue Tracker

```bash
pry tracker list                                  # List all tracked issues
pry tracker add --check-name "XSS in /search" --severity high --url "https://x/search?q=1"  # Add an issue
pry tracker update --id ISS-... --status confirmed  # Update issue status
pry tracker export --format sarif -o issues.sarif # Export issues (json, csv, sarif)
```

### Report Generation

```bash
pry report generate --format html                 # Generate HTML report
pry report generate --format json                 # Generate JSON report
pry report generate --format csv                  # Generate CSV report
```

### History

```bash
pry history                             # List recent proxy history
pry history -q example.com             # Search by URL/host/path
pry history -m POST --min-status 400   # Filter by method and status
pry history -b "password"               # Search in response body content
pry history -f json                    # Output as JSON
pry history count                      # Show total entry count
pry history clear                      # Clear all history
```

History is stored in SQLite at `~/.pry/history.db`.

### Burp Suite Integration

```bash
pry burp-import -f findings.xml        # Import Burp/ZAP/SARIF findings
pry burp-export --input findings.json --format sarif -o output.sarif  # Export findings as SARIF
```

### DOM Manipulation

```bash
pry dom-inject -f rules.json           # Apply DOM manipulation rules
```

### OOB Testing (Interactsh)

```bash
pry interactsh                         # Generate OOB payloads
pry interactsh --poll                  # Generate payloads and continuously poll for interactions
pry interactsh --poll --interval 10    # Poll every 10 seconds
```

### CA Certificate Management

```bash
pry cert export                        # Print MITM CA cert in PEM format
pry cert export > pry-ca.pem           # Save CA cert to file
pry cert import --file upstream-ca.pem  # Import trusted upstream CA
```

### REST API

```bash
pry serve                          # 127.0.0.1:9305; prints a bearer token
PRY_API_TOKEN=... pry serve        # choose the token yourself
pry serve --cors-origin http://localhost:3000   # let one web app call it from a browser
curl -H "Authorization: Bearer $PRY_API_TOKEN" http://127.0.0.1:9305/api/status
```

Every request needs the token, and only origins given with `--cors-origin` get CORS headers, so a web page open in your browser cannot drive the API. `pry serve --help` lists the endpoints.

### MCP Server

```bash
pry mcp                                # Start MCP stdio server
```

The MCP server exposes pry tools via the Model Context Protocol (JSON-RPC over stdio) for AI agent integration. Available tools:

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
- `crawler-start` — Crawl/spider a target to discover endpoints, forms, and links
- `sequencer-analyze` — Token randomness analysis (entropy, FIPS 140-2, Monte Carlo, compression)
- `tracker-list` / `tracker-add` / `tracker-import` / `tracker-export` — Manage tracked issues (list, add one, import scanner findings, export JSON/CSV/SARIF)
- `report-generate` — Generate a vulnerability report (html, json, csv) from tracked issues
- `history-search` — Search proxy history (FTS) or list recent entries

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
make verify-evidence   # Regenerate per-feature end-to-end evidence into ./evidence/
```

900+ tests across 27 packages. `make verify-evidence` runs the live-behavior suites
(session-handling re-auth, custom-DNS resolution, cookie jar, intercept filters,
file logging, Monte Carlo, scanner, encodings, tracker/macro) and writes their
verbose output to `./evidence/`, failing if any suite fails.

For the desktop GUI (visual rendering and live-browser wiring that automation can't
cover), follow the manual checklist in [`GUI_SMOKE.md`](GUI_SMOKE.md).

## Security Warning

This tool is designed exclusively for **authorized security testing and penetration testing engagements**. Unauthorized use against systems you do not own or have explicit written permission to test is illegal and unethical.

Always:
- Obtain written authorization before any engagement
- Follow your organization's rules of engagement
- Handle intercepted traffic and credentials responsibly
- Report findings through proper channels

## License

GNU Affero General Public License v3 (AGPL-3.0)
