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

### Arch Linux package (PKGBUILD)

`packaging/arch/PKGBUILD` builds a pacman package with `pry-gui` and `pry` in `/usr/bin`, the desktop entry and the icon, so the app shows up in your menu and is removed cleanly with `pacman -R pry`.

```bash
cd packaging/arch
makepkg -si                     # the tagged GitHub release
makepkg -si -p PKGBUILD.local   # or: this checkout, including uncommitted changes
```

It needs `base-devel`; `makepkg -s` installs the rest (`go`, `nodejs`, `npm`, `gtk3`, `webkit2gtk-4.1`). Optional tools are listed as optional dependencies (`chromium` for the proxied browser and headless crawler, `nuclei`, `subfinder`, `sqlmap`, `docker`). Add `--nocheck` to skip the test suite. After a new tag, run `updpkgsums` (from `pacman-contrib`) to refresh the checksum.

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
- **Proxy Options & Settings**: Upstream proxy (HTTP/SOCKS5), TLS-verify, follow-redirects, connection limits/timeouts, **intercept filter rules** (scope which requests are held by method/host/path/content-type and response status/content-type), **custom DNS resolver** (`dns_mode`/`custom_dns`), a Burp-style **shared cookie jar** (off by default, because it adds cookies to every proxied request), and **file traffic logging** (JSON/plain, with size-capped rotation) — all driven from Settings
- **Settings**: Every control is wired to live behavior — display (font size, timestamps, auto-scroll), per-tool defaults (crawler, intruder), sessions, logging, DOM, tracker, report, extensions; changes apply without restart
- **Extensions Drawer**: Always-visible dropdown in the top bar — toggle extensions on/off, switch profiles, view live output logs without leaving any tool; optional startup auto-update against the marketplace (HTTPS only, SHA-256 verified — see [Extensions](#extensions))
- **Intruder**: Visual payload configuration for Sniper, Battering-Ram, Pitchfork, and Cluster-Bomb attacks
- **Repeater**: Tabbed interface for request manipulation and replay
- **Decoder**: Multi-layer smart decoding (Base64, URL, Hex, HTML, JWT, etc.)
- **Scanner**: Active/passive vulnerability scanner (126 checks across 29 categories + GraphQL introspection + OOB/blind + timing-based), 5 scan profiles (Quick/Normal/Deep/API/Passive) with inline descriptions; BChecks and JS extensions run automatically during scans; per-scan configuration (user-agent, custom headers, rate limit, TLS verification, concurrency, timeout) fully applied to every scan; findings limit user-configurable in Settings (default 50,000). The CLI pre-flights target reachability so an unreachable host errors clearly instead of reporting a false "clean"
- **Comparer**: Side-by-side request/response diffing
- **Sequencer**: Token randomness analysis (FIPS 140-2 monobit, poker (chi-squared), runs and long-runs tests, per-position Shannon entropy, Monte Carlo, predictable-pattern detection)
- **Crawler/Spider**: Scope-aware web crawler with form extraction, crawl graph, and robots.txt support
- **Session Macros**: Record/replay session handling with variable extraction and cookie jar
- **Session Handling Rules**: Scope-matched rules that auto-run a macro to refresh authentication for matching proxy requests (with optional re-auth + retry on 401/403), configured in Settings → Sessions
- **Issue Tracker**: SQLite-backed issue management with status workflow and false positive marking
- **Report Generator**: HTML, JSON, and CSV report generation with executive summary
- **DOM Editor**: Inspect and edit a live page, and apply DOM manipulation rules to it; the page and every asset it loads go through the proxy (see [DOM Editor](#dom-editor)). "Open in DOM-Editor" is on every context menu
- **BChecks**: Import and run Burp-compatible YAML scan checks — auto-run passively on all proxied traffic when passive scan is enabled
- **Bambdas**: JavaScript request/response filter scripts — auto-evaluated on every proxied request; matching entries highlighted in HTTP history
- **Data Flow**: Connects pry to companion services you run yourself — Sidekick (finding knowledge base), Athena (technique wiki), Marshald (agent registry), SysReptor (reporting), Burrow (tunnels), Wraith (model probes) and Scry. Shows which are reachable, stores their URLs in `~/.pry/toolchain.json`, and its Auto-Sync switches push scanner findings to Sidekick and SysReptor, register pry with Marshald on startup, and have the AI investigate high and critical findings. Everything is off until you set it up
- **Context Menus**: One shared request menu across Proxy history, Intercept, Repeater, Intruder, Logger, Site map, Scanner, Crawler and Tracker — Copy URL / Copy As (cURL, fetch, Python, PowerShell, sqlmap, raw), Send to Repeater / Intruder / Turbo Intruder / Comparer / Decoder / Sequencer / AI, Active and Passive scan, Extensions submenu, Open in default browser or the proxied Chromium, DOM Editor / DOM Invader, Convert Selection, Engagement Tools (Analyze Target, Search History For, Find References, Discover Content, Schedule Active Scan, CSRF PoC), scope, highlight and comments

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
  reported; the hunt log says why each other finding was not confirmed. *Report
  unconfirmed findings* (`--report-unconfirmed`) reports them too, marked as not
  validated. Reports below the minimum severity are not written or submitted.

```bash
pry bounty target add https://app.example.com --name example
pry bounty target list
pry bounty hunt <target-id>
pry bounty hunt <target-id> --report-unconfirmed   # also report findings no validator confirmed
pry bounty resume <target-id>
pry bounty models show
pry bounty models resolve        # which model each role will use right now
pry bounty models list ollama    # a provider's chat models, best first
```

## AI tool

The **AI** tab is a chat with the model you pick (any configured provider, or *auto*). It can work from what Pry has captured:

- **Context.** The buttons under the input attach scanner findings, recent proxy traffic or tracker issues to the next message; **Send to AI** on any request's context menu opens the chat with that request and its response.
- **Investigate.** Investigating a scanner finding hands the model tools — send a request, run a scan against a URL, read history — and lets it work the finding through to a verdict, streaming each step into the chat. **Stop** ends it; the requests and scans it runs are limited to the target scope you set (Target → Scope); anything outside it is refused.
- **Conversations** are kept between sessions; **Traces** (toggle in the AI configuration) records each model call so you can see what was sent and returned.
- **MCP.** The MCP switch in the tab's header serves Pry's tools to MCP clients on `127.0.0.1:9876` (see [MCP Server](#mcp-server)); `pry mcp` does the same over stdio.

Models and providers are set up under **Settings → AI**, described next.

## AI models

Pry does not ship a list of model names. Every provider is asked which models
it serves — Anthropic, OpenAI and Gemini through their model-list APIs, and
local servers (Ollama, llama.cpp, LM Studio, vLLM, Jan, text-generation-webui,
KoboldCpp or any other OpenAI-compatible server) through theirs — and a model
set to **auto** uses the best of them for the job: the strongest model for
planning, a code-tuned one for payloads, a fast one for yes/no validation, and
a different model family for the independent critique. New releases are used
as soon as the provider lists them, and locally pulled models as soon as they
are loaded. A model you name yourself is used while the provider still offers
it; if it is withdrawn or not pulled, the best available model is used instead.

- **Settings → AI** holds the providers. The radar button finds local servers on
  their default ports and adds them; **+** adds any OpenAI-compatible server
  (templates for LM Studio, vLLM, OpenRouter, Groq, Mistral, DeepSeek, xAI and
  others fill in the base URL). **Test** shows what auto currently picks.
- **AI tab** and **Bounty → Hunt** model pickers list the provider's live chat
  models (embedding, speech and image models are left out) with *Auto* first.
- **Bounty → Models** assigns a provider and model per role; *Check Models*
  shows the concrete model each role will use, and *Provider Endpoints* adds
  extra servers (for example a second llama.cpp box) for individual roles.

## Extensions

Pry runs JavaScript extensions modelled on well-known Burp Suite extensions (Autorize, Param Miner, JWT Editor, SAML Raider, Turbo Intruder and others). Forty-four ship inside the app and appear under **Extensions**, where each can be switched on or off; the sources, the catalog and the authoring guide live in [pry-extensions](https://github.com/loudmumble/pry-extensions).

**Installing from the marketplace.** The marketplace reads the built-in catalog unless **Settings → Extensions → Marketplace URL** (or `PRY_EXTENSIONS_URL`) points at another one. Before anything is written to disk Pry checks each entry:

- the catalog and every download must use `https://` (plain `http://` only to `localhost`/loopback, for testing a catalog locally);
- the extension `id` becomes the file name, so it must be letters, digits, `_`, `.` or `-` — an id such as `../../.bashrc` is refused;
- when the entry has a `sha256`, the download must match it or nothing is installed. Every entry in the official catalog has one; give your own catalogs one too.

Bundled extensions are installed from the copy inside the app, with no download.

**What an extension can do.** An extension has Pry's reach, so load only scripts you have read or trust. It sees every proxied request and response (cookies and tokens included) and can rewrite them in flight; it can read proxy history, the site map and scan issues; and `helpers.makeHttpRequest` routes through the running proxy so extension requests appear in HTTP history (with an internal loop guard so extension modifiers never recurse on their own traffic). It has no access to files, processes or sockets.

**Proxy Fidelity, Insertion-Point Scanning & Passive Discovery.** Pry supports invisible proxy mode (SNI + relative-URI routing without CONNECT), in-app hostname-to-IP overrides, per-host mTLS client certificates (with deterministic most-specific wildcard matching), insertion-point-aware raw request scanning (`ScanRawRequest` across query, path, form, JSON, cookie, and header inputs), 1-click live PoC re-verification (`VerifyFinding`), soft-404 route deduplication, and zero-noise passive JS/JSON/form/HTML parameter discovery.

**Time limit.** Request/response modifiers and proxy listeners run inline with your traffic, so those calls, and loading an extension, are interrupted after 5 seconds. A context-menu action you start yourself (a race test, an ID sweep, a bypass list) gets 2 minutes. The error is shown in the extension's output and traffic carries on.

Extension state (enabled extensions, profiles and per-extension settings) is kept in `~/.pry`, which Pry keeps readable only by you.

## DOM Editor

The DOM Editor (**DOM Editor** in the tool sidebar, or **Open in DOM-Editor** from any request) loads a page so you can inspect elements, edit HTML, text, attributes and styles, run JavaScript in the page, use the one-click helpers (reveal hidden and password fields, enable disabled inputs, strip validation and `maxlength`, extract URLs) and apply your DOM rules (**Rules** toggle).

**Everything goes through the proxy.** The proxy must be running; the editor never fetches directly. The page request and every request the page makes — stylesheets, scripts, images, fonts, media, frames, and the `fetch`, `XMLHttpRequest`, `EventSource` and `sendBeacon` calls its scripts make — are sent through Pry's proxy, so they appear in HTTP history, can be intercepted, and pass through match/replace rules and the passive scanner like any other traffic. It works like this:

1. The page is fetched through the proxy; the DOM rules are applied if **Rules** is on.
2. Asset URLs in the markup (`src`, `srcset`, `poster`, `<link href>`, `<object data>`, inline `style` and `<style>` `url(...)`) are rewritten to an internal route of the app (`/__pry/dom/<session>/fetch`), which requests them through the proxy. Stylesheets fetched that way have their own `url(...)` and `@import` references rewritten too.
3. A script installed ahead of the page's own rewrites the URLs the page builds at run time (`fetch`, `XMLHttpRequest.open`, `EventSource`, `sendBeacon`, `src`/`href` setters, `setAttribute`, and markup inserted later).
4. The frame's Content-Security-Policy allows network loads only from that route (plus `data:` and `blob:`), so anything steps 2 and 3 miss is blocked rather than fetched around the proxy.

Links and form submissions are handed back to the editor, which loads the next page the same way; **Back** and **Forward** move through the pages you loaded.

The page is rendered in a sandboxed frame with an opaque origin: it cannot reach the application or its data, and the inspector talks to the editor only by `postMessage`. For the same reason the route refuses to fetch `localhost`, private and link-local addresses for a page that is not itself on one, so a hostile page cannot use the editor to read services on your machine or network.

**Limits.** Cookies are not sent (the frame has none of its own) and the page's `Set-Cookie`, CSP and framing headers are dropped. WebSockets are blocked. File inputs are not sent with form submissions. Popups are blocked. A script that navigates the frame by assigning `location` loads outside the proxy; the editor notices, puts the proxied page back and says so in its console. For logged-in, WebSocket-heavy or script-navigated flows use the **Browser** tool, which opens Chromium with all of its traffic going through the proxy.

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
pry proxy --mitm --scope ".*example\\.com"  # Capture only matching hosts; the rest pass through
pry proxy --mitm --verify-upstream     # Refuse upstream servers whose certificate does not verify
pry intercept -p 8080                  # Print each intercepted request (--drop to block, -s to scope)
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
pry hmac -i "message" --key secret --algorithm hmac-sha256  # HMAC (hmac-sha1, hmac-sha256, hmac-sha512)
pry jwt-decode -i "eyJhbGciOi..."                   # Decode a JWT's header, payload and signature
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
pry scan https://example.com                      # Full vulnerability scan (all 126 checks)
pry scan https://example.com --profile normal     # Normal scan (49 checks)
pry scan https://example.com --profile deep       # Deep scan (all 126 checks)
pry scan https://example.com --profile quick      # Quick scan (16 checks)
pry scan https://example.com --profile api        # API-focused scan (35 checks)
pry scan https://example.com --profile passive    # Passive response-only scan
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
pry crawl --url https://example.com                          # Crawl with default settings
pry crawl --url https://example.com --depth 5                # Set max crawl depth
pry crawl --url https://example.com --scope "example\\.com"  # Regex scope filter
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
pry tracker export --include-fp                   # Include issues marked false positive
```

Reports and exports leave out issues marked false positive unless asked for them.

### Report Generation

```bash
pry report generate --format html -o report.html  # Generate HTML report
pry report generate --format json -o report.json  # Generate JSON report
pry report generate --format csv  -o report.csv   # Generate CSV report
pry report generate --format pdf  -o report.pdf   # Generate PDF report (requires wkhtmltopdf)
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

### Sequencer

```bash
pry sequencer capture --url https://example.com/login --location cookie:session_id --count 100
pry sequencer capture --url URL --location 'body-regex:csrf_token" value="([^"]+)"' --count 50
pry sequencer analyze --tokens-file tokens.txt     # Or pipe tokens in, one per line
```

The score (0–100) is capped when tokens are identical, follow a predictable pattern, repeat, or carry under 64 bits of entropy, so a counter never rates as random. Tokens of different lengths are left-padded with `0` so their characters line up.

### Recon

```bash
pry recon example.com                             # Probe the host and fingerprint its technologies
pry recon example.com --subdomains --json         # Enumerate subdomains too (needs subfinder on PATH)
```

### Engagement Notebook

```bash
pry notebook add --title "Login bypass" --content "Steps..." --tags auth --finding-ref ISS-...
pry notebook list
pry notebook search bypass
pry notebook view <id>
pry notebook export --json > notes.json            # Markdown by default
```

### Project Files

```bash
pry project create --name "Pentest Q1" --path q1.pry
pry project info --path q1.pry
pry project export-history --path q1.pry -o history.json
```

### Automation and CI

```bash
pry automation validate plan.yaml                 # Check a plan without running it
pry automation run plan.yaml --json               # Run its crawl, scan and report jobs in order
pry ci https://example.com --fail-on medium       # Crawl, scan, write SARIF; exit non-zero at medium+
pry ci https://example.com --baseline previous.sarif  # Report only findings that are new
```

`pry automation --help` shows a plan. Job types are `crawl`, `scan` and `report`; unknown jobs, keys and scan profiles are rejected before anything runs.

### Burp Suite Integration

```bash
pry burp-import -f findings.xml        # Import Burp/ZAP/SARIF findings
pry burp-export --input findings.json --format sarif -o output.sarif  # Export findings as SARIF
pry burp-export --input findings.json --format burp-xml -o issues.xml  # Export as Burp issues XML
```

### DOM Manipulation

```bash
pry dom-inject -f page.html --payload '<script>alert(1)</script>'  # Inject payload into HTML file
pry dom-inject -f page.html --type replace_element --selector '#login' --payload '<b>x</b>'  # Replace an element
pry dom-inject -f page.html --type modify_form --payload https://collector.test/  # Point every form elsewhere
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
pry cert import --file upstream-ca.pem  # Trust an upstream CA (used with pry proxy --verify-upstream)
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

The MCP server exposes pry tools via the Model Context Protocol (JSON-RPC over stdio) for AI agent integration. The desktop app can also serve MCP over TCP on `127.0.0.1:9876` (AI tab → MCP toggle); that listener drops any connection whose first line is not JSON-RPC, so a web page cannot drive it with a cross-protocol POST. Available tools:

- `repeat` — Send HTTP requests with custom method, headers, body, timeout
- `encode` / `decode` — Encode/decode data (base64, URL, hex, HTML, gzip, etc.)
- `hash` — Hash data (MD5, SHA1, SHA256, SHA384, SHA512)
- `smart-decode` — Auto-detect and decode nested encoding layers
- `compare` — Line-by-line or byte-level diff of two strings
- `analyze` — Passive security analysis (headers, technologies, cookies, CORS)
- `scope-add` / `scope-check` — Set and query the session's scope; once set, `repeat`, `intruder`, `scan` and `crawler-start` refuse out-of-scope targets
- `match-replace-add` / `match-replace-list` / `match-replace-remove` / `match-replace-toggle` / `match-replace-test` — Match/replace rules for request/response modification
- `intruder` — Run intruder/fuzzer attacks with sniper, battering-ram, pitchfork, and cluster-bomb modes
- `scan` — Active vulnerability scanner (XSS, SQLi, traversal, command injection, CORS, SSTI, CRLF, redirects, info disclosure); pick checks or a scan profile
- `crawler-start` — Crawl/spider a target to discover endpoints, forms, and links
- `sequencer-analyze` — Token randomness analysis (entropy, FIPS 140-2, Monte Carlo, compression)
- `tracker-list` / `tracker-add` / `tracker-import` / `tracker-export` — Manage tracked issues (list, add one, import scanner findings, export JSON/CSV/SARIF)
- `report-generate` — Generate a vulnerability report (html, json, csv) from tracked issues
- `history-search` — Search proxy history (FTS) or list recent entries

## Match/Replace Rules

Match/replace rules rewrite proxied requests and responses in transit (Proxy → Options or Settings → Match and Replace; `match-replace-*` over MCP). Rules are kept in `~/.pry/match_replace.json` and come back on the next start.

| Target | What it does |
|--------|--------------|
| `request_header` / `response_header` | Replace text in header values — every header, or one named header |
| `request_header_add` / `response_header_add` | Add the header written in *Replace* (`Name: value`) |
| `request_header_remove` / `response_header_remove` | Remove every header whose name matches *Match* |
| `request_first_line` | Replace text in `METHOD URL` — change the method and path in one rule |
| `request_url` | Replace text in the request URL |
| `request_body` / `response_body` | Replace text in the body |

Matching is literal or a regular expression (`$1` in the replacement refers to a capture group). **Only in scope** limits a rule to requests in the target scope. Use the `match-replace-test` MCP tool to try a pattern before creating a rule.

## Scope Filtering

Scope filters control which URLs pry works on. Add include patterns (whitelist) and exclude patterns (blacklist) using regex. Over MCP the scope lasts for the session, and the active tools refuse targets outside it:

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

## Security Warning

This tool is designed exclusively for **authorized security testing and penetration testing engagements**. Unauthorized use against systems you do not own or have explicit written permission to test is illegal and unethical.

Always:
- Obtain written authorization before any engagement
- Follow your organization's rules of engagement
- Handle intercepted traffic and credentials responsibly
- Report findings through proper channels

## License

GNU Affero General Public License v3 (AGPL-3.0)
