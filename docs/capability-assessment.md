# Pry Capability Assessment

**Date**: 2026-04-10
**Assessor**: Claude Opus 4.6
**Scale**: 1 (completely unhelpful) to 10 (AI is basically running the ship)

## Test Infrastructure

| Metric | Value |
|--------|-------|
| Go source files | 201 (internal + cmd + pkg) |
| Go lines of code | 61,584 |
| Extension JS files | 43 |
| Extension JS LOC | 21,001 |
| TypeScript/React files | 91 |
| GUI app.go Wails bindings | 5,135 lines |
| Internal packages | 29 |
| CLI commands | 33 top-level + 7 bounty sub |
| Unit tests | 911 CLI + 10 GUI = 921 |
| Test failures | 0 |
| Race conditions | 0 |
| go vet issues | 0 |
| TypeScript errors | 0 |

---

## Capability Ratings

### 1. PROXY ENGINE — Rating: 9/10

**What works:**
- Full HTTP/HTTPS MITM with on-the-fly ECDSA cert generation
- HTTP/1.1, HTTP/2 (ALPN), WebSocket frame interception
- Upstream proxy (HTTP CONNECT + SOCKS5 with auth)
- TLS pass-through rules
- Request/response interception with editor
- Match/replace engine
- Scope enforcement (include/exclude regex)
- Brotli + Zstandard decompression
- SQLite history with FTS5 search
- Response modifications (unhide fields, remove JS, etc.)
- Extension request/response modifier pipeline
- Graceful shutdown with 30s drain

**What's missing for 10/10:**
- HTTP/3 QUIC support
- Websocket binary frame editing UI

### 2. SCANNER — Rating: 8/10

**What works:**
- 128 vulnerability checks across 20+ categories
- 5 scan profiles (quick/normal/deep/api/passive)
- Authenticated scanning
- Scan queue with pause/resume/stop
- OOB blind detection via Interactsh
- External tool bridges (sqlmap, ghauri, commix, trufflehog, arjun, nuclei)
- Cloud scanner (12 checks: AWS IMDS, Azure, GCP, K8s, Docker, Firebase)
- GraphQL schema-aware fuzzing
- BOLA/AuthZ/BFLA testing
- H2.CL/H2.TE request smuggling

**What's missing for 10/10:**
- DOM XSS with headless browser in scanner (stub exists, headless is in validator)
- Authenticated scan with auto-session renewal
- Collaborative scanning (multi-instance coordination)

### 3. EXTENSIONS — Rating: 8/10

**What works:**
- 43 extensions, all load without errors
- 155 context menu actions, all invocable (verified by test)
- 28 extensions with passive scanner checks
- 14 extensions with proxy listeners
- goja JS runtime with json field name mapping
- Full API: makeHttpRequest, base64, URL encode, Interactsh OOB, config storage
- Request + response modifier pipelines
- Collaborator Everywhere v4 with real OOB injection (headers, JSON, XML, cookies)
- 7 preset profiles covering all 43 extensions
- Marketplace + BCheck YAML runner

**Tier 1 (HIGH) extensions with Burp Pro parity:**
- JWT Editor v3: 7 attack types (alg:none, RS256→HS256, KID traversal, JKU/X5U, expired, claims, full scan)
- Autorize v3: 7 tests (auth bypass, IDOR, privesc, cookie security, session fixation, bulk IDOR, config)
- Param Miner v3: 100+ params, body mining, timing detection, cache-buster rotation
- Turbo Intruder v3: configurable threads, race templates, statistics
- SAML Raider v3: XSW1-8, comment injection, algorithm downgrade, NameID, time bypass
- Hackvertor v3: 15+ encoding formats, WAF bypass, encoding chains
- Request Smuggler v3: CR/LF, CL confusion, TE obfuscation, cache poisoning confirm, H2 desync
- Collaborator v4: header/JSON/XML/cookie/UA injection, deep OOB with 30s polling

**What's missing for 10/10:**
- Tier 3 extensions (22) have working handlers but fewer attack variants than Burp Pro
- No extension configuration UI (config storage API exists, extensions don't all use it yet)
- No interactive encoding workbench tab (Hackvertor is context-menu only)

### 4. BOUNTY PLATFORM — Rating: 7/10

**What works:**
- XBOW two-stage architecture (LLM exploration + deterministic validation)
- 9 validator types (SQLi timing, XSS headless, SSRF callback, RCE canary, LFI canary, AuthZ canary, IDOR canary, cache poison, open redirect)
- Carlini multi-agent critique (clean session reproduction)
- 8-step autonomous hunt loop (recon → hypothesis → explore → scan → validate → critique → report → submit)
- Target management with scope, auth profiles, Docker support
- 3 platform clients (HackerOne, Bugcrowd, Hackenproof)
- Config from file + env vars, human review by default
- Multi-model role assignments (orchestrator, coder, oracle, security, critique)
- Full CLI command tree (hunt, target, validate, platforms, config, models)
- Full GUI panel (Targets, Hunt, Validation, Platforms tabs)
- Phantom bridge for static analysis

**What's missing for 10/10:**
- Haven't run against live vulnerable apps (DVWA/Juice Shop) yet — Sprint 7
- AI agent hypothesis generation not wired to actual LLM calls in the hunt loop yet (the loop runs recon+scan but doesn't invoke the AI for creative hypothesis generation)
- Docker container auto-start for canary-based validation not tested end-to-end
- Report submission to real HackerOne/Bugcrowd API not tested with real credentials

### 5. AI INTEGRATION — Rating: 7/10

**What works:**
- Multi-provider registry (Ollama, Anthropic, OpenAI, Google)
- Native tool calling for Anthropic/OpenAI
- 13+ registered tools (send_request, try_payloads, scan_endpoint, spawn_subagent, etc.)
- 15-step autonomous investigation loop
- Real-time step streaming via callbacks
- AI triage, attack chains, remediation, WAF bypass, payload generation
- Role-specific model assignments for bounty agent
- Configurable per-role provider + model via file + env vars

**What's missing for 10/10:**
- Bounty agent's hypothesis phase doesn't call the AI yet (runs scanner directly)
- No fine-tuned security model (base models only)
- No agent memory/learning across hunts
- Critique agent is HTTP-only (no AI-driven critique yet)

### 6. WASM ANALYSIS — Rating: 5/10

**What works:**
- WASM binary format parser (sections, imports, exports, memory)
- String extraction with deduplication
- Security issue detection (dangerous imports, unbounded memory, sensitive strings)
- 6 tests passing

**What's missing for 10/10:**
- No WASM execution/fuzzing
- No headless browser WASM bridge testing
- No control flow graph analysis
- No disassembly

### 7. REPORTING — Rating: 8/10

**What works:**
- HTML, JSON, CSV, PDF output
- CVSS scores + risk grading (A-F)
- Compliance mapping (OWASP/CWE/PCI DSS)
- AI narrative generation
- SARIF v2.1.0 export
- Burp XML + ZAP import/export

**What's missing for 10/10:**
- Bounty reports don't auto-format for specific platforms yet
- No video PoC generation

### 8. GUI — Rating: 8/10

**What works:**
- Full Wails v2 desktop app with 217+ bound methods
- All tools accessible via sidebar (22 tool tabs including Bounty)
- Real-time streaming for proxy traffic, scanner findings, AI investigation, bounty hunts
- Extension context menus on right-click in proxy history
- Bounty panel: Targets (scope/auth/Docker), Hunt (streaming), Validation (canary), Platforms (API keys)
- Monaco editor for request/response viewing
- Dark theme Burp-like UI

**What's missing for 10/10:**
- No request/response diff viewer
- No extension configuration panel in GUI (API exists)
- Bounty model roles not configurable from GUI yet (CLI only)

### 9. CLI — Rating: 9/10

**What works:**
- 33 commands covering every feature
- Bounty command tree (7 subcommands)
- Shell completion (bash/zsh/fish)
- JSON output mode for scripting
- CI/CD integration with exit codes
- SARIF output for pipeline integration
- Config from file + env vars

**What's missing for 10/10:**
- No interactive TUI mode (just CLI)

### 10. TESTING & RELIABILITY — Rating: 9/10

**What works:**
- 921 tests, 0 failures
- Race detector clean (25 packages)
- go vet clean on both modules
- TypeScript clean
- Extension integrity test: 155/155 handlers verified invocable
- Live validator tests: open redirect confirmed, false SQLi rejected

**What's missing for 10/10:**
- No integration tests against live vulnerable apps
- No fuzz testing

---

## OVERALL CAPABILITY SCORE

| Category | Score | Weight | Weighted |
|----------|-------|--------|----------|
| Proxy Engine | 9/10 | 15% | 1.35 |
| Scanner | 8/10 | 15% | 1.20 |
| Extensions | 8/10 | 15% | 1.20 |
| Bounty Platform | 7/10 | 15% | 1.05 |
| AI Integration | 7/10 | 10% | 0.70 |
| WASM Analysis | 5/10 | 5% | 0.25 |
| Reporting | 8/10 | 5% | 0.40 |
| GUI | 8/10 | 10% | 0.80 |
| CLI | 9/10 | 5% | 0.45 |
| Testing/Reliability | 9/10 | 5% | 0.45 |
| **TOTAL** | | **100%** | **7.85/10** |

## VERDICT: 7.85/10

**Translation**: The AI/tooling is driving ~80% of the work autonomously. A human pentester using this tool has a significant force multiplier — the proxy, scanner, 43 extensions, and bounty platform handle the heavy lifting. The remaining 20% gap is:

1. **AI hypothesis generation not live** (7→9 when wired to actual LLM calls in hunt loop)
2. **No end-to-end testing against real targets** (7→9 when Sprint 7 validates against DVWA/Juice Shop)
3. **WASM analysis is basic** (5→7 with execution/fuzzing)
4. **Tier 3 extensions need more variants** (8→9 with full payload coverage)

**To reach 9/10**: Wire AI into the hunt loop's hypothesis phase, run Sprint 7 E2E tests, add a fine-tuned security model.

**To reach 10/10**: Full autonomous operation with zero human intervention, self-learning across hunts, and proven track record of real CVEs discovered.
