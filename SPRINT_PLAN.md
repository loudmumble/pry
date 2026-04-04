# Pry — Gap Remediation Sprint Plan

**Generated**: 2026-04-04
**Source**: Full codebase audit (130+ findings across all modules)
**Structure**: 9 sequential sprints, dependency-ordered so each builds on the last

---

## Sprint 1 — CRITICAL STABILITY
**Goal**: Eliminate all OOM/crash vectors. Nothing else matters if the process dies.
**Scope**: 12 items | Est: 1 week

### 1.1 Bounded body reads — proxy (P1)
Add `io.LimitReader(body, maxCaptureSize)` to all 6 `io.ReadAll` call sites in `proxy.go` (lines 1036, 1116, 1184, 1267, 1419, 1487). Default max: 10 MB configurable. Pass remainder through to client unbuffered.

### 1.2 Bounded body reads — intruder (P2)
Add `io.LimitReader` to 4 `io.ReadAll` sites in `intruder.go` (lines 1642, 1771, 1829, 1880). The GUI turbo engine already does this correctly (`io.LimitReader(resp.Body, 1<<20)` at `gui/internal/turbo/engine.go:387`) — match that pattern.

### 1.3 Bounded body reads — macro
Add `io.LimitReader` to `macro.go:260`. Same 10 MB default.

### 1.4 WebSocket frame size cap
`websocket.go:341` — reject frames with `length > 128MB` before allocating. Return error frame to peer.

### 1.5 In-memory history — metadata only
`proxy.go:1328-1351` — store only request metadata (method, URL, status, headers, size, timestamp) in the in-memory `p.history` slice. Full bodies stay in SQLite only; retrieve on demand via `GetHistoryEntry(id)`.

### 1.6 Leaf cert cache — LRU eviction
`mitm.go:27,188` — replace unbounded `sync.Map` with an LRU cache (e.g., `hashicorp/golang-lru` or hand-rolled). Cap at 10,000 entries.

### 1.7 Interactsh registration honesty
`interactsh.go:148-166` — if the HTTP POST to `/register` fails, set `registered=false` and return the error. Callers must check `Registered()` before generating payloads.

### 1.8 Project schema versioning
`project.go` — add a `schema_version` integer to a new `meta` table. On open, check version and run migrations. Start at version 1 (current schema). Add `PRAGMA integrity_check` on open with user-facing error.

### 1.9 SARIF export compliance
`burp.go:322-347` — add required `locations[]` with `physicalLocation.artifactLocation.uri` (the target URL), `$schema` field, and `toolComponent` info. Validate output against SARIF v2.1.0 schema.

### 1.10 Auto-fuzz concurrency limiter
`autofuzz.go:133-195`, `proxy.go:1399` — add a semaphore (buffered channel, cap 3) for concurrent auto-fuzz goroutines. Add `context.Context` propagation so `Stop()` cancels running fuzz jobs.

### 1.11 WebSocket relay timeout
`websocket.go:79` — replace `net.Dial("tcp", ...)` with `net.DialTimeout("tcp", ..., 30*time.Second)`. Add context propagation to both `Relay` and `RelayTLS`.

### 1.12 Discarded body-read errors
`proxy.go:1036,1116,1184,1267,1419,1487` — log `io.ReadAll` errors instead of discarding with `_, _`. On error, write a 502 to the client with a meaningful message.

**Exit criteria**: `go test ./...` passes. Manual test: proxy a 50 MB file download without OOM. Fuzz test: send oversized WebSocket frame, verify rejection.

---

## Sprint 2 — PROXY RELIABILITY
**Goal**: Fix all data races, connection handling bugs, and scope enforcement gaps.
**Scope**: 14 items | Est: 1 week

### 2.1 handleMITM — continue, not return
`proxy.go:1101-1105` — on `http.NewRequest` error, log the error, save to history, and `continue` to the next request in the MITM loop instead of `return`ing (which kills the entire TLS session).

### 2.2 Scope enforcement for HTTP
`proxy.go:1178+` — add the same scope check that `handleMITM` has (line 944-947). Out-of-scope HTTP requests should be forwarded but not logged/analyzed, matching HTTPS behavior.

### 2.3 blindTunnel goroutine leak
`proxy.go:1152-1176`, `proxy.go:864-876` — wait for both `io.Copy` goroutines to finish (use `sync.WaitGroup` or two channels). Use `CloseWrite` to signal direction completion.

### 2.4 WebSocket upstream proxy bypass
`websocket.go:79` — when an upstream proxy is configured, dial through it (HTTP CONNECT for TLS targets, direct for plain). Use the proxy's transport dialer.

### 2.5 ComparerStore mutex
`comparer.go:62-89` — add `sync.RWMutex`. `GetItems`/`GetItem` take `RLock`; `AddItem`/`Clear` take `Lock`.

### 2.6 Interceptor.enabled data race
`intercept_editor.go:16,127-129` — change `enabled bool` to `atomic.Bool`. Use `Store`/`Load` instead of direct field access.

### 2.7 WebSocket frameCount double-increment
`websocket.go:200,251` — remove the `atomic.AddInt64` in `logFrame` (line 251). Only increment in `relayFrames` (line 200).

### 2.8 Cookie parsing — use stdlib
`analysis.go:148` — replace `strings.Split(setCookie, ",")` with `http.Response.Cookies()` or `http.ParseSetCookie()` (Go 1.24+).

### 2.9 DiffLines — proper diff algorithm
`comparer.go:104-156` — replace positional comparison with Myers diff (use `github.com/sergi/go-diff` or implement patience diff). Insertions should show as additions, not mark every subsequent line as modified.

### 2.10 Graceful shutdown
`proxy.go:332-345` — `Stop()` should: (1) close the listener, (2) set a deadline on all tracked active connections, (3) wait up to 30 seconds for in-flight requests, (4) force-close remaining connections.

### 2.11 handleHTTP response body leak
`proxy.go:1260-1264` — ensure `resp.Body.Close()` is called on all error paths after `transport.RoundTrip` succeeds. Write a proper error response to the client if downstream processing fails.

### 2.12 ScopePatterns() returns nil
`proxy.go:692-694` — either implement properly (return compiled include/exclude patterns) or remove the method. Currently returns `nil` unconditionally.

### 2.13 Match/replace regex error silently discarded
`matchreplace.go:128-131` — in `UpdateRule`, do not discard the error from the second `regexp.Compile`. Return an error if compilation fails after validation passes.

### 2.14 GUI LoadSettings lock
`app.go:2937-2969` — acquire `a.mu.Lock()` around writes to `a.settings` in `LoadSettings()`.

**Exit criteria**: `go test -race ./...` passes clean. Manual test: out-of-scope HTTP and HTTPS requests both handled consistently. Blind tunnel test: verify both goroutines exit.

---

## Sprint 3 — PERFORMANCE FOUNDATIONS
**Goal**: Connection reuse, caching, and query optimization across all hot paths.
**Scope**: 16 items | Est: 1.5 weeks

### 3.1 Transport lifecycle — recreatable
`proxy.go:1569-1612` — replace `sync.Once` with a mutex-guarded transport that is recreated when configuration changes. `Set*` methods for upstream proxy, client certs, pool settings should call `resetTransport()`.

### 3.2 Passive scanner — shared instance
`proxy.go:1362` — create a single `scanner.Scanner` instance at proxy startup (or first use). Reuse across all `addHistory` calls. Protect with mutex if needed.

### 3.3 Repeater — shared transport
`repeater.go:87-91` — accept a `*http.Transport` parameter or use a package-level shared transport with proper idle connection settings. Same for `runAutoFuzz` which calls `Repeat()`.

### 3.4 Consolidate dual history DBs
`internal/proxy/history.go` vs `internal/historydb/historydb.go` — determine which is canonical. Migrate the proxy to use `historydb` (which has FTS5) or backport FTS5 into `proxy/history.go`. Remove the dead implementation.

### 3.5 Scanner transport reuse
`profiles.go:128-147` and `scanner.go:167` — create transport once in `New()`, configure `MaxIdleConnsPerHost: 20`, reuse across all checks. `ScanWithProfile` should use the scanner's existing client.

### 3.6 GraphQL endpoint caching
`graphql.go:84-102` — cache the discovered GraphQL endpoint URL per scan. All 4 GraphQL checks should call `findGraphQLEndpoint` once and share the result.

### 3.7 External tools — parallel execution
`scanner_external.go:21-28` — run all 5 tool bridges concurrently with `errgroup.Group`. Each tool already has its own 5-minute timeout. Total time drops from 25 min to 5 min max.

### 3.8 Tracker N+1 query
`tracker.go:659` — replace per-row `getTags(issue.ID)` with a single `SELECT issue_id, tag FROM issue_tags WHERE issue_id IN (...)` query, then build a map.

### 3.9 Streaming payload generators
`intruder.go:957-969` — instead of `drainGenerator` materializing all payloads into a slice, use a channel-based producer/consumer pattern. Generators already have `Next()` — feed directly into the work queue.

### 3.10 ECB Block Shuffler — streaming permutations
`intruder.go:746-800` — generate permutations lazily with Heap's algorithm instead of building the full list in memory before capping.

### 3.11 Macro regex caching
`macro.go:296-298` — use the existing `regexCache` (line 97) for extraction patterns, not just scope matching.

### 3.12 Interactsh — map lookup
`interactsh.go:286-293` — key expectations by correlation token prefix in a `map[string]*Session`. Poll lookup becomes O(1) per interaction instead of O(n*m).

### 3.13 Scanner rate limiter — per-request, not per-check
`scanner.go:197-261` — move the rate limiter from check-launch level to the `doGet`/`doPost` helper level. This ensures the actual HTTP request rate is controlled regardless of how many requests a single check makes.

### 3.14 OOB poll — retry loop
`scanner.go:246-252` — replace the single 5s sleep with a retry loop: poll at 3s, 7s, 15s (total 25s). Skip entirely if no OOB payloads were injected.

### 3.15 doGetNoFollow — reuse client
`scanner.go:1198-1215` — stop creating a new `http.Client` per call. Use a shared no-redirect client created in `New()`.

### 3.16 History OFFSET pagination — cursor-based
`project.go:253-270` — for large result sets, switch from LIMIT/OFFSET to keyset (cursor) pagination using the indexed timestamp column. Keeps query time constant regardless of page depth.

**Exit criteria**: Benchmark proxy throughput before/after (target: 2x improvement on sustained traffic). Scan time benchmark on a test target. `go test -race ./...` passes.

---

## Sprint 4 — SCANNER ACCURACY
**Goal**: Reduce false positives and false negatives to professional-grade levels.
**Scope**: 14 items | Est: 1.5 weeks

### 4.1 XSS — multi-param, multi-payload, context-aware
`scanner.go:487-501` — replace single-param/single-payload check with: (a) test all observed parameters (from URL + form body), (b) use 10+ context-aware payloads (attribute context, JS context, HTML context, event handler), (c) verify reflection in response with context matching, not just string presence.

### 4.2 Boolean SQLi — content comparison
`scanner.go:649-680` — add content-based comparison (keyword extraction or hashed paragraph blocks) alongside length comparison. Use a 3-request confirmation: baseline, true condition, false condition. True response should match baseline; false should differ.

### 4.3 Time-based SQLi — baseline + confirmation
`scanner.go:724-764` — measure baseline response time (average of 2 requests). Inject `SLEEP(3)`, verify > baseline + 2.5s. Confirm with `SLEEP(0)` (should return to baseline). This matches the pattern already used in `shellshockCheck` (line 1912).

### 4.4 Union SQLi — proper enumeration
`scanner.go:766-810` — enumerate columns 1-20 with `ORDER BY N` to find column count, then `UNION SELECT NULL,...,NULL` to confirm. Verify with a known value in a visible column, not just length difference.

### 4.5 SSTI — confirmation
`scanner.go:2373-2403` — after detecting `49` in response, confirm by injecting a second expression (e.g., `${13*37}` → `481`) that is unlikely to appear naturally. Two independent confirmations eliminate false positives.

### 4.6 NoSQL — endpoint validation
`checks_extended.go:503-545` — before testing MongoDB auth bypass, verify the endpoint is a login form: check for password field in response, or POST body contains username/password-like parameters. Skip non-login endpoints.

### 4.7 IDOR — defer to authenticated scanning
`scanner.go:1700-1729` — reclassify as "Potential IDOR" (informational) when running unauthenticated. When authenticated scanning is available (Sprint 5), test with two different auth sessions to confirm authorization bypass.

### 4.8 JWT — attempt common secrets
`scanner.go:1617-1677` — for HS256 tokens, attempt verification with top-100 weak secrets (secret, password, key, etc.). Only report as vulnerability if a weak secret is confirmed.

### 4.9 Mass assignment — with auth context
`checks_extended.go:348-392` — when authenticated scanning is available, compare the response with/without the injected `role` field. Until then, reclassify as informational.

### 4.10 Blind CMDi — baseline comparison
`checks_cmdi_extended.go:147-202` — add baseline timing measurement before injecting `sleep 5`. Match the pattern in `shellshockCheck`.

### 4.11 HPP check — fix variable naming confusion
`checks_extended.go:1023-1043` — the body comparison is correct but variable names (`statusOrig`/`statusDup`) are misleading. Rename for clarity and add content-hash comparison alongside length.

### 4.12 HTTP smuggling — proper CL.TE probe
`scanner.go:1593-1614` — remove the basic string-matching smuggling check (redundant with `checks_extended.go:902-947`). Keep only the real CL.TE/TE.CL probe.

### 4.13 JWT RS256→HS256 — attempt the actual attack
`checks_extended.go:70-118` — fetch the target's JWKS/public key, re-sign the token using HS256 with the public key as secret, send the forged token. Only report if the server accepts it.

### 4.14 Rate limit check — increase to 100 requests
`scanner.go:1731-1763` — increase from 20 to 100 requests. Target login/auth endpoints specifically (detect by form analysis or URL heuristics like `/login`, `/auth`, `/signin`).

**Exit criteria**: Run scanner against OWASP WebGoat, DVWA, and Juice Shop. Verify: XSS detected on all known-vulnerable params, SQLi detected with no false positives on static pages, IDOR only flagged when authorization is actually bypassed.

---

## Sprint 5 — SCANNER & PROXY CAPABILITIES
**Goal**: Close the biggest feature gaps vs Burp Pro — auth scanning, modern encoding, response streaming.
**Scope**: 11 items | Est: 2 weeks

### 5.1 Authenticated scanning
Add a `ScanConfig.Auth` field supporting: (a) static headers (`Authorization: Bearer ...`, `Cookie: ...`), (b) macro reference (run macro before scan to obtain session), (c) credential pair (username/password for basic/form auth). All scanner checks use auth context when available.

### 5.2 Brotli + zstd decompression
`proxy.go:911-936` — add `github.com/andybalholm/brotli` and `github.com/klauspost/compress/zstd` decoders to `decompressBody`. Handle `Content-Encoding: br` and `Content-Encoding: zstd`.

### 5.3 Accept-Encoding rewriting
`proxy.go:1100-1108,1251-1258` — on outgoing requests, rewrite `Accept-Encoding` to only advertise encodings the proxy can decompress (gzip, deflate, br, zstd after 5.2). Strip unsupported encodings.

### 5.4 Response streaming
`proxy.go:1116-1148,1260-1298` — for responses larger than `maxCaptureSize`, stream the body through to the client while capturing only the first N bytes for history/analysis. Use `io.TeeReader` with a bounded buffer. This fixes SSE, large downloads, and progressive rendering.

### 5.5 Scan queue and scheduling
New `internal/scanner/queue.go` — implement a scan queue with: priority levels, max concurrent scans, deduplication by URL+check, pause/resume per scan. Emit progress events via callback or channel.

### 5.6 Scan progress events
Add `ScanProgress` struct (current check name, checks completed/total, findings count, elapsed time). Scanner calls a progress callback after each check completes. GUI wires this to Wails events; CLI prints a progress bar.

### 5.7 Content-Type-specific payloads
Scanner checks should detect `Content-Type` and inject into the appropriate format: JSON body (`{"param": "PAYLOAD"}`), multipart form-data, XML elements, not just URL query params and form-encoded bodies.

### 5.8 HTTP/2 desync checks
New checks in `checks_extended.go` — H2.CL smuggling (Content-Length disagreement in HTTP/2), H2.TE smuggling (Transfer-Encoding in HTTP/2 frame), HTTP/2→HTTP/1.1 downgrade desync.

### 5.9 BFLA / BOLA checks
New checks for API profile — test if changing HTTP method (GET→PUT, POST→DELETE) on discovered endpoints returns 200 instead of 403/405. Requires authenticated scanning (5.1) to test with low-privilege vs high-privilege sessions.

### 5.10 Scope enforcement in scanner
Scanner should check all URLs (including redirect targets and injected probe URLs) against scope patterns before making requests. Log and skip out-of-scope URLs.

### 5.11 Parameter discovery from crawled content
When scanner receives a target URL, optionally run a lightweight crawl (or accept crawler results) to discover all forms, query parameters, and API endpoints. Feed discovered parameters into checks instead of using hardcoded names.

**Exit criteria**: Authenticated scan against a login-protected app discovers vulns behind auth. Proxy handles brotli-encoded responses transparently. Stream a 1 GB file through proxy without memory spike.

---

## Sprint 6 — DATA PIPELINE
**Goal**: Fix the scanner → tracker → report data flow. Currently, valuable data is silently dropped at each stage.
**Scope**: 18 items | Est: 1.5 weeks

### 6.1 Tracker — preserve all scanner fields on import
`tracker.go:150-198` — map `Finding.CVSS`, `Finding.Remediation`, `Finding.PoC`, `Finding.ExploitSteps`, `Finding.CVEs`, `Finding.References` to new columns in the `issues` table. This is the single highest-value fix in this sprint — all downstream reporting depends on it.

### 6.2 Tracker — status transition validation
`tracker.go:304-330` — add a state machine: `new → confirmed → {fixed, accepted, false_positive}`, `{fixed, accepted} → retest → {new, confirmed}`. Reject invalid transitions with an error.

### 6.3 Tracker — audit log
New `issue_audit_log` table: `(id, issue_id, timestamp, action, old_value, new_value, actor)`. Record every status change, note addition, and field edit.

### 6.4 Tracker — FTS5 search
`tracker.go:577-593` — create an FTS5 virtual table indexed on title, description, evidence, remediation, notes. Replace `LIKE` queries with `MATCH` queries for ranked full-text search.

### 6.5 Tracker — deterministic ID collision
`tracker.go:140-146` — include the evidence hash (or a counter) in the ID seed so duplicate findings with different evidence are preserved. Or use `INSERT ... ON CONFLICT DO UPDATE` to append evidence.

### 6.6 Report — PDF generation
Add a PDF renderer. Options: (a) use `chromedp` to render the existing HTML template to PDF, (b) use `go-wkhtmltopdf`, (c) use `jung-kurt/gofpdf` for native Go PDF. Option (a) produces the best output with minimal new code.

### 6.7 Report — CVSS display
Add CVSS score and vector string per finding in all report formats. Add aggregate risk score to executive summary (weighted sum or highest-severity metric).

### 6.8 Report — remediation guidance
Add a "Remediation" section per finding in the HTML template. Source from the tracker's (now-preserved) remediation field.

### 6.9 Report — compliance mapping
Add a compliance matrix section: map each finding's check name to OWASP Top 10 category, CWE ID, and optionally PCI DSS requirement. Use a static mapping table in `internal/report/compliance.go`.

### 6.10 Report — custom templates
Replace hardcoded `htmlTemplate` string with `html/template` loaded from a configurable path. Ship the current template as default. Support `~/.pry/templates/` for user templates.

### 6.11 Report — request/response evidence
Honor the `IncludeRequests` flag: when true, include the raw HTTP request and response (from proxy history) for each finding. Cross-reference via `RequestID`.

### 6.12 Report — chart improvements
Add SVG-based bar chart for severity distribution (works in PDF export, unlike CSS-only conic-gradient). Add a timeline chart if scan history data is available.

### 6.13 SARIF import — parse locations and rule metadata
`burp.go:250-276` — extract `locations[]`, `codeFlows`, `properties`, and rule `shortDescription` from SARIF results and map to Finding fields.

### 6.14 Burp XML export
New `ExportBurpXML(findings []Finding) ([]byte, error)` — generate Burp-compatible XML with `<issues>` root, `<issue>` elements matching Burp's schema.

### 6.15 Burp import — preserve request/response
`burp.go:107-126` — map `RequestResponse` data from parsed `<requestresponse>` elements to Finding fields (or a linked history entry) instead of discarding.

### 6.16 ZAP import — preserve URI
`burp.go:163-193` — map `ZAPAlert.URI` to `Finding.Path`. Currently dropped.

### 6.17 Report — CSV completeness
`report.go:170-210` — add RequestID, CVSS, Remediation, CVEs, and References columns to CSV export.

### 6.18 Report statistics — risk score
`report.go:37-42` — add weighted severity score, delta vs previous scan (if available), and a letter grade (A-F) based on severity distribution.

**Exit criteria**: Run a scan, import findings to tracker, verify all fields preserved. Generate HTML, PDF, JSON, CSV reports. Import the SARIF output into GitHub Code Scanning successfully.

---

## Sprint 7 — CRAWLER & MACRO
**Goal**: Crawler discovers real attack surface; macros handle real auth flows.
**Scope**: 16 items | Est: 1.5 weeks

### 7.1 Crawler — form submission
`crawler.go:576-607,245-249` — when a form is discovered, populate fields with intelligent defaults (text → "test", email → "test@test.com", password → "test123", hidden → keep value, select → first option) and submit. Follow the action URL with populated data.

### 7.2 Crawler — JS endpoint extraction
After fetching a JavaScript file, regex-extract URL patterns: string literals matching `"/api/..."`, `fetch("...")`, `axios.get("...")`, `XMLHttpRequest.open("...", "...")`. Enqueue discovered API endpoints.

### 7.3 Crawler — sitemap.xml
At crawl start, fetch `{baseURL}/sitemap.xml` and `/sitemap_index.xml`. Parse `<url><loc>` entries and enqueue them alongside the seed URL.

### 7.4 Crawler — session management
Accept a `CrawlConfig.Cookies` field and/or a shared `http.CookieJar`. Persist cookies across requests. When a macro is configured, run it before the crawl to establish a session.

### 7.5 Crawler — rate limiting
Add `CrawlConfig.RequestDelay` (duration between requests) and `CrawlConfig.MaxRequestsPerSecond`. Implement as a `time.Ticker` gate in the worker loop. Backoff on HTTP 429 responses (double delay, retry after `Retry-After` header).

### 7.6 Crawler — robots.txt wildcards
`crawler.go:441-455` — replace `strings.HasPrefix` with proper robots.txt pattern matching: `*` matches any sequence, `$` anchors at end-of-URL. Use `github.com/temoto/robotstxt` or implement per the Google spec.

### 7.7 Crawler — redirect scope enforcement
`crawler.go:153-164` — use a `CheckRedirect` function on the HTTP client that verifies each redirect target against scope patterns. Block out-of-scope redirects and log them.

### 7.8 Crawler — bounded visited set
`crawler.go:85-86` — replace `map[string]bool` with a counting bloom filter or a bounded LRU map (e.g., cap at 1M entries). Prevents unbounded memory growth on massive sites.

### 7.9 Crawler — robots.txt fetch timeout
`crawler.go:459-501` — add a 5-second dedicated timeout for robots.txt fetches. Use `context.WithTimeout`.

### 7.10 Macro — JSON Path extraction
`macro.go:293-322` — add `Source: "json"` extraction type. Use `github.com/ohler55/ojg/jp` or `github.com/PaesslerAG/jsonpath` for JSON Path queries (e.g., `$.data.token`, `$.access_token`).

### 7.11 Macro — conditional branching
Add `Condition` field to `MacroStep`: `if_status`, `if_body_contains`, `if_extraction_empty`. When condition fails, jump to `OnFalse` step index (or skip to next step). Enables retry logic and fallback paths.

### 7.12 Macro — auto re-authentication
`macro.go:408-455` — when `HandleRequest` sees a 401/403 response, automatically re-run the authentication macro, then retry the original request once. Cap retries to prevent loops.

### 7.13 Macro — recording from proxy traffic
New method on proxy: `StartMacroRecording()` / `StopMacroRecording() *Macro`. Capture all proxied requests between start/stop as macro steps with auto-extracted variables for tokens/cookies.

### 7.14 Macro — shared cookie jar with proxy
`macro.go:426-429` — accept an optional `http.CookieJar` from the proxy. When the macro acquires new cookies, they are visible to subsequent proxied requests and vice versa.

### 7.15 Macro — fix token header heuristic
`macro.go:446-449` — replace `strings.Contains(name, "token")` heuristic with explicit `ApplyAs` field on `Extraction`: `header`, `cookie`, `query_param`, `body_replace`. Let the user control where extracted values go.

### 7.16 Macro — response body size limit
Add `io.LimitReader` to `macro.go:260` (may already be done in Sprint 1 — verify and skip if so).

**Exit criteria**: Crawl OWASP Juice Shop with session cookies — verify it discovers authenticated pages. Record a login macro from proxy traffic, replay it, confirm session established. Crawl a WordPress site — verify sitemap.xml URLs are discovered.

---

## Sprint 8 — GUI, EXTENSIONS & UX
**Goal**: GUI never freezes; extensions can modify traffic; BCheck is complete.
**Scope**: 16 items | Est: 1.5 weeks

### 8.1 Async wrappers — scan methods
`app.go:1334,1397,1405,2801` — wrap `ScanURLWithConfig`, `ScanURL`, `RunExternalTools`, `ScanWithProfile` in `go func()` with Wails event streaming for progress and results. Return a scan ID immediately.

### 8.2 Async wrappers — crawler
`app.go:2343,3793` — wrap `CrawlerStart` and `DiscoverContent` in goroutines with progress events.

### 8.3 Async wrappers — engagement analysis
`app.go:1166,1175` — wrap `RunEngagementAnalysis` and `RunEngagementByType` in goroutines. Stream results via events as they're found.

### 8.4 Async wrapper — repeater
`app.go:1092` — wrap `SendRepeat` in a goroutine. Emit result via event. This is the most-used function — it must not block.

### 8.5 Scanner pause/stop — wire frontend
`gui/frontend/src/components/Scanner/ScannerTool.tsx:1156,1164` — remove "not yet implemented" tooltips. Wire buttons to existing `PauseScan()`/`ResumeScan()`/`StopScan()` backend methods.

### 8.6 MCP server — GUI integration
`app.go:224-228,3811-3823` — wire the three stub methods to start/stop the MCP stdio server in a goroutine. Expose status via `McpServerRunning()`.

### 8.7 GUI SearchHistory — fix fallthrough
`app.go:1064-1087` — remove the silent fallthrough on `FilterEntries` error. Log the error and return it to the frontend.

### 8.8 Extension API — makeHttpRequest
`gui/internal/extensions/api.go` — add `helpers.makeHttpRequest(method, url, headers, body)` to the goja VM. Use a shared `http.Client` with timeout. Extensions can now send HTTP requests.

### 8.9 Extension API — request/response modification
Add `registerProxyListener` callback type that receives request/response bytes and returns modified bytes. Wire into the proxy's request/response pipeline alongside existing intercept logic.

### 8.10 Extension API — state access
Add `helpers.getProxyHistory(limit)`, `helpers.getScanIssues()`, `helpers.getSiteMap()` to the goja VM. Read-only access to application state.

### 8.11 Extension API — createIssue
Add `helpers.createIssue(title, severity, description, url)` for programmatic issue creation from extensions.

### 8.12 BCheck — complete operator support
`gui/internal/bcheck/runner.go` — add `or` condition combinator, `not contains` operator, `<` and `>` comparators for status codes.

### 8.13 DOM — replace regex with HTML parser
`dom.go:132-196` — rewrite all DOM manipulation functions to use `golang.org/x/net/html` tokenizer/tree instead of regex. Handles nested tags, malformed HTML, attributes with special characters.

### 8.14 Extension ID collision fix
`gui/internal/extensions/loader.go:46` — use full relative path as the extension key, not just `filepath.Base`. Warn on duplicate names from different directories.

### 8.15 DiffLines — already fixed in Sprint 2
Verify the Myers diff from Sprint 2 (item 2.9) works in the GUI's Comparer tab. No additional work needed if so.

### 8.16 GUI — settings concurrency
Verify Sprint 2 fix (item 2.14) for `LoadSettings` lock. Test with rapid settings changes from multiple tabs.

**Exit criteria**: Open scanner, click Scan — GUI remains responsive, progress bar updates live, pause/stop work. Write a simple extension that logs all requests containing "password" — verify it runs. BCheck with `or` conditions runs correctly.

---

## Sprint 9 — CONFIG, MCP, PROJECT & POLISH
**Goal**: Configuration persistence, full MCP coverage, project completeness, and all remaining items.
**Scope**: 24 items | Est: 1.5 weeks

### 9.1 Config file support
New `internal/config/file.go` — load `~/.pry/config.yaml` on startup. Support all current constants plus: log level, TLS cert paths, upstream proxy defaults, scanner rate limits, crawler defaults, macro timeout, report template path, MCP listen address.

### 9.2 Environment variable overrides
Each config key has a corresponding `PRY_*` env var (e.g., `PRY_PROXY_PORT`, `PRY_TIMEOUT`, `PRY_LOG_LEVEL`). Env vars override config file values; CLI flags override env vars.

### 9.3 NO_COLOR support
`internal/output/color.go` — check `NO_COLOR` env var and `TERM=dumb` in addition to the TTY check. When set, disable all ANSI color codes.

### 9.4 TermWidth — ioctl
`internal/output/color.go:107-113` — use `golang.org/x/term.GetSize(fd)` to get actual terminal width. Fall back to 120 only if that fails.

### 9.5 Shared table formatter
New `internal/output/table.go` — reusable table renderer with column alignment, truncation, and color support. Use across history, tracker, scan results, and intruder output commands.

### 9.6 MCP — full capability coverage
`internal/mcp/mcp.go` — add tools for: `crawler-start`, `sequencer-analyze`, `macro-execute`, `tracker-list`, `tracker-import`, `report-generate`, `history-search`, `interactsh-register`, `interactsh-poll`, `dom-inject`, `burp-import`, `burp-export`, `cert-export`.

### 9.7 MCP — resources and prompts
Add `resources/list` → expose proxy history as a resource. Add `prompts/list` → expose "analyze-request" and "explain-finding" prompts.

### 9.8 MCP — timeouts and cancellation
Wrap all tool handlers in `context.WithTimeout(ctx, 5*time.Minute)`. Pass context to scanner, intruder, and external tools. Handle `notifications/cancelled`.

### 9.9 Project — store all data types
`project.go` — add tables for: tracker issues, crawler results, macro definitions, sequencer results, intruder attack configs/results, extension state. Save and load all data types.

### 9.10 Project — export/backup
New `project export` CLI command and `ExportProject()` GUI method — dump entire `.pry` file to JSON for portability, diffing, and migration.

### 9.11 Project — merge
New `project merge` CLI command — combine two `.pry` files, deduplicating by request URL+method and finding ID.

### 9.12 Project — corruption recovery
Add `PRAGMA integrity_check` on open. On failure, attempt `PRAGMA recovery` or surface a user-friendly error with the path to the corrupted file.

### 9.13 Intruder — payload generator tests
Write tests for all 11 untested generators: CharSubstitution, CaseModification, RuntimeFile, CharacterFrobber, BitFlipper, CustomIterator, ECBBlockShuffler, ExtensionGenerated, CopyOtherPayload, IllegalUnicode, and RecursiveGrep edge cases.

### 9.14 Intruder — CharSubstitution fix
`intruder.go:421-439` — generate per-character variants (each character substituted independently) rather than applying all substitutions at once. Match Burp behavior.

### 9.15 Intruder — CaseModification fix
`intruder.go:471-496` — generate all 4 modes (lower, upper, proper, toggle) for each input payload, not just the user-selected single mode.

### 9.16 Intruder — FollowRedirects default
`intruder.go:1500-1508` — when `FollowRedirects: true` and `MaxRedirects == 0`, default to 10 redirects instead of blocking all.

### 9.17 Intruder — turboRace parallel connections
`intruder.go:1786-1795` — open all TCP+TLS connections concurrently (use `errgroup`), then gate the request writes. Connection setup is the bottleneck — parallelize it.

### 9.18 Intruder — RuntimeFile fd leak
`intruder.go:539-578` — add a `Close()` method to the generator interface (or use a finalizer). Ensure file handles are released even if the generator is abandoned mid-stream.

### 9.19 Sequencer — FIPS Runs Test fix
`sequencer.go:493-498` — check zero-runs and one-runs separately against their respective bounds, as the FIPS 140-2 spec requires. Currently combines them, making the test ~2x too lenient.

### 9.20 Sequencer — Poker Test small-sample warning
`sequencer.go:349-404` — when segment count < 100, add a warning to the result that the chi-squared approximation may be unreliable.

### 9.21 Sequencer — broader autocorrelation lags
`sequencer.go:616-629` — test at byte-boundary lags (multiples of 8), token-boundary lag, and a broader set of power-of-2 lags up to half the bit sequence length.

### 9.22 Toolbridge — sqlmap customization
`toolbridge/bridge.go:117-129` — accept user-configurable `--level`, `--risk`, tamper scripts, and additional flags. Use `--output-format=JSON` for reliable parsing instead of stdout text matching.

### 9.23 Toolbridge — arjun JSON output
`toolbridge/bridge.go:453-460` — read and parse the `-oJ` output file instead of stdout. This gives structured, reliable parameter data.

### 9.24 Toolbridge — stdout/stderr separation
`toolbridge/bridge.go:76-84` — use separate `cmd.Stdout` and `cmd.Stderr` buffers. Parse only stdout for findings; log stderr for diagnostics.

**Exit criteria**: `pry` reads `~/.pry/config.yaml` on startup. All MCP tools callable from Claude Code. Project save/load round-trips all data types. All 561+ tests pass including new generator tests. `go test -race ./...` clean. Sequencer results match FIPS 140-2 spec for 20,000-bit reference vectors.

---

## Summary

| Sprint | Focus | Items | Est |
|--------|-------|-------|-----|
| 1 | Critical Stability | 12 | 1 week |
| 2 | Proxy Reliability | 14 | 1 week |
| 3 | Performance | 16 | 1.5 weeks |
| 4 | Scanner Accuracy | 14 | 1.5 weeks |
| 5 | Scanner & Proxy Features | 11 | 2 weeks |
| 6 | Data Pipeline | 18 | 1.5 weeks |
| 7 | Crawler & Macro | 16 | 1.5 weeks |
| 8 | GUI & Extensions | 16 | 1.5 weeks |
| 9 | Config, MCP, Project & Polish | 24 | 1.5 weeks |
| **Total** | | **141** | **~13 weeks** |

### Dependency Chain

```
Sprint 1 (stability) ─── must complete before any other sprint
    │
    ├── Sprint 2 (proxy reliability) ─── unblocks Sprint 3
    │       │
    │       └── Sprint 3 (performance) ─── unblocks Sprint 5
    │               │
    │               └── Sprint 5 (scanner/proxy features)
    │                       │
    │                       ├── Sprint 4 (scanner accuracy) ← needs 5.1 (auth) for IDOR/mass-assign
    │                       │
    │                       └── Sprint 7 (crawler/macro) ← needs 5.1 (auth) for session crawling
    │
    ├── Sprint 6 (data pipeline) ─── independent after Sprint 1
    │
    ├── Sprint 8 (GUI/extensions) ─── needs Sprints 2-5 for backend stability
    │
    └── Sprint 9 (config/MCP/polish) ─── final sprint, depends on all others
```

Sprints 4, 6, and 7 can partially overlap if resources allow. Sprint 9 is the catch-all and should be last.
