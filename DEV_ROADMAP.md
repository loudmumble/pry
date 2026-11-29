# Pry development roadmap

Feature work that follows v1.0.3, in the order it is being built. `ROADMAP.md`
keeps the long-form reasoning behind the fidelity and scale phases; this file is
the working list.

Each item is finished only when its acceptance check passes on a real build.
Status: `[x]` built and verified on a real build · `[~]` written, not yet built
or run · `[ ]` not started.

## Milestone 0 — verify what is already written

- [ ] `go build ./... && go test ./...` at the repo root, and in `gui/`
- [ ] `cd gui/frontend && npm install && npm test && npm run build`
- [ ] `wails build` (regenerates `gui/frontend/wailsjs`, which is behind the Go structs)
- [ ] Walk `GUI_SMOKE.md`
- [ ] README: document the bounty agent and AI tool; add screenshots
- [ ] Remove or explain `node-legacy/` and `FOUNDATIONAL-COMMIT.md`

Everything marked `[~]` below sits on top of code that has not been compiled.
Do this milestone before building further on it.

## Milestone 1 — a bounty agent you can account for

| | Item | Acceptance check |
|---|---|---|
| [~] | **1.1 Stop cancels the scan in flight.** The hunt hands its context to the scanner. | Press Stop mid-scan: the hunt reports "stopped" within one request timeout, not after the URL finishes. |
| [~] | **1.2 Request ledger and budget.** Every agent action that sends traffic is recorded (time, source, method, URL, status) to `~/.pry/hunts/<target>-<time>.jsonl`; `max_requests` caps discovery traffic. | Run a hunt with a budget of 50: the ledger has at most 50 discovery entries, the log shows the budget being hit, and validation of existing findings still completes. |
| [~] | **1.3 Approval gate.** With `require_approval` on, the hunt pauses after recon and shows the URL list and plan; nothing is scanned until it is approved. | Start a hunt with approval on: no scan traffic before Approve; Reject ends the hunt as stopped. |
| [~] | **1.4 Authorization tester as a tool.** Replay selected history as a second session and anonymously; table of same / different / denied per request. | Against a test app with a known IDOR, the row is flagged; a public page is not. |
| [~] | **1.5 Hunt-loop tests.** `hunt_loop_test.go` runs the real loop (crawler, scanner, reports) against a local target with no model: finds the planted XSS, stays in scope, honours approve/reject, stops mid-scan and resumes from the checkpoint, enforces the request budget, refuses a second concurrent hunt. Model-driven phases are not covered. | `go test ./internal/bountyagent` covers the loop, not only its helpers. |

## Milestone 2 — fidelity

| | Item | Acceptance check |
|---|---|---|
| [~] | **2.1 Byte-exact bodies.** The raw sender stops rewriting body line endings; request bodies travel as bytes from editor to socket. | A body containing a lone `\n` and a `0x00` byte arrives unchanged at a capture server. |
| [~] | **2.2 Editable Hex view.** | Change one byte in Hex; Raw shows the change; the sent request carries it. |
| [~] | **2.3 HTTP/2 raw path** (frame-level). | Roadmap Phase 1 acceptance criteria in `ROADMAP.md`. |

## Milestone 3 — coverage

| | Item | Acceptance check |
|---|---|---|
| [~] | **3.1 Import OpenAPI / Swagger, Postman, HAR; export HAR.** | Importing a spec fills the site map with its operations; exported HAR opens in browser dev tools. |
| [~] | **3.2 gRPC and server-sent events in the GUI** (`internal/proxy/grpc.go`, `sse.go` already exist). | A gRPC call shows decoded fields; an SSE stream shows its events. |
| [~] | **3.3 WebSocket repeater and frame interception.** The repeater opens its own connection; interception holds frames on proxied ones. Also fixes the WebSockets History tab, which read the wrong field names and could not show a frame. | Edit and resend one frame on a live connection; hold, edit and forward a frame from a browser session. |
| [~] | **3.4 Richer intercept rules**: regex, "does not match", AND/OR, file extension. | A rule "host matches regex AND extension is not js/css/png" behaves as written. |
| [~] | **3.5 JWT and GraphQL tabs** in the message viewer. | Edit a claim, re-sign with a known key or `alg: none`; view a query and its variables. |

## Milestone 4 — product

| | Item | Acceptance check |
|---|---|---|
| [~] | **4.1 Keyboard shortcuts.** Tool switching for every tool, send / forward / drop, and a shortcut list. | Each shortcut in the list does what it says; none fire while typing in a field unless they are meant to. |
| [~] | **4.2 Frontend bundle splitting.** Monaco and vendor code in their own chunks. | `npm run build` reports no single chunk over ~1.5 MB. |
| [~] | **4.3 Sandbox user scripts** (Bambdas, Intruder generator scripts) in a Web Worker with no backend access. | A script calling `window.go` fails; a script with an infinite loop is terminated. |
| [~] | **4.4a History retention budget.** Keep the newest N requests; annotated requests are never pruned. | With a budget of 1,000 and 1,500 requests stored, 500 are deleted within ten minutes and highlighted ones remain. |
| [~] | **4.4b History list without bodies.** The list and live updates carry at most 64 KiB of each body; the whole entry is loaded when it is opened, right-clicked or exported. | `ROADMAP.md` Phase 3 acceptance criteria. |
| [~] | **4.5 Windows and macOS GUI builds** with packaged releases from CI. | Tagged pipeline publishes installable artifacts for the three platforms. |

## Extensions (pry-extensions repository)

- The repository held stale 1.0 copies of the extensions: every context-menu item in them pointed at a handler that did not exist. It now carries the bundled versions, `tunnel_detector` (which was missing), a regenerated `marketplace.json`, a README with the extension API, and `tools/check-extensions.js` / `tools/check-marketplace.js`.
- Context-menu actions read `requestData.headers` and `.body`, but Pry passed `request_headers` / `request_body`, so every active action ran without the user's cookies, `Authorization` header or request body. Pry now passes both spellings (`contextActionRequestData`).
- Errors thrown by passive checks were silently dropped; they now reach the Extensions output panel.
- Auto-update compared catalog IDs with file paths, so it never matched anything, and would have loaded bundled extensions twice. Fixed, with a test.
- The catalog's download URLs pointed at `git.example.com`; they now point at the GitHub repository, and a test keeps catalog versions in step with the scripts (a mismatch made auto-update re-download on every start).
- False positives cut: Security Headers reported CSP/X-Frame-Options on JSON and repeated every header issue on every response (52 issues on 10 requests, now 8); CMS Scanner called any site with an X-Frame-Options header "Django"; the traversal helper reported "medium" on every URL; Param Miner matched `user_url=` as `url=`; Param Classifier rated parameter names "high".
- `TestBundledExtensionsExercise` runs every hook of every bundled extension in the real goja runtime against a local server.

## Other fixes in this pass

- REST API (`pry serve`): it had no authentication and answered every origin with `Access-Control-Allow-Origin: *`, so any web page could drive it. It now requires a bearer token, allows only `--cors-origin` origins, and rejects foreign `Host` headers on a loopback listener (DNS rebinding).
- Certificates: the fingerprint was a hash of the PEM text, so it never matched the browser's. It is now the SHA-256 of the certificate. Export can write DER (`.der`/`.cer`/`.crt`) and the CA can be regenerated.
- AI settings: "Google Gemini" created no provider at all; it now uses Gemini's OpenAI-compatible endpoint. "Test" always reported success and tested the saved values, not the ones on screen; it now saves, then reports the real result and offers the models found. Deleted providers stayed registered.
- Session rules are validated before saving and errors are shown.

## Release-candidate hardening (v1.1.0-rc.1)

- Extension marketplace: ids are validated before they become file names (path traversal), the catalog and downloads must be HTTPS (loopback HTTP allowed for local catalogs), and an entry's `sha256` is verified before anything is written. The official catalog now carries a digest for every extension, and `TestCatalogMatchesBundledExtensions` fails when one drifts.
- Extensions: every call into a script is interrupted after 5 seconds, so a stuck modifier or listener cannot stall proxied traffic. Extension state and settings files are written `0600`, and `~/.pry` is `0700`.
- DOM Editor: pages and every asset they load go through the proxy (static URLs rewritten to the app's `/__pry/dom/<session>/fetch` route, a run-time shim for `fetch`/XHR/setters, and a frame CSP that blocks anything else). The frame has an opaque origin, popups are blocked, and the route refuses loopback and private addresses for public pages. The proxy must be running.
- MCP over TCP drops connections that do not start with JSON-RPC (browser cross-protocol POSTs).
- The iframe "gateway" browser was removed (it was an unauthenticated local proxy); the Browser tool launches Chromium through the proxy.

## What is left

- **Milestone 0**: run `./install.sh --test` again — the new Go tests above (hunt loop, extensions, certificates, API token, AI registry, history list) have not been run yet — and click through `GUI_SMOKE.md`.
- Run `go mod tidy` in the root and in `gui/`: the private `mtls-core` dependency was replaced with the standard library (fleet mTLS in `internal/toolchain/fleet.go`), and its `go.sum` lines were removed by hand.
- Files the remote tools may not write: the `Makefile` targets `build-gui-windows` / `build-gui-darwin`, and `.github/workflows/check.yml` in pry-extensions. Their contents are in the summary of this pass.
- `internal/darkwarden` and the CLI's `--dw-*`, `--marshald-url` and `--data-dir` flags were removed; delete the directory with `git rm -r internal/darkwarden`.
- Reviewed only through their passing tests: `automation`, `pipeline`, `wasm`, `mcp`.

## How the `[~]` items were checked

No Go module cache or npm registry was available where this work was done, so the project itself was never built. Instead:

- Frontend: type-checked with `tsc` against the project sources (missing third-party types excluded), and the pure logic run under a small stand-in for vitest — `httpMessage`, `decodeBody`, `payloadGen`, `jwt`, `interchange`, `authz`, `hexEdit`, `sandbox`, `wsFrames`, `streams`.
- Go: `gofmt`, a tolerant type-check, and real `go test -race` runs of the self-contained parts copied into a scratch module — the HTTP/2 sender (against Go's own HTTP/2 server and a frame-level capture server), the WebSocket repeater session (against a local server), intercept rules, the authorization verdicts and the raw HTTP/1 body handling.
- Never run at all: anything that needs the Wails runtime, SQLite (`history_prune_test.go`), the CI packaging jobs, and `install.sh` end to end.
