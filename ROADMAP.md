# Pry roadmap

**Goal:** every output Pry produces — a captured request, a replayed request, an
Intruder result, a rendered view — is byte-accurate and reliable enough to trust
the way you trust Burp Suite Pro.

**Current release:** v1.1.0-rc.1 (release candidate for public testing).

This file replaces the earlier `ROADMAP.md` (long-form phases) and
`DEV_ROADMAP.md` (working list). Every planned item is implemented. What is left
is the release check below: building and running the work on real machines,
which the environment it was written in could not do.

## Status key

- ✅ **Done** — implemented, with automated tests that pin the behaviour.
- 🔎 **Needs a build to confirm** — the code and its tests are written, but the
  tests that need the full module set, SQLite, Wails or a browser have not yet
  run. They run in CI and in `./install.sh --test`; nothing is marked verified
  until they pass there.

All items below are ✅ for implementation and 🔎 until the release check passes.

---

## Release check (the one remaining milestone)

Run these on a Linux machine with the GUI dependencies, in order. Each must pass
before the tag is pushed.

1. `go mod tidy` at the root and in `gui/` (the private `mtls-core` dependency
   was replaced with the standard library and its `go.sum` lines removed by hand).
2. `./install.sh --test` — builds the frontend, both Go modules and the GUI, and
   runs every Go and frontend test. Equivalent by hand:
   `go build ./... && go test ./...`, `cd gui && go build ./... && go test ./...`,
   `cd gui/frontend && npm ci && npm test && npm run build`.
3. `cd gui && wails build` — regenerates `gui/frontend/wailsjs` (the committed
   bindings are older than the Go structs).
4. Walk `GUI_SMOKE.md` end to end, including §10 (marketplace) and §11 (DOM Editor).
5. Push to GitHub and confirm `.github/workflows/ci.yml` is green.
6. Add screenshots to the README (Proxy history, Repeater, Intruder, Bounty, DOM Editor).
7. On Arch, `cd packaging/arch && makepkg -si -p PKGBUILD.local` and launch Pry from the app menu.
8. Tag `v1.1.0-rc.1`; `.github/workflows/release.yml` builds Linux, Windows and
   macOS packages and publishes a pre-release with checksums.

Repository clean-up to do with the first commit (files the remote tools could
not delete, and files they may not write — CI workflows and the Makefile — which
were placed under `ci/` instead):

```bash
mkdir -p .github/workflows
mv ci/github/ci.yml ci/github/release.yml .github/workflows/ && rmdir ci/github
mv ci/Makefile.new Makefile && rmdir ci
(cd ../pry-extensions && mkdir -p .github/workflows && mv ci/check.yml .github/workflows/check.yml && rmdir ci)
chmod +x scripts/build-gui.sh
git rm -r node-legacy internal/darkwarden internal/scanner/domxss.go internal/scanner/domxss_test.go DEV_ROADMAP.md
git mv internal/macro/sprint7.go internal/macro/advanced.go
git mv internal/macro/sprint7_test.go internal/macro/advanced_test.go
```

---

## Guiding principles

1. **Single source of truth.** Regressions that "cycled back" did so because the
   same logic existed in several copies. New work consolidates rather than duplicates.
2. **Lock behaviour with tests before moving on.**
3. **Fidelity over convenience.** Where Go's standard library normalises a
   request, that is a defect to engineer around.

---

## 1. Fidelity — byte-exact requests

| | Item | How it is pinned |
|---|---|---|
| ✅ | **Raw HTTP/1.1 sender.** Repeater and Intruder (Raw/exact, on by default) write the editor's bytes to the socket: header order, casing, duplicates and a deliberate `Content-Length` are kept; bodies travel as bytes (a lone `\n` or `0x00` arrives unchanged). | `rawclient_test.go`: wire bytes asserted against a capture listener. |
| ✅ | **Raw HTTP/2 sender** (frame level), with an exact mode that sends the header list in editor order and casing. | `rawh2_test.go`: against Go's HTTP/2 server and a frame-level capture server. |
| ✅ | **"Sent exactly as shown" indicator.** The Repeater response bar says whether the request went out byte-exact, as HTTP/2 frames, or normalised by the HTTP client. | — |
| ✅ | **Lossless normalised mode.** With Raw/exact off, repeated headers are sent as separate lines with their casing (previously merged into one `a, b` value). | `TestRepeatHeaderListKeepsDuplicatesAndCase`. |
| ✅ | **Editable Hex view.** A byte changed in Hex shows in Raw and is sent. | `hexEdit` tests. |

## 2. One message viewer

| | Item | How it is pinned |
|---|---|---|
| ✅ | **`HttpMessageViewer`** serves HTTP history, Intercept, Repeater, Site map, Scanner, Intruder and Logger with shared Pretty / Raw / Hex / Headers / Params / Render / Cookies tabs, plus JWT, GraphQL, Protobuf and server-sent-event tabs where they apply. | `httpMessage` and viewer tests. |
| ✅ | **One header/body boundary rule.** `splitHead` in `utils/httpMessage.ts` is the only split; the copies in `copyAs.ts`, `decodeBody.ts` and Intruder's auto-mark are gone. | `httpMessage`, `copyAs`, `decodeBody` tests. |
| ✅ | **Headers in wire order.** The Headers tab and the Intruder inspector list header lines in the order written, duplicates kept, instead of grouped by name. | — |
| ✅ | **One request context menu.** Every request view uses the same menu (copy as, send to every tool, scans, browser and DOM tools, engagement tools, scope, highlight, comment). | `requestText` tests. |

## 3. Scale

| | Item | How it is pinned |
|---|---|---|
| ✅ | **Intruder detail kept apart from rows.** A project stores each result's request and response in a side table, loaded when the row is opened; result rows carry metadata only. | `TestIntruderResultDetailBudgetAndFallback`. |
| ✅ | **Disk budget.** Settings → Intruder → *Detail storage* (default 1024 MB, 0 = no limit) caps that table; the oldest detail is dropped first and every row stays listed. | Same test. |
| ✅ | **No "not retained" with a project open.** A row evicted from memory (newest 20,000 per attack are kept) is read back from the project; older projects that kept detail inside the row are read too. | Same test. |
| ✅ | **Results arrive in batches.** Intruder appends results once per animation frame instead of copying the whole list per result (quadratic on large attacks), and inspected detail is not cached on every row. | — |
| ✅ | **History retention budget.** Keep the newest N requests; highlighted and commented requests are never pruned. | `history_prune_test.go`. |
| ✅ | **History list without bodies.** The list and live updates carry at most 64 KiB of each body; the whole entry loads when opened, right-clicked or exported. | `historylist_test.go`. |
| ✅ | **Frontend bundle split.** Monaco, React and vendor code are separate chunks (warning limit 1.5 MB). | `npm run build` output. |

## 4. Correctness items from the v1.0.1 audit

| | Item | Fix |
|---|---|---|
| ✅ | Repeater flattened repeated headers and sent them as a map | Raw/exact by default; the normalised path now sends an ordered header list. |
| ✅ | Intruder progress wrong when processors skip combinations, on recursive grep and generators | The engine runs processors first and reports the exact planned count; the attack is complete when the backend says so, not when progress reaches an estimate. Unknown totals (recursive grep, streaming generators) show as `?`. Events are tagged with the attack id and held until the id is known, so a fast attack no longer loses its first results. (`TestRunIntruderPlanMatchesSent`, `intruderEvents` tests.) |
| ✅ | A fifth header/body split and a weak JSON regex in auto-mark | Auto § uses `splitHead` and a JSON tokenizer: string, number, boolean and null values are marked, keys and escaped quotes are respected, and the request's line endings are kept. (`autoMark` tests.) |
| ✅ | Repeater saved to the project on every keystroke | Edits are saved 300 ms after typing stops; structural changes save at once; a pending save is flushed when the window closes. (`debounce` tests.) |
| ✅ | Headers tab regrouped headers by name | Ordered header list (see §2). |

## 5. Test and release infrastructure

| | Item |
|---|---|
| ✅ | GitLab CI (`.gitlab-ci.yml`) and GitHub Actions (`.github/workflows/ci.yml`): `go build`, `go vet`, `go test` for both modules, `npm test`, `npm run build`, and a gofmt check. |
| ✅ | Packaged releases for Linux, Windows and macOS from a tag (`.github/workflows/release.yml`, and the GitLab `package-*` jobs), built by `scripts/build-gui.sh`; `make build-gui-windows` / `make build-gui-darwin` run the same script locally. |
| ✅ | Arch Linux package: `packaging/arch/PKGBUILD` (tagged release) and `PKGBUILD.local` (the current checkout) install both binaries, the desktop entry and the icon. |
| ✅ | pry-extensions CI (`.github/workflows/check.yml`): every extension exercised in an emulated runtime, and the catalog checked for names, versions, HTTPS URLs and SHA-256 digests. |
| ✅ | Component tests (vitest) and the `make verify-evidence` end-to-end target. |
| ✅ | `GUI_SMOKE.md`: the manual pass for what automated tests cannot reach (rendering, the system browser, the desktop shell). |

## 6. Burp-parity features

| | Item |
|---|---|
| ✅ | **Bounty agent you can account for:** Stop cancels the scan in flight; request ledger (`~/.pry/hunts/*.jsonl`) and request budget; plan approval gate; resume from checkpoint; authorisation tester (replay as a second session and anonymously). Hunt-loop tests run the real loop against a local target. |
| ✅ | **Session handling rules:** scope-matched macros refresh authentication, with re-auth and retry on 401/403 (`TestSessionHandlingE2E`). |
| ✅ | **Match and replace:** header value, add header, remove header, request first line, URL and body targets; regex with capture groups; *only in scope*; rules persist across restarts. The GUI used to offer targets the engine did not know, so rules made there did nothing; it now offers exactly the engine's targets and both are validated. |
| ✅ | **WebSockets:** history, frame interception, a repeater with its own connection, and WS Intruder. |
| ✅ | **Richer intercept rules:** regex, "does not match", AND/OR, file extension. |
| ✅ | **Imports and exports:** OpenAPI / Swagger, Postman and HAR import; HAR export. |
| ✅ | **gRPC and server-sent events** decoded in the viewer. |
| ✅ | **JWT and GraphQL tabs:** edit claims and re-sign (known key or `alg: none`); view a query and its variables. |
| ✅ | **Keyboard shortcuts** for every tool and for send / forward / drop, with a shortcut list. |
| ✅ | **Sandboxed user scripts:** Bambdas and Intruder generator scripts run in a Web Worker with no backend access and are terminated if they loop. |
| ✅ | **Comparer and Sequencer:** items sent from any tool fill Comparer A, then B; Sequencer opens in capture mode on the request's first `Set-Cookie`. |
| ✅ | **DOM Editor through the proxy:** the page and every asset it loads are fetched through the proxy; the frame cannot reach the application. |

## Security and release hardening (v1.1.0-rc.1)

- REST API (`pry serve`) requires a bearer token, allows only `--cors-origin` origins and rejects foreign `Host` headers (DNS rebinding).
- MCP over TCP drops connections that do not start with JSON-RPC (browser cross-protocol POSTs).
- Extension marketplace: ids validated before they become file names, HTTPS only (loopback HTTP for local catalogs), SHA-256 verified when the catalog lists it — the official catalog does for every extension. Every call into an extension is interrupted after 5 seconds.
- AI investigation only sends requests and runs scans inside the target scope.
- `~/.pry` is `0700`; extension state, extension settings and match/replace rules are written `0600`.
- The iframe gateway browser (an unauthenticated local proxy) was removed; the Browser tool launches Chromium through the proxy.
- The private `mtls-core` dependency and the darkwarden enrollment flags were removed; version strings come from `VERSION`.

---

## After 1.1

Not commitments — directions for the next cycle, each to be turned into items
with acceptance checks before work starts:

- Scanner signal quality: measure false-positive rates against a fixed corpus of
  vulnerable and clean apps, and track them per release.
- History performance targets for very large projects (search and filter latency
  at 1M requests).
- Route extension requests (`helpers.makeHttpRequest`) through the proxy so they
  appear in history.
