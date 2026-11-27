# Pry Roadmap — Path to Burp-Pro-Level Trust

**Goal:** reach the point where every output Pry produces (captured request, replayed
request, intruder result, rendered view) is byte-accurate and reliable enough to
trust the way you trust Burp Suite Pro.

**Status as of v1.0.1:** the recurring regressions in Intruder, Repeater, and the
HTTP-message display are fixed and locked with tests (see `FOUNDATIONAL-COMMIT.md`).
What remains are deeper *fidelity*, *structural*, and *scale* gaps that the v1.0.1
targeted-fix pass deliberately did not take on. Those are the subject of this roadmap.

**Progress since v1.0.1 (rc-v1):**
- **Settings are 100% wired** — every persisted setting now drives live behavior
  (display, per-tool defaults, intercept filter rules, custom DNS, cookie jar,
  file traffic logging, tracker/report/extension config, session handling).
- **Session Handling Rules** shipped (Phase 6): scope-matched rules auto-run a
  macro to refresh auth, with re-auth + retry on 401/403, wrapped around every
  upstream round trip. Covered by `TestSessionHandlingE2E`.
- **CI + test harness exist** (Phase 5): `.gitlab-ci.yml` runs `go vet` + Go tests
  + frontend tests + build on every push; component tests (vitest) and the
  `make verify-evidence` E2E evidence target are in place.
- **HTTP-message viewer consolidated** (Phase 2, done in v1.0.3): one
  `HttpMessageViewer` now serves HTTP history, Intercept, Repeater, Site map,
  Scanner findings, Intruder results and Logger, with shared Pretty / Raw / Hex /
  Headers / Params / Render / Cookies tabs backed by `utils/httpMessage.ts`.
- New capabilities: morse/decimal encodings, Monte Carlo sequencer test, scanner
  reachability pre-flight, tracker add/export (CLI + MCP), macro list/record.

## Guiding principles

1. **Single source of truth.** Every regression that "cycled back" did so because the
   same logic existed in multiple copies. New work consolidates rather than duplicates.
2. **Lock behavior with tests before moving on.** Each phase ships with tests that make
   its guarantees non-regressable (`make test`, `npm test`).
3. **Fidelity over convenience.** For a security tool, "close enough" is a bug. Where the
   Go standard library normalizes a request, that is a defect to engineer around.

---

## Phase 1 — Byte-exact request engine (highest-impact trust gap)

**Problem.** Repeater and Intruder send requests through Go's `net/http`, which:
- alphabetizes header order on the wire (`Header.writeSubset` sorts keys),
- canonicalizes header casing (`X-foo` → `X-Foo`),
- recomputes `Content-Length` and forbids a deliberate mismatch,
- cannot send intentionally malformed requests.

This makes exact request smuggling / desync / WAF-ordering / header-casing tests
**impossible** — the single biggest gap vs Burp's raw engine. v1.0.1 preserved duplicate
headers in Intruder but cannot fix ordering/casing within `net/http`.
Evidence: `internal/proxy/repeater.go` (`Repeat` → `req.Header.Set`),
`internal/proxy/intruder.go` (`applyIntruderHeaders` → `Header.Add`, still net/http).

**Work.**
- Build a raw-socket HTTP/1.1 client (`internal/proxy/rawclient`): write the exact bytes
  of the template/edited request over a TCP/TLS connection, preserving header order,
  casing, duplicates, and a user-supplied `Content-Length`.
- Add an HTTP/2 raw path (frame-level control) for HTTP/2 smuggling/parity.
- Route Repeater and Intruder through the raw engine; keep `net/http` as a fallback for
  "follow redirects / auto-normalize" convenience mode (a per-request toggle, Burp-style).
- Surface a "request was sent exactly as shown" indicator.

**Acceptance criteria.**
- A request with `x-FOO: 1`, `x-FOO: 2`, `Host` last, and `Content-Length: 9999` on a
  100-byte body arrives at a capture server **byte-identical** to the editor contents.
- Go tests assert wire bytes against a raw `net.Listener` echo server.

**Effort:** Large (2–3 focused sessions). **Risk:** Medium — isolated new package, behind a toggle.

---

## Phase 2 — Consolidate the HTTP-message viewer (kills display drift permanently)  — *done*

**Problem.** Seven components (`HttpHistory`, `Intercept`, `SiteMap`, `RepeaterTool`,
`Intruder/Results`, `Scanner/ScannerTool`, `Logger/LoggerTool`) each re-implement the same
Pretty/Raw/Headers/Hex/Inspector tab scaffold + per-pane toggle state inline. This
copy-paste is the *structural* reason display regressions kept reappearing — a fix in one
copy never reached the others. v1.0.1 fixed the current divergences; this prevents new ones.

**Work.**
- Extract `components/Common/HttpMessageViewer.tsx` owning the tab bar, per-pane
  non-printable/word-wrap state, and the `prettifyHttpMessage`/`showNonPrintable`/`toHex`/
  `getHeaderLines`/`InspectorView` branches.
- Replace the seven inline blocks with `<HttpMessageViewer raw={…} kind="request|response" readOnly />`.
- Extract the duplicated `getEntryRawRequest`/`getEntryRawResponse` builders (currently 3×)
  into `utils/`.
- Delete dead state (`Intercept.tsx` `respView`, `ScannerTool.tsx` `respView`).

**Acceptance criteria.**
- Grep shows exactly **one** call site each for the viewer scaffold helpers.
- A component test renders the viewer and asserts per-pane toggle independence.
- All existing display behavior visually unchanged (manual pass via `MANUALTESTING.md`).

**Effort:** Large (the refactor the v1.0.1 scope-decision deferred). **Risk:** Medium-High —
touches 7 components; gate on a component-test harness (Phase 5) first to verify headlessly.

---

## Phase 3 — Memory & persistence at scale

**Problem.** v1.0.1 bounded in-RAM intruder detail with FIFO eviction, but:
- The project DB still persists the **full** request+response for every intruder row
  (`internal/project/project.go` `SaveIntruderResult`) — unbounded disk growth on large attacks.
- The frontend `results` array grows unbounded (metadata only, but still) for 100k+ attacks.
- Detail is fetched from RAM only; evicted rows show a "not retained" note rather than
  reloading from the project DB.

**Work.**
- Store intruder request/response bodies in a side table loaded lazily; keep only metadata
  in the hot path.
- Make `GetIntruderResult` fall back to the project DB when a row was RAM-evicted, so
  "not retained" only ever appears with no project open.
- Virtualize/window the frontend results array (table is already virtualized; cap retained
  row objects or page them).
- Add a configurable retention/disk budget in Settings.

**Acceptance criteria.**
- A 200k-request attack with a project open holds flat RAM and lets you inspect any row.
- DB size grows sub-linearly with a configurable cap; eviction is observable in the UI.

**Effort:** Medium-Large. **Risk:** Medium.

---

## Phase 4 — Remaining correctness items

Concrete issues found during the v1.0.1 audit, not yet addressed:

| Item | File(s) | Fix |
|---|---|---|
| Repeater multi-value headers flattened lossily (`v.join(', ')`) and sent via `map[string]string` | `repeaterStore.ts`, `app.go`, `proxy/repeater.go` | Move Repeater onto the Phase 1 raw engine (ordered, lossless) |
| Intruder progress/count wrong when processors skip combos, on recursive-grep, or generator modes | `intruderStore.ts` (`total` estimate), `internal/proxy/intruder.go` | Emit an authoritative total from the backend; treat `done` as completion, not `progress===total` |
| 5th divergent header-boundary copy + weak JSON marking regex | `intruderStore.ts` `autoMarkPositions` | Reuse `parseRawRequest`; robust JSON tokenization |
| `saveToProject` fires on every keystroke (no debounce) | `repeaterStore.ts` `updateTab` | Debounce persistence (~300ms) |
| Headers tab/Inspector regroup headers by key, losing original line order | `copyAs.ts` `parseRawRequest` consumers | Expose an ordered header-pair list for display |

**Effort:** Small–Medium each. **Risk:** Low. Several become trivial once Phase 1 lands.

---

## Phase 5 — Test & CI infrastructure (lock the whole product)  — *done*

**Problem.** v1.0.1 added unit tests for the canonical utils + intruder/repeater backend,
but there is no component-test harness, no end-to-end coverage, and no CI gate. Without CI,
regressions can still merge.

**Work.**
- Add a component-test harness (jsdom + React Testing Library) to test stores/components
  headlessly — prerequisite for safely verifying Phase 2.
- Add an end-to-end smoke test (proxy a real request through Pry against a local echo
  server; assert capture → repeater → intruder fidelity) — extends the existing E2E pattern.
- Wire a CI pipeline (GitLab CI): `make test` + `npm test` + `npm run build` + `go vet` on
  every push; block merge on failure.
- Convert `MANUALTESTING.md` / `VERIFICATION_LEDGER.md` items into automated checks where feasible.

**Acceptance criteria.**
- `git push` runs the full suite in CI; red pipeline blocks the change.
- Phase 2's viewer is covered by component tests asserting per-pane behavior.

**Effort:** Medium. **Risk:** Low. **Do this early — it de-risks Phases 1–3.**

---

## Phase 6 — Burp-parity feature gaps & polish  — *in progress*

Lower-priority once fidelity (1), structure (2), scale (3), and CI (5) are solid:

- **WebSocket** intercept/repeat/intruder parity (partial today).
- **Session handling rules** — ✅ **done** (scope-matched macro re-auth + retry on
  401/403; Settings → Sessions). Match & Replace depth vs Burp still open.
- **Comparer / Sequencer** correctness and UX polish.
- **Scanner** signal quality (false-positive rate, evidence accuracy).
- **Performance**: large-history scrolling, search, and filter latency.
- **Bundle size**: the frontend ships a single ~4 MB chunk — code-split Monaco/language
  workers (`vite.config` `manualChunks`).

**Effort:** Ongoing. **Risk:** Low.

---

## Suggested sequencing

```
Phase 5 (CI + harness)  ──►  Phase 1 (raw engine)  ──►  Phase 4 (correctness, mostly free after 1)
        │                          │
        └──►  Phase 2 (viewer)  ◄──┘ (needs harness)  ──►  Phase 3 (scale)  ──►  Phase 6 (parity/polish)
```

Start with **Phase 5** so every later change is gated. Then **Phase 1** (the trust gap that
most distinguishes Pry from Burp), which also makes most of **Phase 4** fall out for free.
**Phase 2** once the component harness exists to verify it. **Phase 3** and **Phase 6** as
capacity allows.

Each phase is independently shippable and leaves `main` releasable.
