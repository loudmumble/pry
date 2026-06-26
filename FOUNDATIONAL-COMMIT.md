# Stability Baseline

This file tracks the known-good baseline of the Pry project and the status of
historically recurring issues.

## Status

The **URL Parameter Truncation** bug (GET request query strings being dropped
from the request/URL display in Proxy, Repeater, and Intruder) is **fixed**. It
was a backend issue (`req.URL.Path` strips the query) resolved by deriving the
displayed path from `RawQuery`, and is now locked by tests:

- Go: `TestParseHTTPTemplate_PreservesQuery` (`internal/proxy/intruder_test.go`)
- TS: `parseRawRequest`/`extractUrlFromRaw` query cases (`gui/frontend/src/utils/copyAs.test.ts`)

The **Repeater response-head omission** bug (the Raw response tab rendered the
body alone, dropping the status line + headers — so a JSON body looked like the
whole response) is **fixed**. Cause: the Repeater built its response view inline
from the body field instead of reconstructing the full message. Resolved by a
single shared `buildRawHttpResponse()` used by every Repeater response tab, with
`StatusText`/`Protocol` now threaded from the backend so the status line is
accurate (`HTTP/2 200 OK`, not a hardcoded `HTTP/1.1`). Locked by
`buildRawHttpResponse` tests in `decodeBody.test.ts`.

## Regression guards

The HTTP-message parse/prettify/header logic that historically regressed when
reimplemented per-component is consolidated into shared utilities and covered by
unit tests so the same regressions cannot silently return:

- `gui/frontend/src/utils/copyAs.ts` — `parseRawRequest`, `updateUrlInRaw`,
  `changeMethodInRaw`, `extractUrlFromRaw`, `getHeaderLines`
  (tests: `copyAs.test.ts`)
- `gui/frontend/src/utils/decodeBody.ts` — `decodeBody`, `prettifyHttpMessage`,
  `buildRawHttpResponse`, `showNonPrintable`, `toHex` (tests: `decodeBody.test.ts`).
  Response views MUST derive their string from `buildRawHttpResponse` — never
  render `response.body` directly, or the status line + headers go missing again.
- `internal/proxy/intruder.go` — `buildIntruderHeaders`, `ParseHTTPTemplate`,
  `FillTemplate`, deterministic result IDs (tests: `intruder_test.go`)

Run the guards with `make test` (Go) and `npm test` (in `gui/frontend`).

## End-to-end evidence (rc-v1)

Beyond the unit guards above, live-behavior features are locked by end-to-end
tests and reproducible via `make verify-evidence` (writes per-feature verbose
output to `./evidence/` and fails if any suite fails):

- Session handling re-auth: `TestSessionHandlingE2E` (`internal/macro`) — 401 →
  run login macro → retry → 200.
- Custom DNS resolution: `TestCustomDNSResolution` (`internal/proxy`) — stub DNS
  server proves resolution routes through the configured server.
- Cookie jar, intercept filter rules, round-trip session hook (`internal/proxy`).
- File traffic logging + rotation (`internal/logger`).
- Monte Carlo sequencer, morse/decimal encodings, tracker add/export, macro
  list/record, extension update-diff, macro cookie-jar persistence.

For desktop-only/live-browser verification, follow `GUI_SMOKE.md`.

## v1.0.3 — settings-wiring audit + TurboIntruder

Every field of `AppSettings` (~54) was traced end-to-end to the behaviour it
claims to control. Result: all are genuinely wired — Go-consumed settings reach
their tool (e.g. `CookieJar`→`SetCookieJarEnabled`, `DNSMode`→custom resolver,
`Log*`→`logger.SetFileOutput`, `Scan*`→scan config, filter rules→intercept), and
UI/tool-default settings are applied frontend-side in `App.tsx` + their component
(`font_size`→Monaco, `intruder_*`→intruder store, `crawler_*`→crawler, etc.).
The one defect found — `SSLVerify` ignored by the Repeater (`proxy.Repeat`
hardcoded skip-verify) — was fixed and locked by `TestRepeatVerifyTLS`.

**TurboIntruder** is a single engine (`gui/internal/turbo`) with three *genuine*
modes: `http1_threaded` (raw-socket keep-alive throughput), `http1_last_byte`
(last-byte synchronization race), `http2_single_packet` (real h2 multiplexed
single-packet attack). The earlier duplicate `proxy.RunTurboIntruder` was removed.
Guards: `gui/internal/turbo/engine_test.go`.

## Purpose

1. Identify the last known-good state of the codebase.
2. Provide a git reference point for reverting if future changes regress.
3. Point at the tests that lock the previously fragile behavior.
