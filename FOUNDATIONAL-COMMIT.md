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

## Regression guards

The HTTP-message parse/prettify/header logic that historically regressed when
reimplemented per-component is consolidated into shared utilities and covered by
unit tests so the same regressions cannot silently return:

- `gui/frontend/src/utils/copyAs.ts` — `parseRawRequest`, `updateUrlInRaw`,
  `changeMethodInRaw`, `extractUrlFromRaw`, `getHeaderLines`
  (tests: `copyAs.test.ts`)
- `gui/frontend/src/utils/decodeBody.ts` — `decodeBody`, `prettifyHttpMessage`,
  `showNonPrintable`, `toHex` (tests: `decodeBody.test.ts`)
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

## Purpose

1. Identify the last known-good state of the codebase.
2. Provide a git reference point for reverting if future changes regress.
3. Point at the tests that lock the previously fragile behavior.
