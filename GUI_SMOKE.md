# Pry GUI Smoke Test

Manual checklist to confirm the desktop GUI (`pry-gui`) works end-to-end. The CLI,
proxy, scanner, session-handling and settings logic are covered by automated tests
(`make test`, `make verify-evidence`); this document covers the parts that require a
running desktop app and a live browser — i.e. visual rendering and live wiring.

## Build & launch

```bash
make build-gui          # builds build/pry-gui (auto-detects webkit version)
./build/pry-gui         # or: make install-gui  then launch from the app menu
```

Expected: the window opens, the tool sidebar lists Proxy, Intruder, Repeater, Decoder,
Scanner, Comparer, Sequencer, Crawler, Macro, Tracker, Report, DOM, Extensions, AI,
Collaborator, Project, Settings. Status bar shows the proxy address/port.

---

## 1. Proxy + HTTP history view modes

1. Settings → Proxy: confirm the **Port/Address prefill matches your configured default**
   (this is `proxy_addr`/`proxy_port` — wired so the start control reflects the setting).
2. Start the proxy; configure your browser to use it; import the CA (Settings → Certificates).
3. Browse an HTTPS site → entries appear in **Proxy → HTTP history**.
4. Select an entry and confirm every tab renders. **Request:** Pretty, Raw, Hex, Headers,
   Params. **Response:** Pretty, Raw, Hex, Render, Headers, Cookies.
   - **Expected:** all tabs show content; no blank panes; Hex shows an offset/hex/ASCII dump
     of the real bytes; Headers and Params are tables; Cookies lists each `Set-Cookie` with
     its Secure / HttpOnly / SameSite flags.
   - Select text in the response, then let more traffic arrive: the selection and scroll
     position must stay put.
5. Send the entry to **Repeater**. Edit a value in the **Params** tab and a header in the
   **Headers** tab; switch to **Raw** and confirm only those parts of the request changed.
   Change the body and send: with **Update Content-Length** on, the header matches the body.

## 2. Settings → Display

- **Font Size:** change it, Save → all Monaco editors immediately use the new size (no restart).
- **Show Timestamps:** toggle off → the HTTP history **Time** column disappears; on → returns.
- **Auto Scroll:** enable → with live traffic, the history follows the newest row.

## 3. Settings → Intercept

- Set **Intercept Requests** on and Save, restart proxy → interception is **on at start**.
- Add a **request filter rule** (e.g. method `POST`, host `example.com`) → only matching
  requests are held in the intercept queue; others pass through.

## 4. Settings → Network

- **DNS Mode = custom**, **Custom DNS = 1.1.1.1**, Save, (re)start proxy → traffic resolves
  via that server (verify with a host only that resolver knows, or check it still browses).

## 5. Settings → Sessions

- **Cookie Jar** on → the proxy maintains cookies across requests that lack a Cookie header.
- **Session Tokens** (e.g. `sid`, `csrf`): open any request's **Params** tab;
  a parameter whose name matches is tagged with a **`session` badge** and highlighted row.
- **Session Handling Rules** (requires **Macro Execution** on):
  1. Create a login macro: `pry macro record --name login --host <target>` (or Macro tool),
     so it lives in `~/.pry/macros`.
  2. Settings → Sessions → **Add Rule**: scope `.*`, macro = your login macro,
     run-when `on_invalid_session`; enable **Retry on 401/403**; Save Session Rules.
  3. Browse a protected page that 401s → the proxy runs the macro and retries → page loads.
  - **Expected:** the protected request succeeds after auto re-auth (mirrors the automated
    `TestSessionHandlingE2E`).

## 6. Decoder

- Decoder tool → encode/decode with **morse** and **decimal** (new) plus base64/hex/etc.
  - **Expected:** `morse` of `SOS` = `... --- ...`; `decimal` of `Pry` = `80 114 121`.

## 7. Sequencer

- Capture/analyze tokens → the report shows FIPS tests **and a Monte Carlo π** panel
  (estimate, error %, pass/fail).

## 8. Site Map (Target)

- Select a sitemap entry → Request and Response panes show the same tabs as HTTP history
  (Pretty/Raw/Hex/Headers plus Params or Render/Cookies), next to the Inspector pane.

## 9. Scanner

- Scan a target → findings populate; selecting a finding shows the evidence request/response
  with all view modes. (Logic covered by `internal/scanner` tests + `make verify-evidence`.)

## 10. Tracker / Report / Extensions

- **Tracker:** if `tracker_auto_open` is set, the DB opens on launch; `tracker_severity_filter`
  pre-applies; add/list/export issues.
- **Report:** template + executive-summary toggle reflect Settings; export honors
  `report_output_dir` as the default save location.
- **Extensions:** `extensions_dirs` are loaded on launch; with `extensions_auto_update` on and a
  marketplace URL set, newer versions are fetched in the background.

---

## Pass criteria

Every panel renders without blank/error states, and each setting above produces the
described effect in the running app. Report any deviation with the tool, the setting, and
the observed vs expected behavior.
