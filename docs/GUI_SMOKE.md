# Pry GUI Smoke Test Checklist

Use this checklist before tagging a release to verify all core desktop workflows end-to-end.

## 1. Proxy & Traffic Capture
- [ ] Start proxy on `127.0.0.1:8888`; verify status bar shows running.
- [ ] Send HTTP and HTTPS requests through proxy; verify entries appear live in **Proxy → HTTP History**.
- [ ] Toggle **Intercept** on, verify request queues in **Proxy → Intercept**, edit a header, and **Forward**.
- [ ] Toggle **In-scope only** filter in HTTP History after adding an include and exclude rule; verify excluded hosts are hidden.
- [ ] Configure a Hostname Override and Invisible Proxy toggle in **Proxy → Options → Network Fidelity**, restart proxy, and verify settings persist.

## 2. Context Menus & Send-To Flows
- [ ] Right-click a request in HTTP History → **Send to Repeater**, **Send to Intruder**, **Send to Scanner**, **Copy as cURL**.
- [ ] Right-click text inside Repeater / Decoder editors → **Cut / Copy / Paste / Select All / Send to Decoder**.

## 3. Repeater, Intruder & AuthZ
- [ ] Send a request in **Repeater** (HTTP/1.1 and HTTP/2); verify response headers, body, and timing render.
- [ ] Group 2+ Repeater tabs and execute **Send Group** (sequential and parallel).
- [ ] Run a small **Intruder** Sniper attack and cancel mid-flight; verify clean stop with no crashes.
- [ ] Run an **AuthZ Matrix** comparison across 2 roles; verify live streaming rows and diff verdicts.

## 4. Scanner, Verification & Passive Discovery
- [ ] Run an active scan from **Scanner**; verify progress updates, findings stream live, and failed targets report `failed` status.
- [ ] Open a finding → click **Re-verify finding live** → verify `VERIFIED` / `NOT REPRODUCED` badge binds to the selected finding.
- [ ] Open **Scanner → Discovered Assets**; verify passively harvested params/endpoints appear, **Copy Params** works, and **Params → Intruder** populates Intruder.

## 5. Navigation, Dashboard, AI & Project
- [ ] Open **Command Palette** (`Ctrl+K` / `Cmd+K`), navigate with arrow keys to **Project**, **AuthZ**, **AI**, and **Browser**.
- [ ] Verify **Dashboard** shows newest requests first, time-bucketed activity chart, and clicking a Live Finding navigates to **Scanner**.
- [ ] Save and reopen a `.pry` project file; verify history, findings, scope, and discovered assets restore cleanly.
