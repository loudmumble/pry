# Bug Bounty Hunter Guide

Welcome to the Pry Bug Bounty program. This guide will help you set up and run effective bounty hunts with zero false positives.

## Quick Start Guide

### 1. Setup Target
Go to the **Targets** tab, click **Add Target**, and fill in:
* **Name + URLs**: Seed URLs for crawling.
* **Platform + Program**: HackerOne/Bugcrowd/Hackenproof + program slug.
* **Scope**: In-scope regex patterns (one per line). Out-of-scope too.
* **Auth Profiles**: Bearer tokens or cookies from your logged-in session.
* **Custom Headers**: Set in Platforms tab (most programs require `X-Bug-Bounty` header).

### 2. Configure Platform
Go to the **Platforms** tab, click **Configure**, and enter your API key and username.
Alternatively, set environment variables:
* `PRY_HACKERONE_API_KEY`
* `PRY_BUGCROWD_API_KEY`

Custom identification headers go in platform config — they're injected into all requests.

### 3. Hunt
* **Option A**: Targets tab &rarr; select target &rarr; pick scan profile + critique toggle &rarr; **Start Hunt**
* **Option B**: Hunt tab &rarr; select target from dropdown &rarr; configure &rarr; **Hunt**

#### The 8-Step Loop:
1. **Recon**: Crawl target, discover endpoints.
2. **Hypothesis**: AI generates attack theories.
3. **Explore**: AI sends targeted payloads.
4. **Scan**: 127-check vulnerability scanner.
5. **Validate**: Deterministic proof (zero FP).
6. **Critique**: Independent AI reproduction (Carlini-style).
7. **Report**: Format for platform.
8. **Submit**: Human review first.

### 4. Review + Validate
After hunt completes, check **Hunt tab** for summary stats.
To re-validate a finding: **Validation tab** &rarr; paste finding JSON &rarr; **Run Validators**.
**Validated = real.** If the validator says confirmed with 100% confidence, it has deterministic proof.

### 5. Scan Profiles
| Profile | Checks | Best For |
| :--- | :--- | :--- |
| **quick** | 16 | Fast first pass, easy wins |
| **normal** | 49 | Balanced coverage |
| **deep** | all | Maximum coverage (slower) |
| **api** | 35 | REST/GraphQL APIs |
| **passive** | 15 | Response-only, no active requests |

### 6. Golden Rules
* ✅ **Always enable critique** for real submissions — it's your false-positive safety net.
* ⚠️ **Check scope BEFORE hunting** — out-of-scope = ban.
* 🔑 **Set custom headers** — platforms require identification on traffic.
* 🛡️ **Review before submit** — the tool finds, YOU verify and submit.
* ⚡ **Quick first, then deep** — find easy wins, then dig deeper.
* 🏆 **Volume beats perfection** — scan many programs, submit only validated findings.

## Bounty Strategy & ROI Maximization

### Typical Bug Bounty Payouts
| Severity | HackerOne | Bugcrowd | Pry Strength |
| :--- | :--- | :--- | :--- |
| **Critical** | $5K-$50K+ | $5K-$30K | RCE, SQLi, Auth bypass validators |
| **High** | $2K-$15K | $2K-$10K | SSRF, XSS, IDOR validators |
| **Medium** | $500-$5K | $500-$3K | Open redirect, cache poison validators |
| **Low** | $100-$1K | $100-$500 | Info disclosure, misconfig |

### Tier 1 — Highest Hit Rate (Start Here)
* **Wide-scope web apps**: Programs with `*.target.com` scope. Pry crawls broadly, AI generates hypotheses across the full surface.
* **Open redirect programs**: Many programs pay $200-$1K. Pry's redirect validator is 100% accurate.
* **API-heavy targets**: REST/GraphQL with documented endpoints. Use `api` profile + GraphQL Raider + IDOR validator.
* **HackerOne Managed programs**: Clearer scope, faster triage, consistent payouts.

### Tier 2 — Higher Payouts, More Effort
* **Auth testing with test accounts**: If program provides accounts, Pry's 3-way comparison (admin/user/unauth) finds BOLA/IDOR.
* **WordPress/CMS sites**: CMS Scanner fingerprints the stack, scanner tests CMS-specific vulns.
* **JWT-authenticated apps**: JWT Editor tests 7 attack types. `alg:none` and key confusion are high-value findings.

### Tier 3 — Big Payouts, Expert Level
* **Request smuggling**: Rare, high-impact ($10K-$50K). Request Smuggler extension tests CL.TE, TE.CL, H2 desync.
* **SSRF to cloud metadata**: $5K-$25K. SSRF validator + Interactsh OOB.
* **Race conditions in financial ops**: Turbo Intruder double-spend template. $10K-$50K.

### ROI Optimization — Time vs Money
* **Speed Run strategy**: Scan 10 programs with `quick` profile (30 min each). Submit easy wins. Volume beats depth.
* **Deep Dive strategy**: Pick 1-2 high-bounty programs. Run `deep` + AI hypothesis. Find the bugs others miss.

### Pre-Submission Checklist
* [ ] Validator says **validated: true** with confidence &ge; 95%
* [ ] Critique agent confirmed (if enabled)
* [ ] Finding is **in scope** for the program
* [ ] PoC is **reproducible** (test manually in browser)
* [ ] Impact is **clearly stated** (what can an attacker DO?)
* [ ] **Custom headers** were set during testing
* [ ] Not a **duplicate** — check program's disclosed reports
* [ ] Report includes: title, severity, steps, PoC, impact, remediation

---
*XBOW architecture: zero false positives via deterministic validation*
*Carlini critique: independent reproduction catches correlated errors*
