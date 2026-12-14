import { useState, useEffect, useRef, useCallback, useMemo } from 'react'
import clsx from 'clsx'
import {
  Trophy, Plus, Trash2, Play, Square, Shield, Globe, CheckCircle2, XCircle,
  AlertTriangle, Zap, RefreshCw, Search, Edit3, Save, Key, Star, 
  Lock, Crosshair, Box, ChevronDown, ChevronRight, Settings2,
  HelpCircle, X, DollarSign, TrendingUp, Target, Clock, ArrowRight, Download,
  Copy, FileText, ListChecks,
} from 'lucide-react'
import { useBountyStore, BountyTab, BountyTarget, BountyAuthProfile, BountyFinding, BountyReportView, BountyHuntResult, BountyHuntPlan } from '../../store/bountyStore'
import { useToastStore } from '../../store/toastStore'
import { useAiStore } from '../../store/aiStore'
import { ProviderDropdown, ModelDropdown } from '../Common/AiDropdowns'
import { fetchModelChoices, isAutoModel, autoFor, type ModelChoices, type ModelRole } from '../../utils/aiModels'
import { writeClipboard } from '../../utils/clipboard'
import type { BountyRoleModel } from '../../store/bountyStore'

/** Asks the backend which provider and concrete model each role would use now. */
async function resolveBountyRoles(): Promise<BountyRoleModel[] | null> {
  const app = (window as unknown as { go?: { main?: { App?: { BountyResolveModelRoles?: () => Promise<BountyRoleModel[]> } } } }).go?.main?.App
  if (!app?.BountyResolveModelRoles) return null
  try {
    return (await app.BountyResolveModelRoles()) || []
  } catch {
    return null
  }
}

/**
 * Live model list for one role. provider "" means the role's default (the
 * active AI provider), whose models are listed.
 */
function useRoleModels(provider: string, role: ModelRole, activeProvider: string) {
  const [choices, setChoices] = useState<ModelChoices>({ models: [], auto: '' })
  const effective = provider || activeProvider
  const refresh = useCallback(async () => {
    if (!effective) { setChoices({ models: [], auto: '', error: 'No AI provider configured — add one in Settings → AI' }); return }
    setChoices(await fetchModelChoices(effective, role, true))
  }, [effective, role])
  useEffect(() => { void refresh() }, [refresh])
  return { ...choices, refresh }
}

// ═══════════════════════════════════════════════════════════════════════
// MAIN BOUNTY TOOL
// ═══════════════════════════════════════════════════════════════════════

export function BountyTool() {
  const { activeTab, setActiveTab, huntRunning, huntStopping, loadTargets, loadPlatforms, loadHuntConfig, subscribe, syncHuntStatus } = useBountyStore()
  const [showGuide, setShowGuide] = useState(false)
  const [showStrategy, setShowStrategy] = useState(false)
  useEffect(() => {
    subscribe()
    loadTargets(); loadPlatforms(); loadHuntConfig()
    // Pick up a hunt that started or finished while this tool was not on screen.
    void syncHuntStatus()
  }, [loadTargets, loadPlatforms, loadHuntConfig, subscribe, syncHuntStatus])

  const tabs: { id: BountyTab; label: string; icon: React.ReactNode }[] = [
    { id: 'targets', label: 'Targets', icon: <Globe size={13} /> },
    { id: 'hunt', label: 'Hunt', icon: <Zap size={13} /> },
    { id: 'models', label: 'Models', icon: <Settings2 size={13} /> },
    { id: 'validation', label: 'Validation', icon: <Shield size={13} /> },
    { id: 'platforms', label: 'Platforms', icon: <Trophy size={13} /> },
  ]

  var activeOverlay: string | null = null
  if (showGuide) activeOverlay = 'guide'
  if (showStrategy) activeOverlay = 'strategy'

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      <div className="flex items-center gap-0 border-b border-burp-border bg-burp-panel shrink-0">
        {tabs.map((tab) => (
          <button key={tab.id} onClick={() => { setActiveTab(tab.id); setShowGuide(false); setShowStrategy(false) }} className={clsx('tool-tab flex items-center gap-1.5', activeTab === tab.id && !activeOverlay && 'active')}>{tab.icon}{tab.label}</button>
        ))}
        <div className="flex-1" />
        {huntRunning && <span className="flex items-center gap-1 px-2 text-xs text-yellow-400 animate-pulse"><RefreshCw size={12} className="animate-spin" />{huntStopping ? 'Stopping...' : 'Hunting...'}</span>}
        <button onClick={() => { setShowStrategy(!showStrategy); setShowGuide(false) }} className={clsx(
          'flex items-center gap-1 px-2 py-1 text-xs rounded transition-colors',
          showStrategy ? 'bg-green-600 text-white' : 'text-green-400 hover:text-green-300'
        )} title="Bounty Strategy & ROI Guide">
          <DollarSign size={14} />
        </button>
        <button onClick={() => { setShowGuide(!showGuide); setShowStrategy(false) }} className={clsx(
          'flex items-center gap-1 px-2 py-1 text-xs rounded transition-colors mr-1',
          showGuide ? 'bg-burp-accent text-white' : 'text-burp-text-muted hover:text-burp-text'
        )} title="Quick Start Guide">
          <HelpCircle size={14} />
        </button>
      </div>
      <div className="flex-1 overflow-hidden">
        {showStrategy ? <StrategyPanel onClose={() => setShowStrategy(false)} /> :
         showGuide ? <GuidePanel onClose={() => setShowGuide(false)} /> : (
          <>
            {activeTab === 'targets' && <TargetsPanel />}
            {activeTab === 'hunt' && <HuntPanel />}
            {activeTab === 'models' && <ModelsPanel />}
            {activeTab === 'validation' && <ValidationPanel />}
            {activeTab === 'platforms' && <PlatformsPanel />}
          </>
        )}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// GUIDE PANEL — In-app quick reference
// ═══════════════════════════════════════════════════════════════════════

function GuidePanel({ onClose }: { onClose: () => void }) {
  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-4 text-xs">
      <div className="mx-auto space-y-4" style={{ maxWidth: '128rem' }}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-bold text-burp-text-bright">
            <Trophy size={16} className="text-burp-accent" />
            Bounty Hunter Quick Start Guide
          </div>
          <button onClick={onClose} className="burp-btn p-1"><X size={14} /></button>
        </div>

        <GuideSection num="1" title="Setup Target" color="text-blue-400">
          <p><b>Targets tab</b> &rarr; Add Target &rarr; fill in:</p>
          <ul className="ml-4 list-disc space-y-0.5">
            <li><b>Name + URLs</b> &mdash; seed URLs for crawling</li>
            <li><b>Platform + Program</b> &mdash; HackerOne/Bugcrowd/Hackenproof + program slug</li>
            <li><b>Scope</b> &mdash; in-scope regex patterns (one per line). Out-of-scope too.</li>
            <li><b>Auth profiles</b> &mdash; bearer tokens or cookies from your logged-in session</li>
            <li><b>Custom headers</b> &mdash; set in Platforms tab (most programs require X-Bug-Bounty header)</li>
          </ul>
        </GuideSection>

        <GuideSection num="2" title="Configure Platform" color="text-purple-400">
          <p><b>Platforms tab</b> &rarr; Configure &rarr; enter API key + username.</p>
          <p>Or set env vars: <code className="text-burp-accent">PRY_HACKERONE_API_KEY</code>, <code className="text-burp-accent">PRY_BUGCROWD_API_KEY</code></p>
          <p>Custom identification headers go in platform config &mdash; they're injected into all requests.</p>
        </GuideSection>

        <GuideSection num="3" title="Hunt" color="text-green-400">
          <p><b>Option A:</b> Targets tab &rarr; select target &rarr; pick scan profile + critique toggle &rarr; <b>Start Hunt</b></p>
          <p><b>Option B:</b> Hunt tab &rarr; select target from dropdown &rarr; configure &rarr; Hunt</p>
          <div className="mt-1 p-2 bg-burp-bg rounded border border-burp-border">
            <p className="font-semibold text-burp-text-bright mb-1">The 8-Step Loop:</p>
            <ol className="ml-4 list-decimal space-y-0.5">
              <li><span className="text-blue-400">Recon</span> &mdash; crawl target, discover endpoints</li>
              <li><span className="text-purple-400">Hypothesis</span> &mdash; AI generates attack theories</li>
              <li><span className="text-cyan-400">Explore</span> &mdash; AI sends targeted payloads</li>
              <li><span className="text-yellow-400">Scan</span> &mdash; 127-check vulnerability scanner</li>
              <li><span className="text-green-400">Validate</span> &mdash; deterministic proof (zero FP)</li>
              <li><span className="text-orange-400">Critique</span> &mdash; independent AI reproduction</li>
              <li><span className="text-pink-400">Report</span> &mdash; format for platform</li>
              <li>Submit &mdash; human review first (unless auto-submit)</li>
            </ol>
          </div>
        </GuideSection>

        <GuideSection num="4" title="Review + Validate" color="text-yellow-400">
          <p>After hunt completes, check <b>Hunt tab</b> for summary stats.</p>
          <p>To re-validate a finding: <b>Validation tab</b> &rarr; paste finding JSON &rarr; Run Validators.</p>
          <p><b>Validated = real.</b> If the validator says confirmed with 100% confidence, it has deterministic proof.</p>
        </GuideSection>

        <GuideSection num="5" title="Scan Profiles" color="text-cyan-400">
          <table className="w-full mt-1">
            <thead><tr className="text-left text-burp-text-muted"><th className="pr-2">Profile</th><th className="pr-2">Checks</th><th>Best For</th></tr></thead>
            <tbody className="text-burp-text">
              <tr><td className="pr-2 font-semibold">quick</td><td className="pr-2">16</td><td>Fast first pass, easy wins</td></tr>
              <tr><td className="pr-2 font-semibold">normal</td><td className="pr-2">49</td><td>Balanced coverage</td></tr>
              <tr><td className="pr-2 font-semibold">deep</td><td className="pr-2">all</td><td>Maximum coverage (slower)</td></tr>
              <tr><td className="pr-2 font-semibold">api</td><td className="pr-2">35</td><td>REST/GraphQL APIs</td></tr>
              <tr><td className="pr-2 font-semibold">passive</td><td className="pr-2">15</td><td>Response-only, no active requests</td></tr>
            </tbody>
          </table>
        </GuideSection>

        <GuideSection num="6" title="Golden Rules" color="text-red-400">
          <ul className="ml-4 space-y-1">
            <li><CheckCircle2 size={10} className="inline text-green-400 mr-1" /><b>Always enable critique</b> for real submissions &mdash; it's your false-positive safety net</li>
            <li><AlertTriangle size={10} className="inline text-yellow-400 mr-1" /><b>Check scope BEFORE hunting</b> &mdash; out-of-scope = ban</li>
            <li><Key size={10} className="inline text-burp-accent mr-1" /><b>Set custom headers</b> &mdash; platforms require identification on traffic</li>
            <li><Shield size={10} className="inline text-blue-400 mr-1" /><b>Review before submit</b> &mdash; the tool finds, YOU verify and submit</li>
            <li><Zap size={10} className="inline text-yellow-400 mr-1" /><b>Quick first, then deep</b> &mdash; find easy wins, then dig deeper</li>
            <li><Trophy size={10} className="inline text-burp-accent mr-1" /><b>Volume beats perfection</b> &mdash; scan many programs, submit only validated findings</li>
          </ul>
        </GuideSection>

        <GuideSection num="7" title="Optimal Workflow" color="text-burp-accent">
          <div className="font-mono text-[10px] p-2 bg-burp-bg rounded border border-burp-border space-y-0.5">
            <p>1. Add target + scope + auth + custom headers</p>
            <p>2. Quick scan first (find easy wins)</p>
            <p>3. Review findings, validate interesting ones</p>
            <p>4. Deep scan the most promising endpoints</p>
            <p>5. AI hypothesis for creative attack vectors</p>
            <p>6. Critique every finding before reporting</p>
            <p>7. Write clear PoC with validator proof as evidence</p>
            <p>8. Submit, move to next program, repeat</p>
          </div>
        </GuideSection>

        <div className="text-center text-burp-text-muted pt-2 pb-4">
          <p>XBOW architecture: zero false positives via deterministic validation</p>
          <p>Carlini critique: independent reproduction catches correlated errors</p>
          <p className="text-burp-accent font-semibold mt-1">Every submitted finding has proof. Your reputation stays clean.</p>
        </div>
      </div>
    </div>
  )
}

function GuideSection({ num, title, color, children }: { num: string; title: string; color: string; children: React.ReactNode }) {
  return (
    <div className="border border-burp-border rounded bg-burp-panel">
      <div className="flex items-center gap-2 px-3 py-1.5 border-b border-burp-border">
        <span className={clsx('font-bold text-sm', color)}>{num}</span>
        <span className="text-xs font-semibold text-burp-text-bright">{title}</span>
      </div>
      <div className="px-3 py-2 text-burp-text space-y-1">{children}</div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// STRATEGY PANEL — Bounty ROI, target selection, payout optimization
// ═══════════════════════════════════════════════════════════════════════

function StrategyPanel({ onClose }: { onClose: () => void }) {
  return (
    <div className="flex-1 min-h-0 overflow-y-auto p-4 text-xs">
      <div className="mx-auto space-y-4" style={{ maxWidth: '128rem' }}>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-bold text-green-400">
            <DollarSign size={16} />
            Bounty Strategy &amp; ROI Maximization
          </div>
          <button onClick={onClose} className="burp-btn p-1"><X size={14} /></button>
        </div>

        {/* Payout Reference */}
        <div className="border border-green-800 rounded bg-green-900/20 p-3">
          <div className="font-semibold text-green-400 mb-2 flex items-center gap-1"><DollarSign size={12} /> Typical Bug Bounty Payouts</div>
          <table className="w-full">
            <thead><tr className="text-left text-burp-text-muted"><th className="pr-3">Severity</th><th className="pr-3">HackerOne</th><th className="pr-3">Bugcrowd</th><th>Pry Strength</th></tr></thead>
            <tbody className="text-burp-text">
              <tr><td className="pr-3 text-red-400 font-semibold">Critical</td><td className="pr-3">$5K-$50K+</td><td className="pr-3">$5K-$30K</td><td className="text-green-400">RCE, SQLi, Auth bypass validators</td></tr>
              <tr><td className="pr-3 text-orange-400 font-semibold">High</td><td className="pr-3">$2K-$15K</td><td className="pr-3">$2K-$10K</td><td className="text-green-400">SSRF, XSS, IDOR validators</td></tr>
              <tr><td className="pr-3 text-yellow-400 font-semibold">Medium</td><td className="pr-3">$500-$5K</td><td className="pr-3">$500-$3K</td><td className="text-green-400">Open redirect, cache poison validators</td></tr>
              <tr><td className="pr-3 text-blue-400 font-semibold">Low</td><td className="pr-3">$100-$1K</td><td className="pr-3">$100-$500</td><td className="text-burp-text-muted">Info disclosure, misconfig</td></tr>
            </tbody>
          </table>
        </div>

        {/* Tier 1 */}
        <GuideSection num="$" title="Tier 1 — Highest Hit Rate (Start Here)" color="text-green-400">
          <div className="space-y-2">
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-green-400" />
              <div><b>Wide-scope web apps</b> — programs with *.target.com scope. Pry crawls broadly, AI generates hypotheses across the full surface. More endpoints = more findings.</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-green-400" />
              <div><b>Open redirect programs</b> — many programs pay $200-$1K. Pry's redirect validator is 100% accurate. Fast wins while you learn the workflow.</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-green-400" />
              <div><b>API-heavy targets</b> — REST/GraphQL with documented endpoints. Use <code>api</code> profile + GraphQL Raider + IDOR validator. IDOR on APIs = $2K-$10K.</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-green-400" />
              <div><b>HackerOne Managed programs</b> — clearer scope, faster triage, consistent payouts. Less wasted time.</div>
            </div>
          </div>
        </GuideSection>

        {/* Tier 2 */}
        <GuideSection num="$$" title="Tier 2 — Higher Payouts, More Effort" color="text-yellow-400">
          <div className="space-y-2">
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-yellow-400" />
              <div><b>Auth testing with test accounts</b> — if program provides accounts, Pry's 3-way comparison (admin/user/unauth) finds BOLA/IDOR. These pay $5K-$15K.</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-yellow-400" />
              <div><b>WordPress/CMS sites</b> — CMS Scanner fingerprints the stack, scanner tests CMS-specific vulns. Plugin vulns are common and pay well.</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-yellow-400" />
              <div><b>JWT-authenticated apps</b> — JWT Editor tests 7 attack types. alg:none and key confusion are $5K-$20K findings when confirmed.</div>
            </div>
          </div>
        </GuideSection>

        {/* Tier 3 */}
        <GuideSection num="$$$" title="Tier 3 — Big Payouts, Expert Level" color="text-burp-accent">
          <div className="space-y-2">
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-burp-accent" />
              <div><b>Request smuggling</b> — rare, high-impact, $10K-$50K. Request Smuggler extension tests CL.TE, TE.CL, H2 desync. Need multi-tier targets (CDN + origin).</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-burp-accent" />
              <div><b>SSRF to cloud metadata</b> — $5K-$25K. SSRF validator + Interactsh OOB. Target apps that fetch user-provided URLs.</div>
            </div>
            <div className="flex gap-2">
              <Target size={12} className="shrink-0 mt-0.5 text-burp-accent" />
              <div><b>Race conditions in financial ops</b> — Turbo Intruder double-spend template. $10K-$50K. Target payment/transfer/coupon endpoints.</div>
            </div>
          </div>
        </GuideSection>

        {/* What to avoid */}
        <GuideSection num="!" title="Avoid Initially" color="text-red-400">
          <ul className="ml-4 list-disc space-y-0.5">
            <li>Mobile-only programs (Pry is web-focused)</li>
            <li>VPN/special-network targets (complicates setup)</li>
            <li>Very narrow scope (single endpoint) — Pry's value is at scale</li>
            <li>No-bounty programs — not worth the time while learning</li>
            <li>Programs with slow triage (&gt;30 days) — cash flow matters</li>
          </ul>
        </GuideSection>

        {/* ROI Optimization */}
        <GuideSection num="%" title="ROI Optimization — Time vs Money" color="text-cyan-400">
          <div className="space-y-2">
            <div className="flex gap-2">
              <Clock size={12} className="shrink-0 mt-0.5 text-cyan-400" />
              <div><b>Speed Run strategy</b> — scan 10 programs with <code>quick</code> profile (30 min each). Submit easy wins. Move on. Volume beats depth early on.</div>
            </div>
            <div className="flex gap-2">
              <TrendingUp size={12} className="shrink-0 mt-0.5 text-cyan-400" />
              <div><b>Deep Dive strategy</b> — pick 1-2 high-bounty programs. Run <code>deep</code> + AI hypothesis. Spend days. Find the bugs others miss. Higher individual payouts.</div>
            </div>
            <div className="flex gap-2">
              <ArrowRight size={12} className="shrink-0 mt-0.5 text-cyan-400" />
              <div><b>Recommended progression</b>: Speed Run first (build reputation + cash flow) → Deep Dive on programs you know well → Specialize in vuln types you're strongest at.</div>
            </div>
          </div>
        </GuideSection>

        {/* Pry-specific advantages */}
        <GuideSection num="*" title="Pry's Competitive Edge" color="text-purple-400">
          <div className="space-y-2">
            <div className="flex gap-2">
              <Shield size={12} className="shrink-0 mt-0.5 text-purple-400" />
              <div><b>Zero false positives</b> — deterministic validators mean every submission has proof. Your signal score stays high → better program invitations → higher payouts.</div>
            </div>
            <div className="flex gap-2">
              <Zap size={12} className="shrink-0 mt-0.5 text-purple-400" />
              <div><b>AI hypothesis generation</b> — finds attack angles humans miss. The orchestrator model reasons about the whole attack surface, not just individual params.</div>
            </div>
            <div className="flex gap-2">
              <Trophy size={12} className="shrink-0 mt-0.5 text-purple-400" />
              <div><b>43 extensions</b> — Burp Pro-level testing without the $449/year license. Every extension's context menu works from right-click in proxy history.</div>
            </div>
            <div className="flex gap-2">
              <CheckCircle2 size={12} className="shrink-0 mt-0.5 text-purple-400" />
              <div><b>Critique agent</b> — independent AI reproduction catches the false positives that would damage your reputation. Different model family = uncorrelated errors.</div>
            </div>
          </div>
        </GuideSection>

        {/* Pre-submission checklist */}
        <div className="border border-burp-accent rounded bg-burp-accent/10 p-3">
          <div className="font-semibold text-burp-accent mb-2">Pre-Submission Checklist</div>
          <div className="space-y-1 text-burp-text">
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> Validator says <b>validated: true</b> with confidence &ge; 95%</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> Critique agent confirmed (if enabled)</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> Finding is <b>in scope</b> for the program</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> PoC is <b>reproducible</b> (test manually in browser)</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> Impact is <b>clearly stated</b> (what can an attacker DO?)</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> <b>Custom headers</b> were set during testing</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> Not a <b>duplicate</b> — check program's disclosed reports</div>
            <div><CheckCircle2 size={10} className="inline text-green-400 mr-1" /> Report includes: title, severity, steps, PoC, impact, remediation</div>
          </div>
        </div>

        <div className="text-center text-burp-text-muted pt-2 pb-4">
          <p className="text-green-400 font-semibold">Your reputation is your most valuable asset.</p>
          <p>Zero FP submissions → high signal score → program invitations → bigger bounties.</p>
        </div>
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// TARGETS PANEL — Full editing with scope, auth, Docker, source
// ═══════════════════════════════════════════════════════════════════════

/** Non-empty, trimmed lines of a textarea. */
function lines(text: string): string[] {
  return text.split('\n').map((l) => l.trim()).filter(Boolean)
}

/** Scope patterns are regular expressions; one that does not compile is
 *  skipped by the scope check, which silently changes what is in scope. */
function firstInvalidPattern(patterns: string[]): string | null {
  for (const p of patterns) {
    try { new RegExp(p) } catch { return p }
  }
  return null
}

const emptyAuth: BountyAuthProfile = { name: '', type: 'bearer', headers: {}, token: '', username: '', password: '' }

function TargetsPanel() {
  const { targets, selectedTarget, loadTargets, addTarget, updateTarget, deleteTarget, selectTarget } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const [showAdd, setShowAdd] = useState(false)
  const [editing, setEditing] = useState(false)
  const [form, setForm] = useState({ name: '', type: 'web', platform: 'hackerone', program: '', urls: '', notes: '', inScope: '', outOfScope: '', rules: '', dockerImage: '', sourcePath: '' })
  const [authProfiles, setAuthProfiles] = useState<BountyAuthProfile[]>([])

  const resetForm = () => { setForm({ name: '', type: 'web', platform: 'hackerone', program: '', urls: '', notes: '', inScope: '', outOfScope: '', rules: '', dockerImage: '', sourcePath: '' }); setAuthProfiles([]) }

  const handleAdd = async () => {
    if (!form.name.trim() || !form.urls.trim()) { toast('Name and URLs required', 'warn'); return }
    const urls = lines(form.urls)
    const badPattern = firstInvalidPattern([...lines(form.inScope), ...lines(form.outOfScope)])
    if (badPattern) { toast(`Scope pattern is not a valid regular expression: ${badPattern}`, 'error'); return }
    try {
      const knownIds = new Set(useBountyStore.getState().targets.map(t => t.id))
      await addTarget(form.name.trim(), form.type, form.platform, form.program, form.notes, urls)
      // The add call only takes the basics; scope, auth and the rest follow in
      // an update. Find the target that was just created by its id — matching
      // on the name wrote the scope onto an older target of the same name and
      // left the new one without any.
      const added = useBountyStore.getState().targets.find(t => !knownIds.has(t.id))
      if (added) {
        await updateTarget({
          ...added,
          in_scope: lines(form.inScope),
          out_of_scope: lines(form.outOfScope),
          rules: form.rules,
          auth_profiles: authProfiles,
          docker_image: form.dockerImage,
          source_path: form.sourcePath,
        })
      }
      toast(`Target "${form.name.trim()}" added`, 'success')
      setShowAdd(false); resetForm()
    } catch (e) {
      toast(`Could not add target: ${e instanceof Error ? e.message : String(e)}`, 'error')
    }
  }

  const startEdit = (t: BountyTarget) => {
    selectTarget(t); setEditing(true)
    setForm({
      name: t.name, type: t.type, platform: t.platform, program: t.program,
      urls: (t.urls || []).join('\n'), notes: t.notes || '',
      inScope: (t.in_scope || []).join('\n'), outOfScope: (t.out_of_scope || []).join('\n'),
      rules: t.rules || '',
      dockerImage: t.docker_image || '', sourcePath: t.source_path || '',
    })
    setAuthProfiles(t.auth_profiles || [])
  }

  const handleSave = async () => {
    if (!selectedTarget) return
    if (!form.name.trim() || lines(form.urls).length === 0) { toast('Name and URLs required', 'warn'); return }
    const badPattern = firstInvalidPattern([...lines(form.inScope), ...lines(form.outOfScope)])
    if (badPattern) { toast(`Scope pattern is not a valid regular expression: ${badPattern}`, 'error'); return }
    try {
      await updateTarget({
        ...selectedTarget, name: form.name.trim(), type: form.type, platform: form.platform, program: form.program,
        urls: lines(form.urls), notes: form.notes,
        in_scope: lines(form.inScope), out_of_scope: lines(form.outOfScope),
        rules: form.rules,
        auth_profiles: authProfiles, docker_image: form.dockerImage, source_path: form.sourcePath,
      })
      toast('Target updated', 'success'); setEditing(false)
    } catch (e) {
      toast(`Could not save target: ${e instanceof Error ? e.message : String(e)}`, 'error')
    }
  }

  const addAuthProfile = () => setAuthProfiles([...authProfiles, { ...emptyAuth, name: `Profile ${authProfiles.length + 1}` }])
  const removeAuthProfile = (i: number) => setAuthProfiles(authProfiles.filter((_, idx) => idx !== i))
  const updateAuthProfile = (i: number, field: string, value: string) => {
    const updated = [...authProfiles]; (updated[i] as unknown as Record<string, unknown>)[field] = value; setAuthProfiles(updated)
  }

  const isEditing = showAdd || editing

  return (
    <div className="flex h-full">
      {/* Left: target list */}
      <div className="w-72 border-r border-burp-border flex flex-col shrink-0">
        <div className="flex items-center gap-1 px-2 py-1.5 border-b border-burp-border bg-burp-panel">
          <button onClick={() => { setShowAdd(true); setEditing(false); resetForm() }} className="burp-btn p-1" title="Add Target"><Plus size={12} /></button>
          <button onClick={loadTargets} className="burp-btn p-1" title="Refresh"><RefreshCw size={12} /></button>
          <span className="text-[10px] text-burp-text-muted ml-auto">{targets.length}</span>
        </div>
        <div className="flex-1 overflow-y-auto">
          {targets.map(t => (
            <div key={t.id} onClick={() => { selectTarget(t); setEditing(false); setShowAdd(false) }} className={clsx(
              'px-2 py-1.5 border-b border-burp-border cursor-pointer hover:bg-burp-panel text-xs',
              selectedTarget?.id === t.id && 'bg-burp-panel'
            )}>
              <div className="flex items-center gap-1.5">
                <span className="text-burp-text-bright font-medium truncate flex-1">{t.name}</span>
                <button onClick={e => { e.stopPropagation(); startEdit(t) }} className="opacity-40 hover:opacity-100"><Edit3 size={10} /></button>
                <button onClick={e => { e.stopPropagation(); deleteTarget(t.id); toast('Deleted', 'info') }} className="opacity-40 hover:opacity-100 text-red-400"><Trash2 size={10} /></button>
              </div>
              <div className="flex items-center gap-1 mt-0.5 text-[10px] text-burp-text-muted">
                <span className="px-1 rounded bg-burp-sidebar">{t.type}</span>
                {t.platform && <span className="text-burp-accent">{t.platform}</span>}
                {(t.auth_profiles?.length || 0) > 0 && <Lock size={8} />}
              </div>
            </div>
          ))}
          {targets.length === 0 && <div className="p-3 text-center text-xs text-burp-text-muted">No targets</div>}
        </div>
      </div>

      {/* Right: detail/edit panel */}
      <div className="flex-1 overflow-y-auto">
        {isEditing ? (
          <div className="p-3 space-y-3 text-xs">
            <div className="flex items-center gap-2 text-burp-text-bright font-semibold">
              {showAdd ? <><Plus size={14} /> Add Target</> : <><Edit3 size={14} /> Edit: {selectedTarget?.name}</>}
            </div>

            {/* Basic info */}
            <Section title="Basic Info" icon={<Globe size={12} />}>
              <div className="grid grid-cols-2 gap-2">
                <input className="burp-input text-xs" placeholder="Target name *" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
                <select className="burp-input text-xs" value={form.type} onChange={e => setForm({ ...form, type: e.target.value })}>
                  <option value="web">Web</option><option value="api">API</option><option value="mobile">Mobile</option>
                  <option value="source">Source Code</option><option value="docker">Docker</option>
                </select>
                <select className="burp-input text-xs" value={form.platform} onChange={e => setForm({ ...form, platform: e.target.value })}>
                  <option value="hackerone">HackerOne</option><option value="bugcrowd">Bugcrowd</option>
                  <option value="hackenproof">Hackenproof</option><option value="custom">Custom</option>
                </select>
                <input className="burp-input text-xs" placeholder="Program ID/slug" value={form.program} onChange={e => setForm({ ...form, program: e.target.value })} />
              </div>
              <textarea className="burp-input text-xs w-full mt-2" rows={3} placeholder="URLs (one per line) *" value={form.urls} onChange={e => setForm({ ...form, urls: e.target.value })} />
              <textarea className="burp-input text-xs w-full mt-1" rows={2} placeholder="Notes" value={form.notes} onChange={e => setForm({ ...form, notes: e.target.value })} />
            </Section>

            {/* Scope */}
            <Section title="Scope Configuration" icon={<Crosshair size={12} />}>
              <label className="text-[10px] text-burp-text-muted">In-scope URL patterns (regex, one per line)</label>
              <textarea className="burp-input text-xs w-full font-mono" rows={3} placeholder="https?://acme\.com/.*&#10;https?://api\.acme\.com/.*" value={form.inScope} onChange={e => setForm({ ...form, inScope: e.target.value })} />
              <label className="text-[10px] text-burp-text-muted mt-1">Out-of-scope patterns (regex, one per line)</label>
              <textarea className="burp-input text-xs w-full font-mono" rows={2} placeholder="https?://blog\.acme\.com/.*" value={form.outOfScope} onChange={e => setForm({ ...form, outOfScope: e.target.value })} />
              <label className="text-[10px] text-burp-text-muted mt-1">Program Rules / Engagement Scope Details (Free Text)</label>
              <textarea className="burp-input text-xs w-full" rows={6} placeholder="Paste program rules, restrictions, and high-priority areas here..." value={form.rules} onChange={e => setForm({ ...form, rules: e.target.value })} />
            </Section>

            {/* Auth Profiles */}
            <Section title={`Auth Profiles (${authProfiles.length})`} icon={<Lock size={12} />}>
              {authProfiles.map((ap, i) => (
                <div key={i} className="p-2 border border-burp-border rounded bg-burp-bg mb-2">
                  <div className="flex items-center gap-2 mb-1">
                    <input className="burp-input text-xs flex-1" placeholder="Profile name" value={ap.name} onChange={e => updateAuthProfile(i, 'name', e.target.value)} />
                    <select className="burp-input text-xs w-28" value={ap.type} onChange={e => updateAuthProfile(i, 'type', e.target.value)}>
                      <option value="bearer">Bearer</option><option value="cookie">Cookie</option>
                      <option value="basic">Basic</option><option value="api_key">API Key</option>
                    </select>
                    <button onClick={() => removeAuthProfile(i)} className="text-red-400 hover:text-red-300"><Trash2 size={12} /></button>
                  </div>
                  {ap.type === 'bearer' && (
                    <input className="burp-input text-xs w-full font-mono" placeholder="Bearer token" value={ap.token} onChange={e => updateAuthProfile(i, 'token', e.target.value)} />
                  )}
                  {ap.type === 'basic' && (
                    <div className="grid grid-cols-2 gap-1">
                      <input className="burp-input text-xs" placeholder="Username" value={ap.username} onChange={e => updateAuthProfile(i, 'username', e.target.value)} />
                      <input className="burp-input text-xs" type="password" placeholder="Password" value={ap.password} onChange={e => updateAuthProfile(i, 'password', e.target.value)} />
                    </div>
                  )}
                  {ap.type === 'cookie' && (
                    <input className="burp-input text-xs w-full font-mono" placeholder="Cookie header value" value={ap.token} onChange={e => updateAuthProfile(i, 'token', e.target.value)} />
                  )}
                  {ap.type === 'api_key' && (
                    <input className="burp-input text-xs w-full font-mono" placeholder="API key / token" value={ap.token} onChange={e => updateAuthProfile(i, 'token', e.target.value)} />
                  )}
                </div>
              ))}
              <button onClick={addAuthProfile} className="burp-btn text-[10px] flex items-center gap-1"><Plus size={10} /> Add Auth Profile</button>
            </Section>

            {/* Docker / Source */}
            {(form.type === 'docker' || form.type === 'source') && (
              <Section title="Environment" icon={<Box size={12} />}>
                {form.type === 'docker' && (
                  <input className="burp-input text-xs w-full font-mono" placeholder="Docker image (e.g., vulnerables/web-dvwa)" value={form.dockerImage} onChange={e => setForm({ ...form, dockerImage: e.target.value })} />
                )}
                {form.type === 'source' && (
                  <input className="burp-input text-xs w-full" placeholder="Source code path (for Phantom static analysis)" value={form.sourcePath} onChange={e => setForm({ ...form, sourcePath: e.target.value })} />
                )}
              </Section>
            )}

            <div className="flex gap-2 pt-2">
              <button onClick={showAdd ? handleAdd : handleSave} className="burp-btn text-xs bg-burp-accent text-black font-semibold px-4 flex items-center gap-1">
                <Save size={12} /> {showAdd ? 'Add Target' : 'Save Changes'}
              </button>
              <button onClick={() => { setShowAdd(false); setEditing(false) }} className="burp-btn text-xs">Cancel</button>
            </div>
          </div>
        ) : selectedTarget ? (
          <TargetDetail target={selectedTarget} onEdit={() => startEdit(selectedTarget)} onHunt={() => useBountyStore.getState().setActiveTab('hunt')} />
        ) : (
          <div className="flex flex-col items-center justify-center h-full text-burp-text-muted">
            <Globe size={32} className="mb-2 opacity-30" />
            <p className="text-sm">Select a target or add a new one</p>
          </div>
        )}
      </div>
    </div>
  )
}

function TargetDetail({ target, onEdit, onHunt }: { target: BountyTarget; onEdit: () => void; onHunt: () => void }) {
  const { startHunt, huntConfig } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const [huntProfile, setHuntProfile] = useState(huntConfig.profile || 'deep')
  const [huntCritique, setHuntCritique] = useState(huntConfig.critique)
  const [discovery, setDiscovery] = useState(huntConfig.discovery)

  const doHunt = async () => {
    // Uses the models chosen in the Hunt tab (they are saved with the hunt
    // configuration), not a hard-coded pair that may not be installed.
    const started = await startHunt(target.id, huntCritique, discovery, huntProfile, huntConfig.orch_model, huntConfig.crit_model)
    if (!started) {
      toast(`Hunt not started: ${useBountyStore.getState().huntError || 'unknown error'}`, 'error')
      return
    }
    toast(`Hunt started: ${target.name}`, 'success')
    onHunt()
  }

  return (
    <div className="p-3 space-y-3 text-xs">
      <div className="flex items-center gap-2">
        <span className="text-sm font-bold text-burp-text-bright">{target.name}</span>
        <span className="px-1.5 py-0.5 rounded bg-burp-sidebar text-burp-text-muted text-[10px]">{target.type}</span>
        {target.platform && <span className="text-burp-accent text-[10px]">{target.platform}{target.program && `/${target.program}`}</span>}
        <button onClick={onEdit} className="burp-btn p-1 ml-auto" title="Edit"><Edit3 size={12} /></button>
      </div>

      {/* Quick hunt controls */}
      <div className="p-2 border border-burp-border rounded bg-burp-panel">
        <div className="flex items-center gap-2 mb-2 text-burp-text-bright font-semibold"><Zap size={12} className="text-burp-accent" /> Hunt Configuration</div>
        <div className="grid grid-cols-4 gap-2">
          <div>
            <label className="text-[10px] text-burp-text-muted">Scan Profile</label>
            <select className="burp-input text-xs w-full" value={huntProfile} onChange={e => setHuntProfile(e.target.value)}>
              <option value="quick">Quick (16 checks)</option>
              <option value="normal">Normal (49 checks)</option>
              <option value="deep">Deep (all checks)</option>
              <option value="api">API (35 checks)</option>
            </select>
          </div>
          <div>
            <label className="text-[10px] text-burp-text-muted">Critique Agent</label>
            <select className="burp-input text-xs w-full" value={huntCritique ? 'on' : 'off'} onChange={e => setHuntCritique(e.target.value === 'on')}>
              <option value="on">Enabled</option>
              <option value="off">Disabled</option>
            </select>
          </div>
          <div>
            <label className="text-[10px] text-burp-text-muted">Discovery</label>
            <select className="burp-input text-xs w-full" value={discovery ? 'on' : 'off'} onChange={e => setDiscovery(e.target.value === 'on')}>
              <option value="on">Subdomains ON</option>
              <option value="off">Subdomains OFF</option>
            </select>
          </div>
          <div className="flex items-end">
            <button onClick={doHunt} className="burp-btn bg-green-700 text-white font-semibold px-4 py-1 flex items-center gap-1 w-full justify-center">
              <Play size={12} /> Start Hunt
            </button>
          </div>
        </div>
      </div>

      {/* URLs */}
      <div><span className="text-burp-text-muted">URLs:</span> {(target.urls || []).map((u, i) => <div key={i} className="font-mono text-burp-text ml-2">{u}</div>)}</div>

      {/* Scope */}
      {((target.in_scope?.length || 0) > 0 || (target.out_of_scope?.length || 0) > 0) && (
        <div>
          <span className="text-burp-text-muted">Scope:</span>
          {(target.in_scope || []).map((p, i) => <div key={i} className="ml-2 font-mono text-green-400">+ {p}</div>)}
          {(target.out_of_scope || []).map((p, i) => <div key={i} className="ml-2 font-mono text-red-400">- {p}</div>)}
        </div>
      )}

      {/* Auth */}
      {(target.auth_profiles?.length || 0) > 0 && (
        <div>
          <span className="text-burp-text-muted">Auth Profiles:</span>
          {target.auth_profiles.map((ap, i) => (
            <div key={i} className="ml-2 flex items-center gap-1"><Lock size={10} className="text-yellow-400" /> {ap.name} <span className="text-burp-text-muted">({ap.type})</span></div>
          ))}
        </div>
      )}

      {target.docker_image && <div><span className="text-burp-text-muted">Docker:</span> <span className="font-mono">{target.docker_image}</span></div>}
      {target.source_path && <div><span className="text-burp-text-muted">Source:</span> <span className="font-mono">{target.source_path}</span></div>}
      {target.notes && <div><span className="text-burp-text-muted">Notes:</span> {target.notes}</div>}
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// MODELS PANEL — 5-role model configuration + presets + provider endpoints
// ═══════════════════════════════════════════════════════════════════════

const ROLE_META: { key: ModelRole; label: string; desc: string }[] = [
  { key: 'orchestrator', label: 'Orchestrator', desc: 'Plans attacks, generates hypotheses, drives the hunt loop. Auto picks the strongest model the provider offers.' },
  { key: 'coder', label: 'Coder', desc: 'Writes payloads, generates exploit code, crafts HTTP requests. Auto prefers code-tuned models.' },
  { key: 'oracle', label: 'Oracle', desc: 'Fast yes/no validation decisions. Auto prefers fast tiers (mini, flash, haiku) and models up to ~14B.' },
  { key: 'security', label: 'Security', desc: 'Vulnerability analysis, attack chains and PoC reports.' },
  { key: 'critique', label: 'Critique', desc: 'Independent reproduction on a clean session. Auto picks a different model family than the orchestrator when one is available.' },
]

const ENDPOINT_TYPES = [
  { value: 'ollama', label: 'Ollama' },
  { value: 'llama.cpp', label: 'llama.cpp' },
  { value: 'openai', label: 'OpenAI-compatible (LM Studio, vLLM, Jan…)' },
]

function RoleCard({ roleKey, label, desc, provider, model, resolved, activeProvider, endpoints, onChange }: {
  roleKey: ModelRole
  label: string
  desc: string
  provider: string
  model: string
  resolved?: BountyRoleModel
  activeProvider: string
  endpoints: string[]
  onChange: (field: 'provider' | 'model', value: string) => void
}) {
  const config = useAiStore((s) => s.config)
  const { models, auto, error, refresh } = useRoleModels(provider, roleKey, activeProvider)
  // The critique's auto pick depends on the orchestrator's, so the backend's
  // resolution is preferred over the plain ranking.
  const autoResolved = resolved?.model || auto
  return (
    <div className="border border-burp-border rounded bg-burp-panel p-4 space-y-3">
      <div>
        <h3 className="text-xs font-bold text-burp-text-bright">{label}</h3>
        <p className="text-[10px] text-burp-text-muted mt-0.5">{desc}</p>
      </div>
      <div className="space-y-2">
        <div className="flex items-center gap-2">
          <span className="text-[10px] text-burp-text-muted w-16">Provider</span>
          <div className="flex-1">
            <ProviderDropdown value={provider} onChange={(v) => onChange('provider', v)} config={config} defaultLabel="Active provider" extra={endpoints} />
          </div>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-[10px] text-burp-text-muted w-16">Model</span>
          <div className="flex-1 flex items-center gap-1">
            <ModelDropdown value={model} models={models} onChange={(v) => onChange('model', v)} autoValue={autoFor(roleKey)} autoResolved={isAutoModel(model) ? autoResolved : undefined} error={error} />
            <button onClick={() => void refresh()} className="p-1 text-burp-text-muted hover:text-burp-accent" title="Refresh models"><RefreshCw size={10} /></button>
          </div>
        </div>
        {resolved && (
          <p className={clsx('text-[10px] font-mono truncate', resolved.error ? 'text-burp-method-delete' : 'text-burp-text-muted')} title={resolved.error || `${resolved.provider} / ${resolved.model}`}>
            {resolved.error ? resolved.error : <>Will use <span className="text-burp-text">{resolved.provider} / {resolved.model}</span></>}
          </p>
        )}
      </div>
    </div>
  )
}

function ModelsPanel() {
  const { modelRoles, loadModelRoles, saveModelRoles, presets, loadPresets, applyPreset, providerEndpoints, loadProviderEndpoints, saveProviderEndpoints } = useBountyStore()
  const activeProvider = useAiStore((s) => s.config?.active_provider || '')
  const toast = useToastStore((s) => s.addToast)
  const [showProviders, setShowProviders] = useState(false)
  const [resolved, setResolved] = useState<BountyRoleModel[] | null>(null)
  const [resolving, setResolving] = useState(false)
  const [newEndpoint, setNewEndpoint] = useState({ name: '', type: 'openai', base_url: 'http://127.0.0.1:1234/v1' })

  useEffect(() => { loadModelRoles(); loadPresets(); loadProviderEndpoints() }, [loadModelRoles, loadPresets, loadProviderEndpoints])

  // Enabled bounty endpoints can be chosen as a role's provider too.
  const endpointNames = Object.entries(providerEndpoints?.endpoints || {}).filter(([, ep]) => ep.enabled).map(([n]) => n)

  const checkResolved = useCallback(async () => {
    setResolving(true)
    try { setResolved(await resolveBountyRoles()) } finally { setResolving(false) }
  }, [])
  // Re-check whenever the role assignments change.
  useEffect(() => { if (modelRoles) void checkResolved() }, [modelRoles, checkResolved])

  const updateRole = (roleKey: string, field: 'provider' | 'model', value: string) => {
    if (!modelRoles) return
    const updated = { ...modelRoles, [roleKey]: { ...modelRoles[roleKey as keyof typeof modelRoles], [field]: value } }
    saveModelRoles(updated)
  }

  const currentRole = (roleKey: string) => {
    const fallback = { provider: '', model: autoFor(roleKey as ModelRole) }
    if (!modelRoles) return fallback
    return modelRoles[roleKey as keyof typeof modelRoles] || fallback
  }

  const setAllAuto = () => {
    if (!modelRoles) return
    const updated = { ...modelRoles }
    for (const { key } of ROLE_META) {
      const k = key as keyof typeof modelRoles
      updated[k] = { ...updated[k], model: autoFor(key) }
    }
    saveModelRoles(updated)
    toast('All roles set to automatic model selection', 'success')
  }

  const addEndpoint = () => {
    const name = newEndpoint.name.trim()
    if (!name || !providerEndpoints) { toast('Give the endpoint a name', 'warn'); return }
    if (providerEndpoints.endpoints[name]) { toast(`Endpoint ${name} already exists`, 'warn'); return }
    saveProviderEndpoints({
      ...providerEndpoints,
      endpoints: { ...providerEndpoints.endpoints, [name]: { type: newEndpoint.type, base_url: newEndpoint.base_url, timeout: 300, enabled: true } },
    })
    setNewEndpoint({ name: '', type: 'openai', base_url: 'http://127.0.0.1:1234/v1' })
    toast(`Endpoint ${name} added — pick it as a role's provider above`, 'success')
  }

  return (
    <div className="flex flex-col h-full overflow-y-auto p-4 space-y-6">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <h2 className="text-sm font-bold text-burp-text-bright flex items-center gap-2"><Settings2 size={14} className="text-burp-accent" /> Model Configuration</h2>
        <div className="flex gap-2 items-center">
          <button onClick={setAllAuto} className="burp-btn text-[10px] py-1 px-2" title="Use the best available model for every role">All Auto</button>
          <button onClick={() => void checkResolved()} disabled={resolving} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1" title="Ask each provider which model each role will use">
            <RefreshCw size={10} className={resolving ? 'animate-spin' : ''} /> Check Models
          </button>
          {presets.length > 0 && (
            <select className="burp-input text-xs w-52" value="" onChange={e => { if (e.target.value) { applyPreset(e.target.value); toast('Preset applied', 'success') } }}>
              <option value="">-- Apply Engagement Preset --</option>
              {presets.map(p => <option key={p.id} value={p.id}>{p.name} — {p.description.slice(0, 50)}...</option>)}
            </select>
          )}
        </div>
      </div>
      <p className="text-[10px] text-burp-text-muted -mt-4 leading-relaxed">
        Models marked <b>Auto</b> are chosen when the hunt starts from each provider&apos;s live model list — cloud APIs (Anthropic, OpenAI, Gemini…) and local servers (Ollama, llama.cpp, LM Studio, vLLM…) alike — so new releases and newly pulled models are used without editing anything. A named model is used while the provider still offers it.
        {resolved === null && ' Rebuild the app (./install.sh) to see the resolved models here.'}
      </p>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {ROLE_META.map(({ key, label, desc }) => {
          const role = currentRole(key)
          return (
            <RoleCard
              key={key}
              roleKey={key}
              label={label}
              desc={desc}
              provider={role.provider}
              model={role.model}
              resolved={resolved?.find((r) => r.role === key)}
              activeProvider={activeProvider}
              endpoints={endpointNames}
              onChange={(field, value) => updateRole(key, field, value)}
            />
          )
        })}
      </div>

      <div className="border border-burp-border rounded bg-burp-panel">
        <button onClick={() => setShowProviders(!showProviders)} className="flex items-center justify-between w-full px-4 py-3 text-xs font-bold text-burp-text-bright">
          <span className="flex items-center gap-2"><Globe size={12} /> Provider Endpoints</span>
          <ChevronDown size={14} className={clsx('transition-transform', showProviders && 'rotate-180')} />
        </button>
        {showProviders && providerEndpoints && (
          <div className="px-4 pb-4 space-y-3 border-t border-burp-border pt-3">
            <p className="text-[10px] text-burp-text-muted leading-relaxed">
              Extra model servers for bounty roles. A role uses an endpoint when its provider names one that is not in AI settings (Settings → AI covers most setups, including local servers via its detect button). Type <b>openai</b> works with any OpenAI-compatible server.
            </p>
            {Object.entries(providerEndpoints.endpoints).map(([name, ep]) => (
              <div key={name} className="flex items-center gap-3 bg-burp-bg rounded p-3 border border-burp-border">
                <span className="text-xs font-bold text-burp-text-bright w-28 truncate" title={name}>{name}</span>
                <select value={ep.type} onChange={e => {
                  const updated = { ...providerEndpoints, endpoints: { ...providerEndpoints.endpoints, [name]: { ...ep, type: e.target.value } } }
                  saveProviderEndpoints(updated)
                }} className="burp-input text-[10px] w-32" title="Server type">
                  {ENDPOINT_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
                </select>
                <input value={ep.base_url} onChange={e => {
                  const updated = { ...providerEndpoints, endpoints: { ...providerEndpoints.endpoints, [name]: { ...ep, base_url: e.target.value } } }
                  saveProviderEndpoints(updated)
                }} className="burp-input text-[10px] flex-1 font-mono" placeholder="http://127.0.0.1:11434" />
                <input type="number" value={ep.timeout} onChange={e => {
                  const updated = { ...providerEndpoints, endpoints: { ...providerEndpoints.endpoints, [name]: { ...ep, timeout: Number(e.target.value) } } }
                  saveProviderEndpoints(updated)
                }} className="burp-input text-[10px] w-16" title="Timeout (seconds)" />
                <label className="flex items-center gap-1 text-[10px] text-burp-text cursor-pointer">
                  <input type="checkbox" checked={ep.enabled} onChange={e => {
                    const updated = { ...providerEndpoints, endpoints: { ...providerEndpoints.endpoints, [name]: { ...ep, enabled: e.target.checked } } }
                    saveProviderEndpoints(updated)
                  }} className="accent-burp-accent" />
                  On
                </label>
              </div>
            ))}
            <div className="flex items-center gap-3 rounded p-3 border border-dashed border-burp-border">
              <input value={newEndpoint.name} onChange={e => setNewEndpoint({ ...newEndpoint, name: e.target.value })} className="burp-input text-[10px] w-28" placeholder="name, e.g. lmstudio" />
              <select value={newEndpoint.type} onChange={e => setNewEndpoint({ ...newEndpoint, type: e.target.value })} className="burp-input text-[10px] w-32">
                {ENDPOINT_TYPES.map(t => <option key={t.value} value={t.value}>{t.label}</option>)}
              </select>
              <input value={newEndpoint.base_url} onChange={e => setNewEndpoint({ ...newEndpoint, base_url: e.target.value })} className="burp-input text-[10px] flex-1 font-mono" />
              <button onClick={addEndpoint} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1"><Plus size={10} /> Add</button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// HUNT PANEL — Target selector + config + real-time streaming
// ═══════════════════════════════════════════════════════════════════════

function HuntPanel() {
  const {
    targets, huntRunning, huntStopping, huntError, huntSteps, huntSummary, huntResult, startHunt, stopHunt, decideHunt, clearHunt, exportFindings,
    huntConfig, updateHuntConfig, presets, loadPresets, applyPreset
  } = useBountyStore()
  // Activity (live step log) vs Results (the structured findings/reports).
  const [resultView, setResultView] = useState<'activity' | 'results'>('activity')
  const config = useAiStore((s) => s.config)
  
  const toast = useToastStore((s) => s.addToast)
  const scrollRef = useRef<HTMLDivElement>(null)
  
  const [selectedTargetId, setSelectedTargetId] = useState('')
  
  
  const {
    orch_provider: orchProvider, orch_model: orchModel,
    crit_provider: critProvider, crit_model: critModel,
    profile, critique, discovery, auto_export: autoExport, export_path: exportPath
  } = huntConfig

  const setOrchProvider = (v: string) => updateHuntConfig({ orch_provider: v })
  const setOrchModel = (v: string) => updateHuntConfig({ orch_model: v })
  const setCritProvider = (v: string) => updateHuntConfig({ crit_provider: v })
  const setCritModel = (v: string) => updateHuntConfig({ crit_model: v })
  const setProfile = (v: string) => updateHuntConfig({ profile: v })
  const setCritique = (v: boolean) => updateHuntConfig({ critique: v })
  const setDiscovery = (v: boolean) => updateHuntConfig({ discovery: v })
  const setAutoExport = (v: boolean) => updateHuntConfig({ auto_export: v })
  const setExportPath = (v: string) => updateHuntConfig({ export_path: v })

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight
  }, [huntSteps])

  // Surface results automatically when a hunt finishes; return to Activity on a
  // fresh run.
  useEffect(() => {
    if (huntResult && !huntRunning) setResultView('results')
  }, [huntResult, huntRunning])
  useEffect(() => {
    if (huntRunning) setResultView('activity')
  }, [huntRunning])
  
  useEffect(() => {
    if (targets.length > 0 && !selectedTargetId) setSelectedTargetId(targets[0].id)
  }, [targets, selectedTargetId])

  useEffect(() => { loadPresets() }, [loadPresets])

  // Each role lists the models of its own provider, fetched independently so
  // one list cannot overwrite the other. "" is the Models tab's setting.
  const activeProvider = config?.active_provider || ''
  const orchChoices = useRoleModels(orchProvider, 'orchestrator', activeProvider)
  const critChoices = useRoleModels(critProvider, 'critique', activeProvider)
  const [resolvedRoles, setResolvedRoles] = useState<BountyRoleModel[] | null>(null)
  useEffect(() => { void resolveBountyRoles().then(setResolvedRoles) }, [orchProvider, critProvider, orchModel, critModel])
  // With the provider left to the Models tab, show what that setting resolves to.
  const orchAuto = (!orchProvider && resolvedRoles?.find((r) => r.role === 'orchestrator')?.model) || orchChoices.auto
  const critAuto = (!critProvider && resolvedRoles?.find((r) => r.role === 'critique')?.model) || critChoices.auto

  // Auto-export once per finished hunt. Depending on the path as well re-ran
  // the export on every keystroke in the path field.
  const exportedSummary = useRef<typeof huntSummary>(null)
  useEffect(() => {
    if (!huntSummary || exportedSummary.current === huntSummary) return
    exportedSummary.current = huntSummary
    const { auto_export, export_path } = useBountyStore.getState().huntConfig
    if (!auto_export || !export_path) return
    exportFindings(export_path).then(() => {
      toast(`Auto-exported findings to ${export_path}`, 'success')
    }).catch((err: unknown) => toast(`Export failed: ${err}`, 'error'))
  }, [huntSummary, exportFindings, toast])

  // The hunt is waiting for a decision when its latest step is the approval
  // request; that step carries the plan.
  const pendingPlan = useMemo<BountyHuntPlan | null>(() => {
    const last = huntSteps[huntSteps.length - 1]
    if (!last || last.phase !== 'awaiting_approval' || !last.data) return null
    try { return JSON.parse(last.data) as BountyHuntPlan } catch { return null }
  }, [huntSteps])

  const doStart = async () => {
    if (!selectedTargetId) { toast('Select a target first', 'warn'); return }
    const started = await startHunt(selectedTargetId, critique, discovery, profile, orchModel, critModel)
    if (started) toast('Hunt started', 'success')
    else toast(`Hunt not started: ${useBountyStore.getState().huntError || 'unknown error'}`, 'error')
  }

  const phaseColors: Record<string, string> = {
    recon: 'text-blue-400', hypothesis: 'text-purple-400', explore: 'text-cyan-400',
    scan: 'text-yellow-400', validate: 'text-green-400', critique: 'text-orange-400',
    report: 'text-pink-400', done: 'text-green-300', error: 'text-red-400', stopped: 'text-gray-400',
    auth_differential: 'text-amber-400', chain_compose: 'text-fuchsia-400', awaiting_approval: 'text-burp-accent',
  }

  return (
    <div className="flex flex-col h-full">
      {/* Config bar */}
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0 flex-wrap">
        <select className="burp-input text-xs w-40" value={selectedTargetId} onChange={e => setSelectedTargetId(e.target.value)} disabled={huntRunning}>
          <option value="">-- Select Target --</option>
          {targets.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select>
        
        <select className="burp-input text-xs w-24" value={profile} onChange={e => setProfile(e.target.value)} disabled={huntRunning}>
          <option value="quick">Quick</option><option value="normal">Normal</option>
          <option value="deep">Deep</option><option value="api">API</option>
        </select>

        {presets.length > 0 && (
          <div className="flex items-center gap-1">
            <select className="burp-input text-xs w-44" value="" onChange={e => { if (e.target.value) { applyPreset(e.target.value); toast('Preset applied', 'success') } }} disabled={huntRunning}>
              <option value="">-- Apply Preset --</option>
              {presets.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </div>
        )}

        <div className="flex items-center gap-1 border border-burp-border rounded bg-burp-bg p-0.5">
          <span className="text-[9px] text-burp-text-muted px-1 uppercase font-bold">Orch</span>
          <ProviderDropdown value={orchProvider} onChange={setOrchProvider} config={config} defaultLabel="Models tab" />
          <ModelDropdown value={orchModel || autoFor('orchestrator')} models={orchChoices.models} onChange={setOrchModel} autoValue={autoFor('orchestrator')} autoResolved={orchAuto} error={orchChoices.error} />
          <button onClick={() => void orchChoices.refresh()} className="p-1 text-burp-text-muted hover:text-burp-accent" title="Refresh Orch Models"><RefreshCw size={10} /></button>
        </div>

        <div className="flex items-center gap-1 border border-burp-border rounded bg-burp-bg p-0.5">
          <span className="text-[9px] text-burp-text-muted px-1 uppercase font-bold">Crit</span>
          <ProviderDropdown value={critProvider} onChange={setCritProvider} config={config} defaultLabel="Models tab" />
          <ModelDropdown value={critModel || autoFor('critique')} models={critChoices.models} onChange={setCritModel} autoValue={autoFor('critique')} autoResolved={critAuto} error={critChoices.error} />
          <button onClick={() => void critChoices.refresh()} className="p-1 text-burp-text-muted hover:text-burp-accent" title="Refresh Crit Models"><RefreshCw size={10} /></button>
        </div>

        <div className="flex items-center gap-2 border border-burp-border rounded bg-burp-bg px-2 py-1">
          <label className="flex items-center gap-1 text-[11px] text-burp-text cursor-pointer">
            <input type="checkbox" checked={critique} onChange={e => setCritique(e.target.checked)} disabled={huntRunning} className="accent-burp-accent" />
            Critique
          </label>
          <div className="w-[1px] h-3 bg-burp-border" />
          <label className="flex items-center gap-1 text-[11px] text-burp-text cursor-pointer">
            <input type="checkbox" checked={discovery} onChange={e => setDiscovery(e.target.checked)} disabled={huntRunning} className="accent-burp-accent" />
            Discovery
          </label>
        </div>

        {huntRunning ? (
          <button onClick={stopHunt} disabled={huntStopping} className="burp-btn flex items-center gap-1 text-xs text-red-400 disabled:opacity-60" title={huntStopping ? 'Waiting for the step in progress to finish' : 'Stop the hunt (progress is saved and can be resumed)'}>
            <Square size={12} /> {huntStopping ? 'Stopping...' : 'Stop'}
          </button>
        ) : (
          <button onClick={doStart} className="burp-btn flex items-center gap-1 text-xs bg-green-700 text-white font-semibold px-4 py-1" disabled={!selectedTargetId}>
            <Play size={12} /> Hunt
          </button>
        )}
        {huntSteps.length > 0 && !huntRunning && <button onClick={clearHunt} className="burp-btn text-xs py-1"><Trash2 size={10} /> Clear</button>}
        <span className="text-[10px] text-burp-text-muted ml-auto">{huntSteps.length} step(s)</span>
      </div>

      {/* Export Bar */}
      <div className="flex items-center gap-2 px-3 py-1.5 border-b border-burp-border bg-burp-panel shrink-0">
        <label className="flex items-center gap-1 text-[10px] text-burp-text cursor-pointer">
          <input type="checkbox" checked={autoExport} onChange={e => setAutoExport(e.target.checked)} className="accent-burp-accent" />
          Auto-export
        </label>
        <div className="w-[1px] h-3 bg-burp-border" />
        <span className="text-[10px] text-burp-text-muted">Path:</span>
        <input className="burp-input text-[10px] h-6 flex-1 font-mono" placeholder="findings.json" value={exportPath} onChange={e => setExportPath(e.target.value)} />
        <button 
          onClick={() => {
            exportFindings(exportPath).then(() => {
              toast(`Exported findings to ${exportPath}`, 'success')
            }).catch((err: any) => toast(`Export failed: ${err}`, 'error'))
          }} 
          className="burp-btn text-[10px] py-0.5 px-2 flex items-center gap-1"
          disabled={!huntSummary}
        >
          <Download size={10} /> Export Now
        </button>
      </div>

      {/* Safety: what the agent may send, and whether it asks first */}
      <div className="flex items-center gap-3 px-3 py-1.5 border-b border-burp-border bg-burp-panel shrink-0 text-[10px] text-burp-text">
        <label className="flex items-center gap-1 cursor-pointer" title="Pause after recon and show the list of endpoints; nothing is probed until you approve.">
          <input type="checkbox" checked={!!huntConfig.require_approval} disabled={huntRunning} onChange={e => updateHuntConfig({ require_approval: e.target.checked })} className="accent-burp-accent" />
          Approve plan before testing
        </label>
        <div className="w-[1px] h-3 bg-burp-border" />
        <label className="flex items-center gap-1 cursor-pointer" title="Off: only findings a deterministic validator confirmed are reported. On: unconfirmed findings are reported too, marked as not validated.">
          <input type="checkbox" checked={!!huntConfig.report_unconfirmed} disabled={huntRunning} onChange={e => updateHuntConfig({ report_unconfirmed: e.target.checked })} className="accent-burp-accent" />
          Report unconfirmed findings
        </label>
        <div className="w-[1px] h-3 bg-burp-border" />
        <label className="flex items-center gap-1" title="Cap on discovery traffic per hunt: model tool requests, cross-user comparison requests and scanned endpoints. 0 = no cap. Confirming findings already made is not capped.">
          Request budget
          <input type="number" min={0} step={50} disabled={huntRunning} className="burp-input text-[10px] h-6 w-20" value={huntConfig.max_requests || 0} onChange={e => updateHuntConfig({ max_requests: Math.max(0, parseInt(e.target.value, 10) || 0) })} />
        </label>
        <label className="flex items-center gap-1" title="Stop the hunt after this many minutes. 0 = no limit.">
          Timeout (min)
          <input type="number" min={0} step={15} disabled={huntRunning} className="burp-input text-[10px] h-6 w-16" value={huntConfig.hunt_timeout_minutes || 0} onChange={e => updateHuntConfig({ hunt_timeout_minutes: Math.max(0, parseInt(e.target.value, 10) || 0) })} />
        </label>
        <label className="flex items-center gap-1" title="Findings below this severity are not reported.">
          Min severity
          <select disabled={huntRunning} className="burp-input text-[10px] h-6" value={huntConfig.min_severity || ''} onChange={e => updateHuntConfig({ min_severity: e.target.value })}>
            <option value="">Any</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </label>
      </div>

      {/* Approval gate */}
      {huntRunning && !huntStopping && pendingPlan && (
        <div className="px-3 py-2 border-b border-burp-accent/50 bg-burp-accent/10 shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-burp-text-bright flex-1">
              Recon finished. Approve testing {pendingPlan.scan_limit} of {pendingPlan.total_urls} endpoints with the "{pendingPlan.scan_profile}" profile
              {pendingPlan.ai_explore ? ', AI exploration' : ''}{pendingPlan.nuclei ? ', Nuclei' : ''}
              {pendingPlan.max_requests > 0 ? ` (budget ${pendingPlan.max_requests} requests)` : ' (no request budget)'}?
            </span>
            <button onClick={() => void decideHunt(true)} className="burp-btn-accent text-xs py-0.5 px-3">Approve</button>
            <button onClick={() => void decideHunt(false)} className="burp-btn text-xs py-0.5 px-3 text-red-400">Reject</button>
          </div>
          <div className="mt-1.5 max-h-28 overflow-y-auto font-mono text-[10px] text-burp-text-muted border border-burp-border rounded bg-burp-bg p-1.5">
            {pendingPlan.urls.map((u) => <div key={u} className="truncate">{u}</div>)}
          </div>
        </div>
      )}

      {/* Summary */}
      {huntResult?.ledger && huntResult.ledger.total > 0 && (
        <div className="px-3 py-1 border-b border-burp-border bg-burp-panel text-[10px] text-burp-text-muted shrink-0 truncate" title={huntResult.ledger.file}>
          Traffic: {huntResult.ledger.discovery} discovery
          {huntResult.ledger.budget > 0 ? ` of ${huntResult.ledger.budget} budgeted` : ''}
          {huntResult.ledger.exhausted ? ' (budget reached)' : ''}
          {' · '}{Object.entries(huntResult.ledger.by_source || {}).map(([k, v]) => `${k} ${v}`).join(' · ')}
          {huntResult.ledger.file ? ` · log: ${huntResult.ledger.file}` : ''}
        </div>
      )}
      {huntSummary && (
        <div className="flex flex-wrap justify-center gap-4 p-3 border-b border-burp-border bg-burp-panel text-center text-xs">
          <Stat label="Crawled" value={huntSummary.crawled_urls} />
          <Stat label="Raw" value={huntSummary.raw_findings} color="text-yellow-400" />
          <Stat label="Validated" value={huntSummary.validated_findings} color="text-green-400" />
          <Stat label="Critiqued" value={huntSummary.critiqued_findings} color="text-cyan-400" />
          <Stat label="Reports" value={huntSummary.reports} color="text-burp-accent" />
          <Stat label="Submitted" value={huntSummary.submissions} color="text-pink-400" />
        </div>
      )}

      {/* Activity / Results view toggle */}
      {(huntResult || huntSteps.length > 0 || huntError) && (
        <div className="flex items-center gap-1 px-3 py-1 border-b border-burp-border bg-burp-panel shrink-0">
          <button
            onClick={() => setResultView('activity')}
            className={clsx('text-[10px] px-2 py-0.5 rounded transition-colors', resultView === 'activity' ? 'bg-burp-accent text-white' : 'text-burp-text-muted hover:text-burp-text')}
          >
            Activity
          </button>
          <button
            onClick={() => setResultView('results')}
            disabled={!huntResult}
            className={clsx('text-[10px] px-2 py-0.5 rounded transition-colors disabled:opacity-40 disabled:cursor-not-allowed', resultView === 'results' ? 'bg-burp-accent text-white' : 'text-burp-text-muted hover:text-burp-text')}
          >
            Results{huntResult ? ` (${huntResult.critiqued_findings.length + huntResult.validated_findings.length + huntResult.raw_findings.length + huntResult.reports.length})` : ''}
          </button>
          {(huntError || huntResult?.error) && <span className="text-[10px] text-red-400 ml-2 truncate" title={huntError || huntResult?.error}>{huntError || huntResult?.error}</span>}
        </div>
      )}

      {/* Content: structured results, or the live activity log */}
      {resultView === 'results' && huntResult ? (
        <HuntResults result={huntResult} />
      ) : (
        <div ref={scrollRef} className="flex-1 overflow-y-auto font-mono text-xs p-2 space-y-0.5">
          {huntSteps.length === 0 && !huntRunning ? (
            <div className="flex flex-col items-center justify-center h-full text-burp-text-muted">
              <Zap size={28} className="mb-2 opacity-30" /><p className="text-sm">Configure and start a hunt above</p>
            </div>
          ) : huntSteps.map((step, i) => (
            <div key={i} className="flex gap-2 py-0.5 hover:bg-burp-panel rounded px-1">
              <span className="text-burp-text-muted shrink-0 w-14">{step.time}</span>
              <span className={clsx('shrink-0 w-20 uppercase font-semibold', phaseColors[step.phase] || 'text-burp-text')}>{step.phase}</span>
              <span className="text-burp-text">{step.message}</span>
            </div>
          ))}
          {huntRunning && <div className="flex items-center gap-2 py-1 text-yellow-400 animate-pulse"><RefreshCw size={12} className="animate-spin" />{huntStopping ? 'Stopping after the current step...' : 'Running...'}</div>}
        </div>
      )}
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// HUNT RESULTS — the confidence funnel surfaced: confirmed findings (with
// validator proofs + AI critique + PoC), generated reports, submissions, and
// the raw-finding drill-down.
// ═══════════════════════════════════════════════════════════════════════

function sevClasses(sev: string): string {
  switch ((sev || '').toLowerCase()) {
    case 'critical': return 'text-red-400 bg-red-500/10 border-red-500/30'
    case 'high': return 'text-orange-400 bg-orange-500/10 border-orange-500/30'
    case 'medium': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30'
    case 'low': return 'text-blue-400 bg-blue-500/10 border-blue-500/30'
    default: return 'text-burp-text-muted bg-burp-panel border-burp-border'
  }
}

function SevBadge({ sev }: { sev: string }) {
  return <span className={clsx('text-[9px] uppercase font-bold px-1.5 py-0.5 rounded border shrink-0', sevClasses(sev))}>{sev || 'info'}</span>
}

function CopyBtn({ text, label }: { text: string; label?: string }) {
  const toast = useToastStore((s) => s.addToast)
  return (
    <button
      onClick={(e) => { e.stopPropagation(); void writeClipboard(text); toast('Copied to clipboard', 'success') }}
      className="burp-btn text-[9px] py-0.5 px-1.5 flex items-center gap-1"
      title="Copy to clipboard"
    >
      <Copy size={9} /> {label || 'Copy'}
    </button>
  )
}

function ResultField({ label, children, mono }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div>
      <div className="text-[9px] uppercase tracking-wider text-burp-text-muted font-semibold mb-0.5">{label}</div>
      <div className={clsx('text-xs text-burp-text whitespace-pre-wrap break-words', mono && 'font-mono')}>{children}</div>
    </div>
  )
}

function ResultPre({ children }: { children: string }) {
  return (
    <pre className="text-[11px] font-mono text-burp-text bg-burp-bg border border-burp-border rounded p-2 max-h-60 overflow-auto whitespace-pre-wrap break-all">{children}</pre>
  )
}

function FindingCard({ f, defaultOpen }: { f: BountyFinding; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(!!defaultOpen)
  return (
    <div className="border border-burp-border rounded mb-1.5 bg-burp-bg">
      <button onClick={() => setOpen(!open)} className="w-full flex items-center gap-2 px-2 py-1.5 text-left hover:bg-burp-panel">
        {open ? <ChevronDown size={12} className="shrink-0" /> : <ChevronRight size={12} className="shrink-0" />}
        <SevBadge sev={f.severity} />
        <span className="text-xs font-semibold text-burp-text-bright shrink-0">{f.check_name}</span>
        {f.reproduced && <span className="flex items-center gap-0.5 text-[9px] text-green-400 shrink-0" title="HTTP-reproduced"><CheckCircle2 size={10} />reproduced</span>}
        {f.validated && <span className="text-[9px] text-cyan-400 shrink-0" title="Deterministic validator confirmed">validated {Math.round((f.validator_confidence || 0) * 100)}%</span>}
        {f.poc && <span className="text-[9px] text-burp-accent shrink-0">PoC</span>}
        <span className="text-[10px] text-burp-text-muted truncate ml-auto font-mono">{f.url}</span>
      </button>
      {open && (
        <div className="px-3 py-2 border-t border-burp-border space-y-2">
          {f.description && <ResultField label="Description">{f.description}</ResultField>}
          {f.parameter && <ResultField label="Parameter" mono>{f.parameter}</ResultField>}
          {f.evidence && <ResultField label="Evidence"><ResultPre>{f.evidence}</ResultPre></ResultField>}
          {(f.validator_id || f.validator_evidence) && (
            <ResultField label={`Validator proof${f.validator_id ? ` — ${f.validator_id}` : ''}`}>
              {f.validator_evidence ? <ResultPre>{f.validator_evidence}</ResultPre> : <span className="text-burp-text-muted">confirmed</span>}
            </ResultField>
          )}
          {(f.critique_evidence || f.critique_notes) && (
            <ResultField label="AI critique">
              {f.critique_evidence && <div className="mb-1">{f.critique_evidence}</div>}
              {f.critique_notes && <div className="text-burp-text-muted">{f.critique_notes}</div>}
            </ResultField>
          )}
          {f.poc && (
            <div className="space-y-1.5 border-l-2 border-burp-accent/40 pl-2">
              <div className="flex items-center gap-2">
                <span className="text-[9px] uppercase tracking-wider text-burp-accent font-semibold">Proof of concept</span>
                {f.poc.critique_verified && <span className="text-[9px] text-green-400">verified</span>}
              </div>
              {f.poc.curl_command && (
                <div>
                  <div className="flex items-center justify-between mb-0.5">
                    <span className="text-[9px] uppercase text-burp-text-muted">curl</span>
                    <CopyBtn text={f.poc.curl_command} />
                  </div>
                  <ResultPre>{f.poc.curl_command}</ResultPre>
                </div>
              )}
              {f.poc.steps && f.poc.steps.length > 0 && (
                <ResultField label="Steps">
                  <ol className="list-decimal ml-4 space-y-0.5">{f.poc.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
                </ResultField>
              )}
              {f.poc.impact && <ResultField label="Impact">{f.poc.impact}</ResultField>}
              {f.poc.remediation && <ResultField label="Remediation">{f.poc.remediation}</ResultField>}
            </div>
          )}
          {f.remediation && !f.poc?.remediation && <ResultField label="Remediation">{f.remediation}</ResultField>}
          {f.raw_request && <ResultField label="Raw request"><ResultPre>{f.raw_request}</ResultPre></ResultField>}
          {f.raw_response && <ResultField label="Raw response"><ResultPre>{f.raw_response.slice(0, 8000)}</ResultPre></ResultField>}
        </div>
      )}
    </div>
  )
}

function reportToMarkdown(r: BountyReportView): string {
  const lines: string[] = []
  lines.push(`# ${r.title || 'Untitled report'}`, '')
  lines.push(`**Severity:** ${r.severity || 'n/a'}  `)
  if (r.vuln_type) lines.push(`**Type:** ${r.vuln_type}  `)
  if (r.program_id) lines.push(`**Program:** ${r.program_id}  `)
  lines.push('')
  if (r.description) lines.push('## Description', '', r.description, '')
  if (r.steps_to_reproduce && r.steps_to_reproduce.length) {
    lines.push('## Steps to Reproduce', '')
    r.steps_to_reproduce.forEach((s, i) => lines.push(`${i + 1}. ${s}`))
    lines.push('')
  }
  if (r.impact) lines.push('## Impact', '', r.impact, '')
  if (r.poc) lines.push('## Proof of Concept', '', '```', r.poc, '```', '')
  return lines.join('\n')
}

function ReportCard({ r }: { r: BountyReportView }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="border border-burp-border rounded mb-1.5 bg-burp-bg">
      <button onClick={() => setOpen(!open)} className="w-full flex items-center gap-2 px-2 py-1.5 text-left hover:bg-burp-panel">
        {open ? <ChevronDown size={12} className="shrink-0" /> : <ChevronRight size={12} className="shrink-0" />}
        <SevBadge sev={r.severity} />
        <span className="text-xs font-semibold text-burp-text-bright truncate">{r.title || 'Untitled report'}</span>
        {r.has_validator_proof && <span className="flex items-center gap-0.5 text-[9px] text-cyan-400 shrink-0" title="Includes deterministic validator proof"><Shield size={10} />proof</span>}
        {r.vuln_type && <span className="text-[9px] text-burp-text-muted shrink-0 ml-auto">{r.vuln_type}</span>}
      </button>
      {open && (
        <div className="px-3 py-2 border-t border-burp-border space-y-2">
          <div className="flex justify-end"><CopyBtn text={reportToMarkdown(r)} label="Copy as Markdown" /></div>
          {r.description && <ResultField label="Description">{r.description}</ResultField>}
          {r.steps_to_reproduce && r.steps_to_reproduce.length > 0 && (
            <ResultField label="Steps to reproduce">
              <ol className="list-decimal ml-4 space-y-0.5">{r.steps_to_reproduce.map((s, i) => <li key={i}>{s}</li>)}</ol>
            </ResultField>
          )}
          {r.impact && <ResultField label="Impact">{r.impact}</ResultField>}
          {r.poc && <ResultField label="Proof of concept"><ResultPre>{r.poc}</ResultPre></ResultField>}
        </div>
      )}
    </div>
  )
}

function ResultSection({ icon, title, count, children, defaultOpen }: { icon: React.ReactNode; title: string; count: number; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen ?? true)
  if (count === 0) return null
  return (
    <div className="mb-3">
      <button onClick={() => setOpen(!open)} className="w-full flex items-center gap-1.5 mb-1.5 text-left">
        {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
        {icon}
        <span className="text-xs font-semibold uppercase tracking-wider text-burp-text-bright">{title}</span>
        <span className="text-[10px] text-burp-text-muted">({count})</span>
      </button>
      {open && <div>{children}</div>}
    </div>
  )
}

function HuntResults({ result }: { result: BountyHuntResult }) {
  const total = result.critiqued_findings.length + result.validated_findings.length +
    result.raw_findings.length + result.reports.length
  if (total === 0) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center text-burp-text-muted">
        <Shield size={28} className="mb-2 opacity-30" />
        <p className="text-sm">No findings produced by this hunt</p>
        <p className="text-[10px] mt-1">Status: {result.status || 'unknown'}{result.duration ? ` · ${result.duration}` : ''}</p>
      </div>
    )
  }
  return (
    <div className="flex-1 overflow-y-auto p-3">
      <ResultSection icon={<FileText size={12} className="text-burp-accent" />} title="Reports" count={result.reports.length} defaultOpen>
        {result.reports.map((r, i) => <ReportCard key={i} r={r} />)}
      </ResultSection>

      <ResultSection icon={<CheckCircle2 size={12} className="text-green-400" />} title="Confirmed findings" count={result.critiqued_findings.length} defaultOpen>
        {result.critiqued_findings.map((f, i) => <FindingCard key={i} f={f} defaultOpen={result.critiqued_findings.length <= 3} />)}
      </ResultSection>

      <ResultSection icon={<ListChecks size={12} className="text-cyan-400" />} title="Validated (awaiting critique)" count={result.validated_findings.length}>
        {result.validated_findings.map((f, i) => <FindingCard key={i} f={f} />)}
      </ResultSection>

      <ResultSection icon={<Globe size={12} className="text-pink-400" />} title="Submissions" count={result.submissions.length}>
        {result.submissions.map((s, i) => (
          <div key={i} className="flex items-center gap-2 text-xs border border-burp-border rounded px-2 py-1 mb-1 bg-burp-bg">
            <span className="text-burp-text-muted">{s.platform || 'platform'}</span>
            <span className="font-mono text-burp-text-bright">{s.report_id}</span>
            <span className={clsx('text-[9px] uppercase px-1.5 py-0.5 rounded border', sevClasses(s.status === 'duplicate' ? 'low' : 'medium'))}>{s.status}</span>
            {s.url && <a href={s.url} target="_blank" rel="noreferrer" className="text-burp-accent ml-auto truncate max-w-[40%]">{s.url}</a>}
          </div>
        ))}
      </ResultSection>

      <ResultSection icon={<AlertTriangle size={12} className="text-yellow-400" />} title="Raw findings (unconfirmed)" count={result.raw_findings.length} defaultOpen={false}>
        {result.raw_findings.map((f, i) => <FindingCard key={i} f={f} />)}
      </ResultSection>
    </div>
  )
}

function Stat({ label, value, color }: { label: string; value: number; color?: string }) {
  return <div><div className={clsx('text-lg font-bold', color || 'text-burp-text-bright')}>{value}</div><div className="text-[10px] text-burp-text-muted">{label}</div></div>
}

// ═══════════════════════════════════════════════════════════════════════
// VALIDATION PANEL — Canary setup, auth selector, finding validation
// ═══════════════════════════════════════════════════════════════════════

function ValidationPanel() {
  const { validationResults, validateFinding } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const [findingJSON, setFindingJSON] = useState('')
  const [canaryUUID, setCanaryUUID] = useState('')

  const handleValidate = async () => {
    if (!findingJSON.trim()) { toast('Paste a finding JSON', 'warn'); return }
    try { JSON.parse(findingJSON) } catch { toast('Invalid JSON', 'error'); return }
    // Inject canary UUID if set
    let json = findingJSON
    if (canaryUUID) {
      try {
        const obj = JSON.parse(json)
        obj._canary_uuid = canaryUUID
        json = JSON.stringify(obj)
      } catch { /* use as-is */ }
    }
    await validateFinding(json)
    toast('Validation complete', 'success')
  }

  const quickTemplates = [
    { label: 'SQLi (time-based)', json: '{"check_name":"sqli-time","url":"","parameter":"id","payload":"1 AND SLEEP(5)"}' },
    { label: 'Open Redirect', json: '{"check_name":"open-redirect","url":"","parameter":"next","payload":"https://evil.example.com"}' },
    { label: 'XSS (reflected)', json: '{"check_name":"xss-reflected","url":"","parameter":"q","payload":"<script>alert(1)</script>"}' },
    { label: 'SSRF', json: '{"check_name":"ssrf","url":"","parameter":"url","payload":"http://169.254.169.254/latest/meta-data/"}' },
    { label: 'LFI', json: '{"check_name":"lfi-traversal","url":"","parameter":"file","payload":"../../../../etc/passwd"}' },
  ]

  return (
    <div className="flex flex-col h-full">
      <div className="p-3 border-b border-burp-border bg-burp-panel space-y-2 shrink-0">
        <div className="flex items-center gap-2">
          <Shield size={14} className="text-burp-accent" />
          <span className="text-xs font-semibold text-burp-text-bright">Deterministic Validation — Zero False Positives</span>
        </div>

        {/* Quick templates */}
        <div className="flex gap-1 flex-wrap">
          {quickTemplates.map((t, i) => (
            <button key={i} onClick={() => setFindingJSON(t.json)} className="burp-btn text-[10px] px-1.5 py-0.5">{t.label}</button>
          ))}
        </div>

        <textarea className="burp-input text-xs w-full font-mono" rows={5} placeholder="Paste finding JSON here..." value={findingJSON} onChange={e => setFindingJSON(e.target.value)} />

        {/* Canary UUID - always visible */}
        <div className="p-2 border border-burp-border rounded bg-burp-bg space-y-1">
          <label className="text-[10px] text-burp-text-muted">Canary UUID (for LFI/RCE Docker validation)</label>
          <div className="flex gap-1">
            <input className="burp-input text-xs flex-1 font-mono" placeholder="e.g., 550e8400-e29b-41d4-a716-446655440000" value={canaryUUID} onChange={e => setCanaryUUID(e.target.value)} />
            <button onClick={() => setCanaryUUID(crypto.randomUUID())} className="burp-btn text-[10px] px-2 py-0.5 shrink-0">Generate</button>
            {canaryUUID && <button onClick={() => void writeClipboard(canaryUUID).then(() => toast('Copied', 'success'))} className="burp-btn text-[10px] px-2 py-0.5 shrink-0">Copy</button>}
          </div>
          <p className="text-[10px] text-burp-text-muted">
            Plant a canary file in a Docker target, then set its UUID here. The LFI/RCE validators will check for this exact value.
          </p>
        </div>

        <button onClick={handleValidate} className="burp-btn flex items-center gap-1 text-xs bg-burp-accent text-black font-semibold px-3">
          <Search size={12} /> Run Validators
        </button>
      </div>

      {/* Results */}
      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        {validationResults.length === 0 ? (
          <div className="text-center text-burp-text-muted text-xs py-8">No validation results yet. Use a template or paste finding JSON above.</div>
        ) : validationResults.map((r, i) => (
          <div key={i} className={clsx('p-3 rounded border text-xs', r.validated ? 'border-green-600 bg-green-900/20' : 'border-burp-border bg-burp-panel')}>
            <div className="flex items-center gap-2 mb-1">
              {r.validated ? <CheckCircle2 size={14} className="text-green-400" /> : <XCircle size={14} className="text-red-400" />}
              <span className="font-semibold text-burp-text-bright">{r.validator_id}</span>
              <span className={clsx('ml-auto font-mono', r.validated ? 'text-green-400' : 'text-burp-text-muted')}>{(r.confidence * 100).toFixed(0)}%</span>
            </div>
            <p className="text-burp-text mt-1">{r.evidence}</p>
            {r.metadata && Object.keys(r.metadata).length > 0 && (
              <div className="mt-2 text-burp-text-muted flex flex-wrap gap-x-3">
                {Object.entries(r.metadata).map(([k, v]) => <span key={k}><span className="text-burp-accent">{k}</span>: {v}</span>)}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// PLATFORMS PANEL — API key config, enable/disable, default selection
// ═══════════════════════════════════════════════════════════════════════

function PlatformsPanel() {
  const { platforms, loadPlatforms, savePlatformKey, setDefaultPlatform } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const [editingPlatform, setEditingPlatform] = useState<string | null>(null)
  const [apiKey, setApiKey] = useState('')
  const [username, setUsername] = useState('')

  useEffect(() => { loadPlatforms() }, [loadPlatforms])

  const startEdit = (name: string) => { setEditingPlatform(name); setApiKey(''); setUsername('') }

  const handleSave = async (name: string) => {
    await savePlatformKey(name, apiKey, username)
    toast(`${name} API key saved`, 'success')
    setEditingPlatform(null)
  }

  const handleSetDefault = async (name: string) => {
    await setDefaultPlatform(name)
    toast(`${name} set as default`, 'success')
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-3 border-b border-burp-border bg-burp-panel shrink-0">
        <div className="flex items-center gap-2">
          <Trophy size={14} className="text-burp-accent" />
          <span className="text-xs font-semibold text-burp-text-bright">Bug Bounty Platform Configuration</span>
        </div>
        <p className="text-[10px] text-burp-text-muted mt-1">
          Configure API keys below or set via environment variables: <code className="text-burp-accent">PRY_HACKERONE_API_KEY</code>, <code className="text-burp-accent">PRY_BUGCROWD_API_KEY</code>, <code className="text-burp-accent">PRY_HACKENPROOF_API_KEY</code>
        </p>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {platforms.map((p) => (
          <div key={p.name} className="border border-burp-border rounded bg-burp-panel">
            <div className="flex items-center gap-3 p-3">
              <div className={clsx('w-2.5 h-2.5 rounded-full', p.enabled && p.has_key ? 'bg-green-400' : 'bg-red-400')} />
              <div className="flex-1">
                <div className="text-xs font-semibold text-burp-text-bright capitalize flex items-center gap-1">
                  {p.name}
                  {p.is_default && <Star size={10} className="text-burp-accent fill-burp-accent" />}
                </div>
                <div className="text-[10px] text-burp-text-muted">
                  {p.has_key ? 'API key configured' : 'No API key'} | {p.enabled ? 'Enabled' : 'Disabled'}
                </div>
              </div>
              <div className="flex gap-1">
                {!p.is_default && <button onClick={() => handleSetDefault(p.name)} className="burp-btn text-[10px] px-2" title="Set as default"><Star size={10} /></button>}
                <button onClick={() => startEdit(p.name)} className="burp-btn text-[10px] px-2 flex items-center gap-1"><Key size={10} /> Configure</button>
              </div>
            </div>

            {editingPlatform === p.name && (
              <div className="p-3 border-t border-burp-border bg-burp-bg space-y-2">
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="text-[10px] text-burp-text-muted">API Key</label>
                    <input className="burp-input text-xs w-full font-mono" type="password" placeholder="Enter API key" value={apiKey} onChange={e => setApiKey(e.target.value)} />
                  </div>
                  <div>
                    <label className="text-[10px] text-burp-text-muted">{p.name === 'bugcrowd' ? 'Email' : 'Username'}</label>
                    <input className="burp-input text-xs w-full" placeholder={p.name === 'bugcrowd' ? 'Email address' : 'Username/handle'} value={username} onChange={e => setUsername(e.target.value)} />
                  </div>
                </div>
                <div className="flex gap-2">
                  <button onClick={() => handleSave(p.name)} className="burp-btn text-xs bg-burp-accent text-black font-semibold px-3 flex items-center gap-1"><Save size={10} /> Save</button>
                  <button onClick={() => setEditingPlatform(null)} className="burp-btn text-xs">Cancel</button>
                </div>
              </div>
            )}
          </div>
        ))}

        {platforms.length === 0 && <div className="text-center text-xs text-burp-text-muted py-8">Loading platforms...</div>}
      </div>
    </div>
  )
}

// ─── Shared Components ───────────────────────────────────────────────

function Section({ title, icon, children }: { title: string; icon: React.ReactNode; children: React.ReactNode }) {
  const [open, setOpen] = useState(true)
  return (
    <div className="border border-burp-border rounded">
      <button onClick={() => setOpen(!open)} className="flex items-center gap-1.5 w-full px-2 py-1.5 bg-burp-panel text-xs text-burp-text-bright font-medium hover:bg-burp-sidebar">
        {open ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
        {icon} {title}
      </button>
      {open && <div className="p-2">{children}</div>}
    </div>
  )
}
