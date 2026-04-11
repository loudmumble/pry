import { useState, useEffect, useRef } from 'react'
import clsx from 'clsx'
import {
  Trophy, Plus, Trash2, Play, Square, Shield, Globe, CheckCircle2, XCircle,
  AlertTriangle, Zap, RefreshCw, Search, Edit3, Save, Key, Star, User,
  Lock, Crosshair, Box, FileCode, ChevronDown, ChevronRight, Settings2,
  HelpCircle, X,
} from 'lucide-react'
import {
  useBountyStore, BountyTab, BountyTarget, BountyAuthProfile,
} from '../../store/bountyStore'
import { useToastStore } from '../../store/toastStore'

// ═══════════════════════════════════════════════════════════════════════
// MAIN BOUNTY TOOL
// ═══════════════════════════════════════════════════════════════════════

export function BountyTool() {
  const { activeTab, setActiveTab, huntRunning, loadTargets, loadPlatforms, subscribe } = useBountyStore()
  const [showGuide, setShowGuide] = useState(false)
  useEffect(() => { loadTargets(); loadPlatforms(); const u = subscribe(); return u }, [loadTargets, loadPlatforms, subscribe])

  const tabs: { id: BountyTab; label: string; icon: React.ReactNode }[] = [
    { id: 'targets', label: 'Targets', icon: <Globe size={13} /> },
    { id: 'hunt', label: 'Hunt', icon: <Zap size={13} /> },
    { id: 'validation', label: 'Validation', icon: <Shield size={13} /> },
    { id: 'platforms', label: 'Platforms', icon: <Trophy size={13} /> },
  ]

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      <div className="flex items-center gap-0 border-b border-burp-border bg-burp-panel shrink-0">
        {tabs.map((tab) => (
          <button key={tab.id} onClick={() => setActiveTab(tab.id)} className={clsx(
            'flex items-center gap-1.5 px-3 py-1.5 text-xs border-b-2 transition-colors',
            activeTab === tab.id ? 'border-burp-accent text-burp-accent font-semibold' : 'border-transparent text-burp-text-muted hover:text-burp-text'
          )}>{tab.icon}{tab.label}</button>
        ))}
        <div className="flex-1" />
        {huntRunning && <span className="flex items-center gap-1 px-2 text-xs text-yellow-400 animate-pulse"><RefreshCw size={12} className="animate-spin" />Hunting...</span>}
        <button onClick={() => setShowGuide(!showGuide)} className={clsx(
          'flex items-center gap-1 px-2 py-1 text-xs rounded transition-colors mr-1',
          showGuide ? 'bg-burp-accent text-black' : 'text-burp-text-muted hover:text-burp-text'
        )} title="Quick Start Guide">
          <HelpCircle size={14} />
        </button>
      </div>
      <div className="flex-1 overflow-hidden">
        {showGuide ? <GuidePanel onClose={() => setShowGuide(false)} /> : (
          <>
            {activeTab === 'targets' && <TargetsPanel />}
            {activeTab === 'hunt' && <HuntPanel />}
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
    <div className="flex-1 overflow-y-auto p-4 text-xs">
      <div className="max-w-2xl mx-auto space-y-4">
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
// TARGETS PANEL — Full editing with scope, auth, Docker, source
// ═══════════════════════════════════════════════════════════════════════

const emptyAuth: BountyAuthProfile = { name: '', type: 'bearer', headers: {}, token: '', username: '', password: '' }

function TargetsPanel() {
  const { targets, selectedTarget, loadTargets, addTarget, updateTarget, deleteTarget, selectTarget, startHunt } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const [showAdd, setShowAdd] = useState(false)
  const [editing, setEditing] = useState(false)
  const [form, setForm] = useState({ name: '', type: 'web', platform: 'hackerone', program: '', urls: '', notes: '', inScope: '', outOfScope: '', dockerImage: '', sourcePath: '' })
  const [authProfiles, setAuthProfiles] = useState<BountyAuthProfile[]>([])

  const resetForm = () => { setForm({ name: '', type: 'web', platform: 'hackerone', program: '', urls: '', notes: '', inScope: '', outOfScope: '', dockerImage: '', sourcePath: '' }); setAuthProfiles([]) }

  const handleAdd = async () => {
    if (!form.name || !form.urls) { toast('Name and URLs required', 'warn'); return }
    const urls = form.urls.split('\n').map(u => u.trim()).filter(Boolean)
    await addTarget(form.name, form.type, form.platform, form.program, form.notes, urls)
    // Now update with scope/auth/docker/source
    const tgts = await useBountyStore.getState().loadTargets().then(() => useBountyStore.getState().targets)
    const added = useBountyStore.getState().targets.find(t => t.name === form.name)
    if (added) {
      await updateTarget({
        ...added,
        in_scope: form.inScope.split('\n').filter(Boolean),
        out_of_scope: form.outOfScope.split('\n').filter(Boolean),
        auth_profiles: authProfiles,
        docker_image: form.dockerImage,
        source_path: form.sourcePath,
      })
    }
    toast(`Target "${form.name}" added`, 'success')
    setShowAdd(false); resetForm()
  }

  const startEdit = (t: BountyTarget) => {
    selectTarget(t); setEditing(true)
    setForm({
      name: t.name, type: t.type, platform: t.platform, program: t.program,
      urls: (t.urls || []).join('\n'), notes: t.notes || '',
      inScope: (t.in_scope || []).join('\n'), outOfScope: (t.out_of_scope || []).join('\n'),
      dockerImage: t.docker_image || '', sourcePath: t.source_path || '',
    })
    setAuthProfiles(t.auth_profiles || [])
  }

  const handleSave = async () => {
    if (!selectedTarget) return
    await updateTarget({
      ...selectedTarget, name: form.name, type: form.type, platform: form.platform, program: form.program,
      urls: form.urls.split('\n').filter(Boolean), notes: form.notes,
      in_scope: form.inScope.split('\n').filter(Boolean), out_of_scope: form.outOfScope.split('\n').filter(Boolean),
      auth_profiles: authProfiles, docker_image: form.dockerImage, source_path: form.sourcePath,
    })
    toast('Target updated', 'success'); setEditing(false)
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
  const { startHunt } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const [huntProfile, setHuntProfile] = useState('deep')
  const [huntCritique, setHuntCritique] = useState(true)

  const doHunt = async () => {
    await startHunt(target.id, huntCritique, huntProfile)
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
        <div className="grid grid-cols-3 gap-2">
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
              <option value="on">Enabled (Carlini-style)</option>
              <option value="off">Disabled</option>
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
// HUNT PANEL — Target selector + config + real-time streaming
// ═══════════════════════════════════════════════════════════════════════

function HuntPanel() {
  const { targets, huntRunning, huntSteps, huntSummary, startHunt, stopHunt, clearHunt } = useBountyStore()
  const toast = useToastStore((s) => s.addToast)
  const scrollRef = useRef<HTMLDivElement>(null)
  const [selectedTargetId, setSelectedTargetId] = useState('')
  const [critique, setCritique] = useState(true)
  const [profile, setProfile] = useState('deep')

  useEffect(() => { if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight }, [huntSteps])
  useEffect(() => { if (targets.length > 0 && !selectedTargetId) setSelectedTargetId(targets[0].id) }, [targets, selectedTargetId])

  const doStart = async () => {
    if (!selectedTargetId) { toast('Select a target first', 'warn'); return }
    await startHunt(selectedTargetId, critique, profile)
    toast('Hunt started', 'success')
  }

  const phaseColors: Record<string, string> = {
    recon: 'text-blue-400', hypothesis: 'text-purple-400', explore: 'text-cyan-400',
    scan: 'text-yellow-400', validate: 'text-green-400', critique: 'text-orange-400',
    report: 'text-pink-400', done: 'text-green-300', error: 'text-red-400', stopped: 'text-gray-400',
  }

  return (
    <div className="flex flex-col h-full">
      {/* Config bar */}
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0 flex-wrap">
        <select className="burp-input text-xs w-44" value={selectedTargetId} onChange={e => setSelectedTargetId(e.target.value)} disabled={huntRunning}>
          <option value="">-- Select Target --</option>
          {targets.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select>
        <select className="burp-input text-xs w-28" value={profile} onChange={e => setProfile(e.target.value)} disabled={huntRunning}>
          <option value="quick">Quick</option><option value="normal">Normal</option>
          <option value="deep">Deep</option><option value="api">API</option>
        </select>
        <label className="flex items-center gap-1 text-xs text-burp-text-muted">
          <input type="checkbox" checked={critique} onChange={e => setCritique(e.target.checked)} disabled={huntRunning} className="accent-burp-accent" />
          Critique
        </label>
        {huntRunning ? (
          <button onClick={stopHunt} className="burp-btn flex items-center gap-1 text-xs text-red-400"><Square size={12} /> Stop</button>
        ) : (
          <button onClick={doStart} className="burp-btn flex items-center gap-1 text-xs bg-green-700 text-white font-semibold px-3" disabled={!selectedTargetId}>
            <Play size={12} /> Hunt
          </button>
        )}
        {huntSteps.length > 0 && !huntRunning && <button onClick={clearHunt} className="burp-btn text-xs"><Trash2 size={10} /> Clear</button>}
        <span className="text-[10px] text-burp-text-muted ml-auto">{huntSteps.length} step(s)</span>
      </div>

      {/* Summary */}
      {huntSummary && (
        <div className="grid grid-cols-6 gap-2 p-2 border-b border-burp-border bg-burp-panel text-center text-xs">
          <Stat label="Crawled" value={huntSummary.crawled_urls} />
          <Stat label="Raw" value={huntSummary.raw_findings} color="text-yellow-400" />
          <Stat label="Validated" value={huntSummary.validated_findings} color="text-green-400" />
          <Stat label="Critiqued" value={huntSummary.critiqued_findings} color="text-cyan-400" />
          <Stat label="Reports" value={huntSummary.reports} color="text-burp-accent" />
          <Stat label="Submitted" value={huntSummary.submissions} color="text-pink-400" />
        </div>
      )}

      {/* Step log */}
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
        {huntRunning && <div className="flex items-center gap-2 py-1 text-yellow-400 animate-pulse"><RefreshCw size={12} className="animate-spin" />Running...</div>}
      </div>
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
  const [showAdvanced, setShowAdvanced] = useState(false)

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

        {/* Advanced options */}
        <button onClick={() => setShowAdvanced(!showAdvanced)} className="flex items-center gap-1 text-[10px] text-burp-text-muted hover:text-burp-text">
          {showAdvanced ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
          Advanced Validator Options
        </button>
        {showAdvanced && (
          <div className="p-2 border border-burp-border rounded bg-burp-bg space-y-1">
            <div>
              <label className="text-[10px] text-burp-text-muted">Canary UUID (for LFI/RCE Docker validation)</label>
              <input className="burp-input text-xs w-full font-mono" placeholder="e.g., 550e8400-e29b-41d4-a716-446655440000" value={canaryUUID} onChange={e => setCanaryUUID(e.target.value)} />
            </div>
            <p className="text-[10px] text-burp-text-muted">
              Plant a canary file in a Docker target, then set its UUID here. The LFI/RCE validators will check for this exact value.
            </p>
          </div>
        )}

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
