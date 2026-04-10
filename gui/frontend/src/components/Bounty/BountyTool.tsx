import { useState, useEffect, useCallback, useRef } from 'react'
import clsx from 'clsx'
import {
  Trophy,
  Plus,
  Trash2,
  Play,
  Square,
  Shield,
  Globe,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Zap,
  RefreshCw,
  Search,
} from 'lucide-react'
import { useBountyStore, BountyTab, BountyTarget, BountyHuntStep } from '../../store/bountyStore'
import { useToastStore } from '../../store/toastStore'

export function BountyTool() {
  const {
    activeTab, setActiveTab,
    targets, selectedTarget, loadTargets, addTarget, deleteTarget, selectTarget,
    huntRunning, huntSteps, huntSummary, startHunt, stopHunt, clearHunt,
    validationResults, validateFinding,
    platforms, loadPlatforms,
    subscribe,
  } = useBountyStore()

  const addToast = useToastStore((s) => s.addToast)

  useEffect(() => {
    loadTargets()
    loadPlatforms()
    const unsub = subscribe()
    return unsub
  }, [loadTargets, loadPlatforms, subscribe])

  const tabs: { id: BountyTab; label: string; icon: React.ReactNode }[] = [
    { id: 'targets', label: 'Targets', icon: <Globe size={13} /> },
    { id: 'hunt', label: 'Hunt', icon: <Zap size={13} /> },
    { id: 'validation', label: 'Validation', icon: <Shield size={13} /> },
    { id: 'platforms', label: 'Platforms', icon: <Trophy size={13} /> },
  ]

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Tab bar */}
      <div className="flex items-center gap-0 border-b border-burp-border bg-burp-panel shrink-0">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={clsx(
              'flex items-center gap-1.5 px-3 py-1.5 text-xs border-b-2 transition-colors',
              activeTab === tab.id
                ? 'border-burp-accent text-burp-accent font-semibold'
                : 'border-transparent text-burp-text-muted hover:text-burp-text'
            )}
          >
            {tab.icon}
            {tab.label}
          </button>
        ))}
        <div className="flex-1" />
        {huntRunning && (
          <span className="flex items-center gap-1 px-2 text-xs text-yellow-400 animate-pulse">
            <RefreshCw size={12} className="animate-spin" />
            Hunt in progress...
          </span>
        )}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-hidden">
        {activeTab === 'targets' && <TargetsPanel />}
        {activeTab === 'hunt' && <HuntPanel />}
        {activeTab === 'validation' && <ValidationPanel />}
        {activeTab === 'platforms' && <PlatformsPanel />}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// TARGETS PANEL
// ═══════════════════════════════════════════════════════════════════════

function TargetsPanel() {
  const { targets, selectedTarget, loadTargets, addTarget, deleteTarget, selectTarget, startHunt } = useBountyStore()
  const addToast = useToastStore((s) => s.addToast)
  const [showAdd, setShowAdd] = useState(false)
  const [addForm, setAddForm] = useState({ name: '', type: 'web', platform: 'hackerone', program: '', urls: '', notes: '' })

  const handleAdd = async () => {
    if (!addForm.name || !addForm.urls) {
      addToast('Name and URLs are required', 'warn')
      return
    }
    const urls = addForm.urls.split('\n').map((u) => u.trim()).filter(Boolean)
    try {
      await addTarget(addForm.name, addForm.type, addForm.platform, addForm.program, addForm.notes, urls)
      addToast(`Target "${addForm.name}" added`, 'success')
      setShowAdd(false)
      setAddForm({ name: '', type: 'web', platform: 'hackerone', program: '', urls: '', notes: '' })
    } catch (e) {
      addToast(`Failed: ${e}`, 'error')
    }
  }

  const handleDelete = async (id: string) => {
    await deleteTarget(id)
    addToast('Target deleted', 'info')
  }

  const handleStartHunt = async (target: BountyTarget) => {
    try {
      await startHunt(target.id, true, 'deep')
      addToast(`Hunt started: ${target.name}`, 'success')
    } catch (e) {
      addToast(`Hunt failed: ${e}`, 'error')
    }
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0">
        <button onClick={() => setShowAdd(!showAdd)} className="burp-btn flex items-center gap-1 text-xs">
          <Plus size={12} /> Add Target
        </button>
        <button onClick={loadTargets} className="burp-btn flex items-center gap-1 text-xs">
          <RefreshCw size={12} /> Refresh
        </button>
        <span className="text-xs text-burp-text-muted ml-auto">{targets.length} target(s)</span>
      </div>

      {/* Add form */}
      {showAdd && (
        <div className="p-3 border-b border-burp-border bg-burp-panel space-y-2">
          <div className="grid grid-cols-2 gap-2">
            <input className="burp-input text-xs" placeholder="Target name" value={addForm.name} onChange={(e) => setAddForm({ ...addForm, name: e.target.value })} />
            <select className="burp-input text-xs" value={addForm.type} onChange={(e) => setAddForm({ ...addForm, type: e.target.value })}>
              <option value="web">Web</option>
              <option value="api">API</option>
              <option value="mobile">Mobile</option>
              <option value="source">Source Code</option>
              <option value="docker">Docker</option>
            </select>
            <select className="burp-input text-xs" value={addForm.platform} onChange={(e) => setAddForm({ ...addForm, platform: e.target.value })}>
              <option value="hackerone">HackerOne</option>
              <option value="bugcrowd">Bugcrowd</option>
              <option value="hackenproof">Hackenproof</option>
              <option value="custom">Custom</option>
            </select>
            <input className="burp-input text-xs" placeholder="Program ID/slug" value={addForm.program} onChange={(e) => setAddForm({ ...addForm, program: e.target.value })} />
          </div>
          <textarea className="burp-input text-xs w-full" rows={3} placeholder="URLs (one per line)" value={addForm.urls} onChange={(e) => setAddForm({ ...addForm, urls: e.target.value })} />
          <textarea className="burp-input text-xs w-full" rows={2} placeholder="Notes (optional)" value={addForm.notes} onChange={(e) => setAddForm({ ...addForm, notes: e.target.value })} />
          <div className="flex gap-2">
            <button onClick={handleAdd} className="burp-btn text-xs bg-burp-accent text-black font-semibold px-3">Add</button>
            <button onClick={() => setShowAdd(false)} className="burp-btn text-xs">Cancel</button>
          </div>
        </div>
      )}

      {/* Target list */}
      <div className="flex-1 overflow-y-auto">
        {targets.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-burp-text-muted">
            <Globe size={32} className="mb-2 opacity-40" />
            <p className="text-sm">No targets configured</p>
            <p className="text-xs mt-1">Add a target to start bounty hunting</p>
          </div>
        ) : (
          <table className="w-full text-xs">
            <thead className="bg-burp-panel sticky top-0">
              <tr className="text-left text-burp-text-muted">
                <th className="px-3 py-1.5">Name</th>
                <th className="px-3 py-1.5">Type</th>
                <th className="px-3 py-1.5">Platform</th>
                <th className="px-3 py-1.5">URLs</th>
                <th className="px-3 py-1.5 w-24">Actions</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr
                  key={t.id}
                  onClick={() => selectTarget(t)}
                  className={clsx(
                    'cursor-pointer border-b border-burp-border hover:bg-burp-panel',
                    selectedTarget?.id === t.id && 'bg-burp-panel'
                  )}
                >
                  <td className="px-3 py-1.5 text-burp-text-bright font-medium">{t.name}</td>
                  <td className="px-3 py-1.5">
                    <span className="px-1.5 py-0.5 rounded bg-burp-sidebar text-burp-text-muted">{t.type}</span>
                  </td>
                  <td className="px-3 py-1.5 text-burp-accent">{t.platform || '-'}</td>
                  <td className="px-3 py-1.5 text-burp-text-muted truncate max-w-[200px]">{t.urls?.join(', ')}</td>
                  <td className="px-3 py-1.5">
                    <div className="flex gap-1">
                      <button onClick={(e) => { e.stopPropagation(); handleStartHunt(t) }} className="burp-btn p-1" title="Start Hunt">
                        <Play size={12} className="text-green-400" />
                      </button>
                      <button onClick={(e) => { e.stopPropagation(); handleDelete(t.id) }} className="burp-btn p-1" title="Delete">
                        <Trash2 size={12} className="text-red-400" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// HUNT PANEL — Real-time streaming of bounty hunt progress
// ═══════════════════════════════════════════════════════════════════════

function HuntPanel() {
  const { huntRunning, huntSteps, huntSummary, stopHunt, clearHunt } = useBountyStore()
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
  }, [huntSteps])

  const phaseColors: Record<string, string> = {
    recon: 'text-blue-400',
    hypothesis: 'text-purple-400',
    explore: 'text-cyan-400',
    scan: 'text-yellow-400',
    validate: 'text-green-400',
    critique: 'text-orange-400',
    report: 'text-pink-400',
    done: 'text-green-300',
    error: 'text-red-400',
    stopped: 'text-gray-400',
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0">
        {huntRunning ? (
          <button onClick={stopHunt} className="burp-btn flex items-center gap-1 text-xs text-red-400">
            <Square size={12} /> Stop Hunt
          </button>
        ) : (
          <span className="text-xs text-burp-text-muted">
            {huntSteps.length > 0 ? 'Hunt complete' : 'Select a target and click Play to start'}
          </span>
        )}
        {huntSteps.length > 0 && !huntRunning && (
          <button onClick={clearHunt} className="burp-btn flex items-center gap-1 text-xs">
            <Trash2 size={12} /> Clear
          </button>
        )}
        <span className="text-xs text-burp-text-muted ml-auto">{huntSteps.length} step(s)</span>
      </div>

      {/* Summary card */}
      {huntSummary && (
        <div className="p-3 border-b border-burp-border bg-burp-panel">
          <div className="grid grid-cols-4 gap-3 text-xs">
            <div className="text-center">
              <div className="text-lg font-bold text-burp-text-bright">{huntSummary.crawled_urls}</div>
              <div className="text-burp-text-muted">URLs Crawled</div>
            </div>
            <div className="text-center">
              <div className="text-lg font-bold text-yellow-400">{huntSummary.raw_findings}</div>
              <div className="text-burp-text-muted">Raw Findings</div>
            </div>
            <div className="text-center">
              <div className="text-lg font-bold text-green-400">{huntSummary.validated_findings}</div>
              <div className="text-burp-text-muted">Validated</div>
            </div>
            <div className="text-center">
              <div className="text-lg font-bold text-burp-accent">{huntSummary.reports}</div>
              <div className="text-burp-text-muted">Reports</div>
            </div>
          </div>
          <div className="text-center mt-2 text-xs text-burp-text-muted">
            Status: <span className="text-burp-text-bright">{huntSummary.status}</span> | Duration: {huntSummary.duration}
          </div>
        </div>
      )}

      {/* Step log */}
      <div ref={scrollRef} className="flex-1 overflow-y-auto font-mono text-xs p-2 space-y-0.5">
        {huntSteps.length === 0 && !huntRunning ? (
          <div className="flex flex-col items-center justify-center h-full text-burp-text-muted">
            <Zap size={32} className="mb-2 opacity-40" />
            <p className="text-sm">No hunt in progress</p>
            <p className="text-xs mt-1">Go to Targets tab and click Play on a target</p>
          </div>
        ) : (
          huntSteps.map((step, i) => (
            <div key={i} className="flex gap-2 py-0.5 hover:bg-burp-panel rounded px-1">
              <span className="text-burp-text-muted shrink-0 w-14">{step.time}</span>
              <span className={clsx('shrink-0 w-20 uppercase font-semibold', phaseColors[step.phase] || 'text-burp-text')}>
                {step.phase}
              </span>
              <span className="text-burp-text">{step.message}</span>
            </div>
          ))
        )}
        {huntRunning && (
          <div className="flex items-center gap-2 py-1 text-yellow-400 animate-pulse">
            <RefreshCw size={12} className="animate-spin" />
            <span>Running...</span>
          </div>
        )}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// VALIDATION PANEL — Run deterministic validators against findings
// ═══════════════════════════════════════════════════════════════════════

function ValidationPanel() {
  const { validationResults, validateFinding } = useBountyStore()
  const addToast = useToastStore((s) => s.addToast)
  const [findingJSON, setFindingJSON] = useState('')

  const handleValidate = async () => {
    if (!findingJSON.trim()) {
      addToast('Paste a finding JSON to validate', 'warn')
      return
    }
    try {
      JSON.parse(findingJSON)
    } catch {
      addToast('Invalid JSON', 'error')
      return
    }
    await validateFinding(findingJSON)
    addToast('Validation complete', 'success')
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-3 border-b border-burp-border bg-burp-panel space-y-2 shrink-0">
        <div className="flex items-center gap-2">
          <Shield size={14} className="text-burp-accent" />
          <span className="text-xs font-semibold text-burp-text-bright">Deterministic Validation</span>
        </div>
        <p className="text-xs text-burp-text-muted">
          Paste a finding JSON below and run deterministic validators. Only findings with proof are real — zero false positives.
        </p>
        <textarea
          className="burp-input text-xs w-full font-mono"
          rows={6}
          placeholder='{"check_name":"sqli-time","url":"https://example.com/?id=1","payload":"1 AND SLEEP(5)","parameter":"id"}'
          value={findingJSON}
          onChange={(e) => setFindingJSON(e.target.value)}
        />
        <button onClick={handleValidate} className="burp-btn flex items-center gap-1 text-xs bg-burp-accent text-black font-semibold px-3">
          <Search size={12} /> Validate
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        {validationResults.length === 0 ? (
          <div className="text-center text-burp-text-muted text-xs py-8">
            No validation results yet
          </div>
        ) : (
          validationResults.map((r, i) => (
            <div key={i} className={clsx(
              'p-3 rounded border text-xs',
              r.validated
                ? 'border-green-600 bg-green-900/20'
                : 'border-burp-border bg-burp-panel'
            )}>
              <div className="flex items-center gap-2 mb-1">
                {r.validated ? (
                  <CheckCircle2 size={14} className="text-green-400" />
                ) : (
                  <XCircle size={14} className="text-red-400" />
                )}
                <span className="font-semibold text-burp-text-bright">
                  {r.validator_id}
                </span>
                <span className={clsx('ml-auto font-mono', r.validated ? 'text-green-400' : 'text-burp-text-muted')}>
                  {(r.confidence * 100).toFixed(0)}% confidence
                </span>
              </div>
              <p className="text-burp-text mt-1">{r.evidence}</p>
              {r.metadata && Object.keys(r.metadata).length > 0 && (
                <div className="mt-2 text-burp-text-muted">
                  {Object.entries(r.metadata).map(([k, v]) => (
                    <span key={k} className="inline-block mr-3">
                      <span className="text-burp-accent">{k}</span>: {v}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  )
}

// ═══════════════════════════════════════════════════════════════════════
// PLATFORMS PANEL — Bug bounty platform connections
// ═══════════════════════════════════════════════════════════════════════

function PlatformsPanel() {
  const { platforms, loadPlatforms } = useBountyStore()

  useEffect(() => {
    loadPlatforms()
  }, [loadPlatforms])

  return (
    <div className="flex flex-col h-full">
      <div className="p-3 border-b border-burp-border bg-burp-panel shrink-0">
        <div className="flex items-center gap-2">
          <Trophy size={14} className="text-burp-accent" />
          <span className="text-xs font-semibold text-burp-text-bright">Bug Bounty Platforms</span>
        </div>
        <p className="text-xs text-burp-text-muted mt-1">
          Configure API keys in <code className="text-burp-accent">~/.pry/bounty.json</code> or via <code className="text-burp-accent">PRY_*</code> environment variables.
        </p>
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        {platforms.length === 0 ? (
          <div className="text-center text-burp-text-muted text-xs py-8">
            No platforms configured. Add API keys to ~/.pry/bounty.json
          </div>
        ) : (
          platforms.map((p) => (
            <div key={p.name} className="flex items-center gap-3 p-3 rounded border border-burp-border bg-burp-panel">
              <div className={clsx(
                'w-2 h-2 rounded-full',
                p.enabled && p.has_key ? 'bg-green-400' : 'bg-red-400'
              )} />
              <div className="flex-1">
                <div className="text-xs font-semibold text-burp-text-bright capitalize">
                  {p.name}
                  {p.is_default && <span className="ml-2 text-burp-accent text-[10px]">(default)</span>}
                </div>
                <div className="text-[10px] text-burp-text-muted">
                  {p.has_key ? 'API key configured' : 'No API key set'}
                  {p.enabled ? ' | Enabled' : ' | Disabled'}
                </div>
              </div>
              {p.enabled && p.has_key ? (
                <CheckCircle2 size={16} className="text-green-400" />
              ) : (
                <AlertTriangle size={16} className="text-yellow-400" />
              )}
            </div>
          ))
        )}
      </div>
    </div>
  )
}
