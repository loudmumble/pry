import { useState, useRef, useEffect } from 'react'
import clsx from 'clsx'
import { Plus, Trash2, Save, FolderOpen, ChevronDown, X } from 'lucide-react'
import { useIntruderStore } from '../../store/intruderStore'
import { Positions } from './Positions'
import { Payloads } from './Payloads'
import { Results } from './Results'
import { MonacoEditor } from '../Common/MonacoEditor'
import { TurboIntruder } from './TurboIntruder'

function RequestGroupOptions() {
  const { requestGroup, setRequestGroup, concurrency, setConcurrency } = useIntruderStore()
  const [activeGroupIdx, setActiveGroupIdx] = useState(0)
  const [throttleMs, setThrottleMs] = useState(0)
  const [followRedirects, setFollowRedirects] = useState(true)
  const [maxRedirects, setMaxRedirects] = useState(5)

  const addRequest = () => {
    const updated = [...requestGroup, 'GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PROTEUS/1.0\r\n\r\n']
    setRequestGroup(updated)
    setActiveGroupIdx(updated.length - 1)
  }

  const removeRequest = (idx: number) => {
    const updated = requestGroup.filter((_, i) => i !== idx)
    setRequestGroup(updated)
    if (activeGroupIdx >= updated.length) {
      setActiveGroupIdx(Math.max(0, updated.length - 1))
    }
  }

  const updateRequest = (idx: number, value: string) => {
    const updated = [...requestGroup]
    updated[idx] = value
    setRequestGroup(updated)
  }

  return (
    <div className="flex flex-col h-full p-4 gap-4 overflow-y-auto">
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Attack Engine</h3>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Concurrent Threads</label>
            <div className="flex items-center gap-2">
              <input
                type="range"
                min={1}
                max={50}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="flex-1 accent-burp-accent"
              />
              <span className="text-xs font-mono text-burp-text-bright w-8 text-right">{concurrency}</span>
            </div>
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Throttle (ms between requests)</label>
            <input
              type="number"
              min={0}
              max={10000}
              value={throttleMs}
              onChange={(e) => setThrottleMs(Number(e.target.value))}
              className="burp-input w-full text-xs"
            />
          </div>
        </div>
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Request Handling</h3>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={followRedirects}
              onChange={(e) => setFollowRedirects(e.target.checked)}
              className="accent-burp-accent"
            />
            Follow redirects
          </label>
          {followRedirects && (
            <div className="ml-6">
              <label className="block text-xs text-burp-text-muted mb-1">Max redirects</label>
              <input
                type="number"
                min={1}
                max={20}
                value={maxRedirects}
                onChange={(e) => setMaxRedirects(Number(e.target.value))}
                className="burp-input w-24 text-xs"
              />
            </div>
          )}
        </div>
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-1">Request Group</h3>
        <p className="text-xs text-burp-text-muted mb-3">
          Add additional request templates to send alongside the main template for each payload combination.
        </p>
      </section>

      <div className="flex items-center gap-2">
        <button onClick={addRequest} className="burp-btn text-xs py-1 flex items-center gap-1">
          <Plus size={12} /> Add Request
        </button>
        <span className="text-xs text-burp-text-muted">
          {requestGroup.length} grouped request{requestGroup.length !== 1 ? 's' : ''}
        </span>
      </div>

      {requestGroup.length > 0 && (
        <div className="flex-1 min-h-0 flex flex-col gap-2">
          <div className="flex items-center gap-1 border-b border-burp-border pb-1">
            {requestGroup.map((_, idx) => (
              <div key={idx} className="flex items-center gap-0.5">
                <button
                  onClick={() => setActiveGroupIdx(idx)}
                  className={clsx(
                    'text-xs px-2 py-0.5 rounded',
                    activeGroupIdx === idx
                      ? 'bg-burp-accent text-white'
                      : 'text-burp-text-muted hover:text-burp-text hover:bg-burp-selected'
                  )}
                >
                  Request {idx + 1}
                </button>
                <button
                  onClick={() => removeRequest(idx)}
                  className="text-burp-text-muted hover:text-burp-method-delete p-0.5"
                  title="Remove"
                >
                  <Trash2 size={10} />
                </button>
              </div>
            ))}
          </div>
          <div className="flex-1 min-h-0">
            {requestGroup[activeGroupIdx] !== undefined && (
              <MonacoEditor
                value={requestGroup[activeGroupIdx]}
                onChange={(v) => updateRequest(activeGroupIdx, v)}
                height="100%"
              />
            )}
          </div>
        </div>
      )}

      {requestGroup.length === 0 && (
        <div className="flex-1 flex items-center justify-center text-burp-text-muted text-sm">
          No grouped requests. Add one to send multiple requests per payload combination.
        </div>
      )}
    </div>
  )
}

function SaveLoadDropdown() {
  const { saveAttack, loadAttack, listSavedAttacks, deleteSavedAttack } = useIntruderStore()
  const [isOpen, setIsOpen] = useState(false)
  const [saveName, setSaveName] = useState('')
  const [savedList, setSavedList] = useState<string[]>([])
  const dropdownRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (isOpen) setSavedList(listSavedAttacks())
  }, [isOpen, listSavedAttacks])

  useEffect(() => {
    function handleOutside(e: MouseEvent) {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) setIsOpen(false)
    }
    if (isOpen) {
      document.addEventListener('mousedown', handleOutside)
      return () => document.removeEventListener('mousedown', handleOutside)
    }
  }, [isOpen])

  const handleSave = () => {
    const name = saveName.trim()
    if (!name) return
    saveAttack(name)
    setSaveName('')
    setSavedList(listSavedAttacks())
  }

  const handleLoad = (name: string) => {
    loadAttack(name)
    setIsOpen(false)
  }

  const handleDelete = (name: string, e: React.MouseEvent) => {
    e.stopPropagation()
    deleteSavedAttack(name)
    setSavedList(listSavedAttacks())
  }

  return (
    <div ref={dropdownRef} className="relative">
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1"
      >
        <Save size={11} />
        Configs
        <ChevronDown size={10} className={clsx('transition-transform', isOpen && 'rotate-180')} />
      </button>
      {isOpen && (
        <div className="absolute top-full left-0 mt-1 w-64 bg-burp-panel border border-burp-border rounded-md shadow-xl z-50">
          <div className="p-2 border-b border-burp-border">
            <div className="flex gap-1">
              <input
                value={saveName}
                onChange={e => setSaveName(e.target.value)}
                onKeyDown={e => { if (e.key === 'Enter') handleSave() }}
                placeholder="Config name..."
                className="burp-input text-xs py-1 flex-1"
              />
              <button onClick={handleSave} className="burp-btn text-xs py-1 px-2">
                <Save size={11} />
              </button>
            </div>
          </div>
          <div className="max-h-48 overflow-y-auto">
            {savedList.length === 0 ? (
              <div className="px-3 py-2 text-xs text-burp-text-muted">No saved configs</div>
            ) : (
              savedList.map(name => (
                <div
                  key={name}
                  onClick={() => handleLoad(name)}
                  className="flex items-center justify-between px-3 py-1.5 text-xs text-burp-text hover:bg-burp-selected cursor-pointer"
                >
                  <span className="flex items-center gap-1.5">
                    <FolderOpen size={11} className="text-burp-accent" />
                    {name}
                  </span>
                  <button
                    onClick={(e) => handleDelete(name, e)}
                    className="text-burp-text-muted hover:text-burp-method-delete p-0.5"
                  >
                    <X size={11} />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function TargetBar() {
  const { template, attackType, isRunning, results, total } = useIntruderStore()
  const hostMatch = template.match(/Host:\s*(\S+)/i)
  const methodMatch = template.match(/^(\S+)\s+(\S+)/m)
  const host = hostMatch?.[1] || '—'
  const method = methodMatch?.[1] || 'GET'
  const path = methodMatch?.[2] || '/'
  const positions = (template.match(/§/g) || []).length / 2

  return (
    <div className="flex items-center gap-3 px-3 py-2 bg-burp-sidebar border-b border-burp-border shrink-0">
      <div className="flex items-center gap-2">
        <span className="text-[10px] font-bold text-burp-text-muted uppercase">Target</span>
        <span className="text-xs font-mono text-burp-method-get font-bold">{method}</span>
        <span className="text-xs font-mono text-burp-accent">{host}</span>
        <span className="text-xs font-mono text-burp-text-muted truncate max-w-[300px]">{path}</span>
      </div>
      <div className="flex items-center gap-3 ml-auto text-[10px] text-burp-text-muted">
        <span>Attack: <span className="text-burp-text-bright font-medium">{attackType.replace('_', ' ')}</span></span>
        <span>Positions: <span className="text-burp-text-bright font-medium">{positions}</span></span>
        {isRunning && (
          <span className="flex items-center gap-1">
            <span className="w-1.5 h-1.5 bg-green-400 rounded-full animate-pulse" />
            <span className="text-green-400 font-medium">{results.length} / {total}</span>
          </span>
        )}
        {!isRunning && results.length > 0 && (
          <span>Results: <span className="text-burp-text-bright font-medium">{results.length}</span></span>
        )}
      </div>
    </div>
  )
}

export function IntruderTool() {
  const { activeTab, setActiveTab } = useIntruderStore()

  const tabs = [
    { id: 'positions' as const, label: 'Positions' },
    { id: 'payloads' as const, label: 'Payloads' },
    { id: 'options' as const, label: 'Options' },
    { id: 'results' as const, label: 'Results' },
    { id: 'turbo' as const, label: 'TurboIntruder' },
  ]

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      <TargetBar />
      <div className="flex items-center border-b border-burp-border bg-burp-panel shrink-0">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={clsx('tool-tab', activeTab === tab.id && 'active')}
          >
            {tab.label}
          </button>
        ))}
        <div className="ml-auto pr-2">
          <SaveLoadDropdown />
        </div>
      </div>
      <div className="flex-1 min-h-0">
        {activeTab === 'positions' && <Positions />}
        {activeTab === 'payloads' && <Payloads />}
        {activeTab === 'options' && <RequestGroupOptions />}
        {activeTab === 'results' && <Results />}
        {activeTab === 'turbo' && <TurboIntruder />}
      </div>
    </div>
  )
}
