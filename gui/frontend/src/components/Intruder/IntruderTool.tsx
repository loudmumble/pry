import { useState, useRef, useEffect } from 'react'
import clsx from 'clsx'
import { Plus, Trash2, Save, FolderOpen, ChevronDown, X, Clock, Repeat2, ToggleLeft, ToggleRight, Hash, Square, Zap } from 'lucide-react'
import { useIntruderStore, GrepMatchConfig, GrepExtractConfig, CustomHeader } from '../../store/intruderStore'
import { Positions } from './Positions'
import { Payloads } from './Payloads'
import { Results } from './Results'
import { TurboIntruder } from './TurboIntruder'

// ─── TargetBar ───────────────────────────────────────────────────────────────

function TargetBar() {
  const { template, scheme, setScheme, setTemplate, attackType, isRunning, results, total } = useIntruderStore()

  const hostMatch = template.match(/Host:\s*([^\r\n:]+)(?::(\d+))?/i)
  const methodMatch = template.match(/^(\S+)\s+(\S+)/m)
  const host = hostMatch?.[1]?.trim() || ''
  const portFromHost = hostMatch?.[2] ? parseInt(hostMatch[2]) : null
  const method = methodMatch?.[1] || 'GET'
  const path = methodMatch?.[2] || '/'
  const positions = (template.match(/§/g) || []).length / 2

  const isHttps = scheme === 'https'
  const port = portFromHost ?? (isHttps ? 443 : 80)

  const methodColors: Record<string, string> = {
    GET: 'text-burp-method-get', POST: 'text-burp-method-post',
    PUT: 'text-yellow-400', DELETE: 'text-burp-method-delete',
    PATCH: 'text-orange-400', OPTIONS: 'text-purple-400', HEAD: 'text-sky-400',
  }
  const methodColor = methodColors[method] ?? 'text-burp-text'

  const updateHost = (newHost: string) => {
    const hostLine = template.match(/^(Host:\s*)([^\r\n]+)/im)
    if (hostLine) {
      const portSuffix = portFromHost ? `:${portFromHost}` : ''
      setTemplate(template.replace(hostLine[0], `${hostLine[1]}${newHost}${portSuffix}`))
    } else {
      const firstLine = template.match(/^[^\r\n]+\r?\n/m)
      if (firstLine) {
        setTemplate(template.replace(firstLine[0], `${firstLine[0]}Host: ${newHost}\r\n`))
      }
    }
  }

  const updatePort = (newPort: string) => {
    const portNum = parseInt(newPort)
    if (isNaN(portNum) || portNum < 1 || portNum > 65535) return
    const hostLine = template.match(/^(Host:\s*)([^\r\n:]+)(?::(\d+))?/im)
    if (hostLine) {
      setTemplate(template.replace(hostLine[0], `${hostLine[1]}${hostLine[2].trim()}:${portNum}`))
    }
  }

  const targetUrl = `${scheme}://${host}${port !== (isHttps ? 443 : 80) ? `:${port}` : ''}${path}`

  const setTargetUrl = (raw: string) => {
    try {
      const u = new URL(raw)
      if (u.protocol === 'https:' || u.protocol === 'http:') {
        setScheme(u.protocol.replace(':', '') as 'http' | 'https')
        const newHost = u.hostname
        const newPort = u.port ? parseInt(u.port) : null
        updateHost(newHost)
        if (newPort) updatePort(String(newPort))
        // Update request line path
        const requestLine = template.match(/^(\S+)\s+(\S+)\s*(.*)/m)
        if (requestLine) {
          const newPath = (u.pathname + u.search + u.hash) || '/'
          setTemplate(template.replace(requestLine[0], `${requestLine[1]} ${newPath} ${requestLine[3] || ''}`.trimEnd()))
        }
      }
    } catch {
      // Allow partial typing — update host directly for non-URL input
      updateHost(raw)
    }
  }

  return (
    <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
      {/* Method (read-only, derived from template) */}
      <span className={clsx('burp-input text-xs py-1 px-2 font-mono font-bold text-center w-20 shrink-0', methodColor)}>
        {method}
      </span>

      {/* Target URL — editable */}
      <input
        value={targetUrl}
        onChange={(e) => setTargetUrl(e.target.value)}
        placeholder="https://target.example.com/path"
        className="burp-input flex-1 text-xs py-1 font-mono"
        spellCheck={false}
      />

      {/* Stats + Start/Stop Attack */}
      <div className="flex items-center gap-3 text-[11px] text-burp-text-muted shrink-0">
        <span className="flex items-center gap-1">
          <Hash size={11} />
          <span className="text-burp-text-bright font-medium">{positions}</span>
          <span>pos</span>
        </span>
        <span className="flex items-center gap-1">
          <Repeat2 size={11} />
          <span className="text-burp-accent font-medium capitalize">{attackType.replace('_', ' ')}</span>
        </span>
        {isRunning && (
          <span className="flex items-center gap-1.5 text-green-400">
            <span className="w-1.5 h-1.5 bg-green-400 rounded-full animate-pulse" />
            <span className="font-mono font-medium">{results.length} / {total}</span>
          </span>
        )}
        {!isRunning && results.length > 0 && (
          <span className="text-burp-text-bright font-medium">{results.length} result{results.length !== 1 ? 's' : ''}</span>
        )}
      </div>
      {isRunning ? (
        <button
          onClick={() => useIntruderStore.getState().stopAttack()}
          className="burp-btn flex items-center gap-1.5 text-xs py-1 text-burp-method-delete border-burp-method-delete/30 shrink-0"
        >
          <Square size={12} /> Stop
        </button>
      ) : (
        <button
          onClick={() => useIntruderStore.getState().startAttack()}
          disabled={positions === 0}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 shrink-0 disabled:opacity-50"
        >
          <Zap size={12} /> Start Attack
        </button>
      )}
    </div>
  )
}

// ─── SaveLoadDropdown ─────────────────────────────────────────────────────────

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
        <div className="absolute top-full right-0 mt-1 w-64 bg-burp-panel border border-burp-border rounded-md shadow-xl z-50">
          <div className="p-2 border-b border-burp-border">
            <p className="text-[10px] text-burp-text-muted mb-2">Save all attack settings — template, payloads, positions, grep rules, headers</p>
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
                  onClick={() => { loadAttack(name); setIsOpen(false) }}
                  className="flex items-center justify-between px-3 py-1.5 text-xs text-burp-text hover:bg-burp-selected cursor-pointer"
                >
                  <span className="flex items-center gap-1.5">
                    <FolderOpen size={11} className="text-burp-accent" />
                    {name}
                  </span>
                  <button
                    onClick={(e) => { e.stopPropagation(); deleteSavedAttack(name); setSavedList(listSavedAttacks()) }}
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

// ─── GrepMatchEditor ──────────────────────────────────────────────────────────

function GrepMatchEditor() {
  const { grepMatchLines, setGrepMatchLines } = useIntruderStore()

  const add = () => {
    const id = `gm-${Date.now()}`
    setGrepMatchLines([...grepMatchLines, { id, pattern: '', isRegex: false, enabled: true }])
  }

  const update = (id: string, updates: Partial<GrepMatchConfig>) => {
    setGrepMatchLines(grepMatchLines.map(g => g.id === id ? { ...g, ...updates } : g))
  }

  const remove = (id: string) => {
    setGrepMatchLines(grepMatchLines.filter(g => g.id !== id))
  }

  return (
    <section>
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-xs font-semibold text-burp-text-bright">Grep – Match</h3>
        <button onClick={add} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
          <Plus size={11} /> Add
        </button>
      </div>
      <p className="text-[10px] text-burp-text-muted mb-2">Flag responses containing these patterns. Columns appear in Results.</p>
      {grepMatchLines.length === 0 ? (
        <div className="text-xs text-burp-text-muted italic py-1">No grep match rules</div>
      ) : (
        <div className="space-y-1">
          {grepMatchLines.map(gm => (
            <div key={gm.id} className="flex items-center gap-1.5">
              <button
                onClick={() => update(gm.id, { enabled: !gm.enabled })}
                className={clsx('shrink-0', gm.enabled ? 'text-burp-accent' : 'text-burp-text-muted')}
                title={gm.enabled ? 'Enabled' : 'Disabled'}
              >
                {gm.enabled ? <ToggleRight size={16} /> : <ToggleLeft size={16} />}
              </button>
              <input
                value={gm.pattern}
                onChange={e => update(gm.id, { pattern: e.target.value })}
                placeholder="Pattern..."
                className="burp-input text-xs py-0.5 flex-1 font-mono"
              />
              <label className="flex items-center gap-1 text-[10px] text-burp-text-muted cursor-pointer shrink-0">
                <input
                  type="checkbox"
                  checked={gm.isRegex}
                  onChange={e => update(gm.id, { isRegex: e.target.checked })}
                  className="accent-burp-accent"
                />
                Regex
              </label>
              <button onClick={() => remove(gm.id)} className="text-burp-text-muted hover:text-burp-method-delete shrink-0">
                <X size={12} />
              </button>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}

// ─── GrepExtractEditor ────────────────────────────────────────────────────────

function GrepExtractEditor() {
  const { grepExtracts, setGrepExtracts } = useIntruderStore()

  const add = () => {
    setGrepExtracts([...grepExtracts, { name: '', pattern: '', isRegex: true, group: 1, useOffsets: false, startOffset: 0, endOffset: 0 }])
  }

  const update = (idx: number, updates: Partial<GrepExtractConfig>) => {
    const updated = grepExtracts.map((e, i) => i === idx ? { ...e, ...updates } : e)
    setGrepExtracts(updated)
  }

  const remove = (idx: number) => {
    setGrepExtracts(grepExtracts.filter((_, i) => i !== idx))
  }

  return (
    <section>
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-xs font-semibold text-burp-text-bright">Grep – Extract</h3>
        <button onClick={add} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
          <Plus size={11} /> Add
        </button>
      </div>
      <p className="text-[10px] text-burp-text-muted mb-2">Extract values from responses. Extracted values appear in Results columns.</p>
      {grepExtracts.length === 0 ? (
        <div className="text-xs text-burp-text-muted italic py-1">No extract rules</div>
      ) : (
        <div className="space-y-2">
          {grepExtracts.map((ge, idx) => (
            <div key={idx} className="bg-burp-bg rounded border border-burp-border p-2 space-y-1.5">
              <div className="flex items-center gap-1.5">
                <input
                  value={ge.name}
                  onChange={e => update(idx, { name: e.target.value })}
                  placeholder="Column name..."
                  className="burp-input text-xs py-0.5 w-28 shrink-0"
                />
                <input
                  value={ge.pattern}
                  onChange={e => update(idx, { pattern: e.target.value })}
                  placeholder="Pattern / regex..."
                  className="burp-input text-xs py-0.5 flex-1 font-mono"
                />
                <label className="flex items-center gap-1 text-[10px] text-burp-text-muted cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={ge.isRegex}
                    onChange={e => update(idx, { isRegex: e.target.checked })}
                    className="accent-burp-accent"
                  />
                  Regex
                </label>
                {ge.isRegex && (
                  <div className="flex items-center gap-1 shrink-0">
                    <span className="text-[10px] text-burp-text-muted">Grp</span>
                    <input
                      type="number"
                      min={0}
                      value={ge.group}
                      onChange={e => update(idx, { group: Number(e.target.value) })}
                      className="burp-input text-xs py-0.5 w-10"
                    />
                  </div>
                )}
                <button onClick={() => remove(idx)} className="text-burp-text-muted hover:text-burp-method-delete shrink-0">
                  <X size={12} />
                </button>
              </div>
              {/* Offset-based extraction toggle */}
              <div className="flex items-center gap-2">
                <label className="flex items-center gap-1 text-[10px] text-burp-text-muted cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={ge.useOffsets}
                    onChange={e => update(idx, { useOffsets: e.target.checked })}
                    className="accent-burp-accent"
                  />
                  Extract by offset
                </label>
                {ge.useOffsets && (
                  <>
                    <div className="flex items-center gap-1 shrink-0">
                      <span className="text-[10px] text-burp-text-muted">Start</span>
                      <input
                        type="number"
                        min={0}
                        value={ge.startOffset}
                        onChange={e => update(idx, { startOffset: Number(e.target.value) })}
                        className="burp-input text-xs py-0.5 w-16"
                      />
                    </div>
                    <div className="flex items-center gap-1 shrink-0">
                      <span className="text-[10px] text-burp-text-muted">End</span>
                      <input
                        type="number"
                        min={0}
                        value={ge.endOffset}
                        onChange={e => update(idx, { endOffset: Number(e.target.value) })}
                        className="burp-input text-xs py-0.5 w-16"
                      />
                    </div>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}

// ─── CustomHeadersEditor ──────────────────────────────────────────────────────

function CustomHeadersEditor() {
  const { customHeaders, setCustomHeaders } = useIntruderStore()

  const add = () => {
    const id = `ch-${Date.now()}`
    setCustomHeaders([...customHeaders, { id, name: '', value: '', enabled: true }])
  }

  const update = (id: string, updates: Partial<CustomHeader>) => {
    setCustomHeaders(customHeaders.map(h => h.id === id ? { ...h, ...updates } : h))
  }

  const remove = (id: string) => {
    setCustomHeaders(customHeaders.filter(h => h.id !== id))
  }

  return (
    <section>
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-xs font-semibold text-burp-text-bright">Request Headers</h3>
        <button onClick={add} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
          <Plus size={11} /> Add
        </button>
      </div>
      <p className="text-[10px] text-burp-text-muted mb-2">Add or override headers on every attack request.</p>
      {customHeaders.length === 0 ? (
        <div className="text-xs text-burp-text-muted italic py-1">No custom headers</div>
      ) : (
        <div className="space-y-1">
          {customHeaders.map(h => (
            <div key={h.id} className="flex items-center gap-1.5">
              <button
                onClick={() => update(h.id, { enabled: !h.enabled })}
                className={clsx('shrink-0', h.enabled ? 'text-burp-accent' : 'text-burp-text-muted')}
              >
                {h.enabled ? <ToggleRight size={16} /> : <ToggleLeft size={16} />}
              </button>
              <input
                value={h.name}
                onChange={e => update(h.id, { name: e.target.value })}
                placeholder="Header-Name"
                className="burp-input text-xs py-0.5 w-40 font-mono shrink-0"
              />
              <span className="text-burp-text-muted text-xs shrink-0">:</span>
              <input
                value={h.value}
                onChange={e => update(h.id, { value: e.target.value })}
                placeholder="value"
                className="burp-input text-xs py-0.5 flex-1 font-mono"
              />
              <button onClick={() => remove(h.id)} className="text-burp-text-muted hover:text-burp-method-delete shrink-0">
                <X size={12} />
              </button>
            </div>
          ))}
        </div>
      )}
    </section>
  )
}

// ─── AttackOptions ────────────────────────────────────────────────────────────

function AttackOptions() {
  const {
    concurrency, setConcurrency,
    throttleMs, setThrottleMs,
    timeout, setTimeout,
    followRedirects, setFollowRedirects,
    maxRedirects, setMaxRedirects,
    requestGroup, setRequestGroup,
    resourcePoolEnabled, setResourcePoolEnabled,
    resourcePoolMaxConcurrency, setResourcePoolMaxConcurrency,
    resourcePoolRequestDelay, setResourcePoolRequestDelay,
    resourcePoolDelayIncrement, setResourcePoolDelayIncrement,
    resourcePoolRandomDelay, setResourcePoolRandomDelay,
  } = useIntruderStore()
  const [activeGroupIdx, setActiveGroupIdx] = useState(0)

  const addRequest = () => {
    const updated = [...requestGroup, 'GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pry/1.0\r\n\r\n']
    setRequestGroup(updated)
    setActiveGroupIdx(updated.length - 1)
  }

  const removeRequest = (idx: number) => {
    const updated = requestGroup.filter((_, i) => i !== idx)
    setRequestGroup(updated)
    if (activeGroupIdx >= updated.length) setActiveGroupIdx(Math.max(0, updated.length - 1))
  }

  return (
    <div className="flex flex-col h-full p-4 gap-5 overflow-y-auto">
      {/* Attack Engine */}
      <section>
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider mb-3 flex items-center gap-1.5">
          <Clock size={12} /> Attack Engine
        </h3>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Concurrent Threads</label>
            <div className="flex items-center gap-2">
              <input
                type="range" min={1} max={50} value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="flex-1 accent-burp-accent"
              />
              <span className="text-xs font-mono text-burp-text-bright w-8 text-right">{concurrency}</span>
            </div>
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Throttle (ms)</label>
            <input
              type="number" min={0} max={60000} value={throttleMs}
              onChange={(e) => setThrottleMs(Number(e.target.value))}
              className="burp-input w-full text-xs"
            />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Timeout (ms)</label>
            <input
              type="number" min={1000} max={300000} step={1000} value={timeout}
              onChange={(e) => setTimeout(Number(e.target.value))}
              className="burp-input w-full text-xs"
            />
          </div>
        </div>
      </section>

      {/* Request Handling */}
      <section>
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider mb-3">Request Handling</h3>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox" checked={followRedirects}
              onChange={(e) => setFollowRedirects(e.target.checked)}
              className="accent-burp-accent"
            />
            Follow redirects
          </label>
          {followRedirects && (
            <div className="ml-6 flex items-center gap-2">
              <label className="text-xs text-burp-text-muted">Max redirects</label>
              <input
                type="number" min={1} max={20} value={maxRedirects}
                onChange={(e) => setMaxRedirects(Number(e.target.value))}
                className="burp-input w-20 text-xs"
              />
            </div>
          )}
        </div>
      </section>

      {/* Resource Pool */}
      <section>
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider mb-3">Resource Pool</h3>
        <div className="space-y-3">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox" checked={resourcePoolEnabled}
              onChange={(e) => setResourcePoolEnabled(e.target.checked)}
              className="accent-burp-accent"
            />
            Use custom resource pool
          </label>
          {resourcePoolEnabled && (
            <div className="ml-6 space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Max concurrent requests</label>
                  <div className="flex items-center gap-2">
                    <input
                      type="range" min={1} max={100} value={resourcePoolMaxConcurrency}
                      onChange={(e) => setResourcePoolMaxConcurrency(Number(e.target.value))}
                      className="flex-1 accent-burp-accent"
                    />
                    <span className="text-xs font-mono text-burp-text-bright w-8 text-right">{resourcePoolMaxConcurrency}</span>
                  </div>
                </div>
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Delay between requests (ms)</label>
                  <input
                    type="number" min={0} max={60000} value={resourcePoolRequestDelay}
                    onChange={(e) => setResourcePoolRequestDelay(Number(e.target.value))}
                    className="burp-input w-full text-xs"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Delay increment on failure (ms)</label>
                  <input
                    type="number" min={0} max={60000} value={resourcePoolDelayIncrement}
                    onChange={(e) => setResourcePoolDelayIncrement(Number(e.target.value))}
                    className="burp-input w-full text-xs"
                  />
                </div>
                <div className="flex items-end pb-1">
                  <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
                    <input
                      type="checkbox" checked={resourcePoolRandomDelay}
                      onChange={(e) => setResourcePoolRandomDelay(e.target.checked)}
                      className="accent-burp-accent"
                    />
                    Add random jitter to delay
                  </label>
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      <div className="h-px bg-burp-border" />

      {/* Grep Match */}
      <GrepMatchEditor />

      <div className="h-px bg-burp-border" />

      {/* Grep Extract */}
      <GrepExtractEditor />

      <div className="h-px bg-burp-border" />

      {/* Custom Headers */}
      <CustomHeadersEditor />

      <div className="h-px bg-burp-border" />

      {/* Request Group */}
      <section>
        <div className="flex items-center justify-between mb-2">
          <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider">Request Group</h3>
          <button onClick={addRequest} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
            <Plus size={11} /> Add
          </button>
        </div>
        <p className="text-[10px] text-burp-text-muted mb-2">
          Additional requests sent alongside the main template for each payload — useful for session token refresh, CSRF, etc.
        </p>
        {requestGroup.length > 0 && (
          <>
            <div className="flex items-center gap-1 flex-wrap">
              {requestGroup.map((_, idx) => (
                <div key={idx} className="flex items-center gap-0.5">
                  <button
                    onClick={() => setActiveGroupIdx(idx)}
                    className={clsx(
                      'text-xs px-2 py-0.5 rounded',
                      activeGroupIdx === idx ? 'bg-burp-accent text-white' : 'text-burp-text-muted hover:text-burp-text hover:bg-burp-selected'
                    )}
                  >
                    #{idx + 1}
                  </button>
                  <button onClick={() => removeRequest(idx)} className="text-burp-text-muted hover:text-burp-method-delete p-0.5">
                    <Trash2 size={10} />
                  </button>
                </div>
              ))}
            </div>
            {requestGroup[activeGroupIdx] !== undefined && (
              <textarea
                value={requestGroup[activeGroupIdx]}
                onChange={(e) => {
                  const updated = [...requestGroup]
                  updated[activeGroupIdx] = e.target.value
                  setRequestGroup(updated)
                }}
                className="w-full h-40 mt-2 bg-burp-bg border border-burp-border rounded text-xs font-mono text-burp-text p-2 resize-y focus:outline-none focus:border-burp-accent"
                spellCheck={false}
                placeholder="GET / HTTP/1.1&#10;Host: example.com&#10;..."
              />
            )}
          </>
        )}
      </section>
    </div>
  )
}

// ─── IntruderTool ─────────────────────────────────────────────────────────────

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
        {activeTab === 'options' && <AttackOptions />}
        {activeTab === 'results' && <Results />}
        {activeTab === 'turbo' && <TurboIntruder />}
      </div>
    </div>
  )
}
