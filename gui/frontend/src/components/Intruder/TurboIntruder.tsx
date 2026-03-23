import { useState, useMemo, useEffect, useRef } from 'react'
import clsx from 'clsx'
import { Zap, Play, Square, Plus, Save, Trash2, ChevronDown, AlertCircle } from 'lucide-react'
import { useTurboIntruderStore, TurboResult, TurboStats } from '../../store/turboIntruderStore'
import { useToastStore } from '../../store/toastStore'
import { isWailsReady } from '../../store/wailsEnv'

// ---------- Wails bridge ----------

interface TurboGoApp {
  TurboAttack?: (req: {
    script: string
    raw_request: string
    target_url: string
    engine: string
    concurrency: number
    payloads: string
  }) => Promise<void>
  TurboAbort?: () => Promise<void>
}

function getTurboApp(): TurboGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as TurboGoApp
}

type WailsRuntime = {
  EventsOn: (event: string, cb: (...args: unknown[]) => void) => () => void
}

function getRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined') return null
  return (window as unknown as { runtime?: WailsRuntime }).runtime ?? null
}

// ---------- Constants ----------

const ENGINE_LABELS: Record<string, string> = {
  http2_single_packet: 'HTTP/2 Single-Packet',
  http1_threaded: 'HTTP/1.1 Threaded',
  http1_last_byte: 'HTTP/1.1 Last-Byte Sync',
}

type SortField = 'id' | 'status' | 'length' | 'duration'
type SortDir = 'asc' | 'desc'

// ---------- Results table ----------

function StatusCode({ code }: { code: number }) {
  const color =
    code >= 200 && code < 300 ? 'text-green-400'
      : code >= 300 && code < 400 ? 'text-blue-400'
      : code >= 400 && code < 500 ? 'text-yellow-400'
      : code >= 500 ? 'text-red-400'
      : 'text-burp-text-muted'
  return <span className={clsx('font-mono', color)}>{code || '—'}</span>
}

function ResultsTable() {
  const { results } = useTurboIntruderStore()
  const [sortField, setSortField] = useState<SortField>('id')
  const [sortDir, setSortDir] = useState<SortDir>('asc')

  const toggleSort = (field: SortField) => {
    if (sortField === field) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else { setSortField(field); setSortDir('asc') }
  }

  const sorted = useMemo(() => {
    const copy = [...results]
    copy.sort((a, b) => {
      const av = a[sortField], bv = b[sortField]
      if (av < bv) return sortDir === 'asc' ? -1 : 1
      if (av > bv) return sortDir === 'asc' ? 1 : -1
      return 0
    })
    return copy
  }, [results, sortField, sortDir])

  const hdr = 'px-2 py-1 text-left text-xs font-semibold text-burp-text-muted cursor-pointer select-none hover:text-burp-text-bright'
  const icon = (f: SortField) => sortField === f ? (sortDir === 'asc' ? ' ↑' : ' ↓') : null

  const interesting = results.filter((r) => r.interesting).length
  const errors = results.filter((r) => !!r.error).length

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-3 bg-burp-sidebar border-b border-burp-border px-2 py-1 shrink-0">
        <span className="text-xs font-semibold text-burp-text-bright">Results ({results.length})</span>
        {interesting > 0 && <span className="text-xs text-yellow-400">⭐ {interesting} interesting</span>}
        {errors > 0 && (
          <span className="text-xs text-red-400 flex items-center gap-1">
            <AlertCircle size={10} />{errors} errors
          </span>
        )}
      </div>
      <div className="flex-1 overflow-auto">
        <table className="w-full text-xs">
          <thead className="bg-burp-panel sticky top-0">
            <tr>
              <th className={hdr} style={{ width: 50 }} onClick={() => toggleSort('id')}>#{ icon('id')}</th>
              <th className={hdr} style={{ width: 80 }} onClick={() => toggleSort('status')}>Status{icon('status')}</th>
              <th className={hdr} style={{ width: 80 }} onClick={() => toggleSort('length')}>Length{icon('length')}</th>
              <th className={hdr} style={{ width: 90 }} onClick={() => toggleSort('duration')}>Duration{icon('duration')}</th>
              <th className={clsx(hdr, 'cursor-default')}>Payload</th>
              <th className={clsx(hdr, 'cursor-default w-6')}>⭐</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r) => (
              <tr key={r.id} className={clsx('border-b border-burp-border/30 hover:bg-burp-selected', r.error && 'opacity-60')}>
                <td className="px-2 py-0.5 font-mono text-burp-text-muted">{r.id}</td>
                <td className="px-2 py-0.5"><StatusCode code={r.status} /></td>
                <td className="px-2 py-0.5 font-mono text-burp-text">
                  {r.error ? <span className="text-red-400 text-[10px]" title={r.error}>ERR</span> : r.length}
                </td>
                <td className="px-2 py-0.5 font-mono text-burp-text">{r.error ? '—' : `${r.duration}ms`}</td>
                <td className="px-2 py-0.5 font-mono text-burp-text-muted truncate max-w-[160px]" title={r.payload}>{r.payload || '—'}</td>
                <td className="px-2 py-0.5 text-center">{r.interesting && <span className="text-yellow-400">⭐</span>}</td>
              </tr>
            ))}
            {sorted.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-burp-text-muted">
                  No results yet. Run an attack to see results here.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

// ---------- Scripts + Config sidebar ----------

function ScriptsPanel() {
  const {
    savedScripts, loadScript, deleteScript, saveScript,
    targetUrl, setTargetUrl,
    concurrentConnections, setConcurrentConnections,
    gateEnabled, setGateEnabled,
    payloads, setPayloads,
  } = useTurboIntruderStore()
  const [newName, setNewName] = useState('')

  const handleSave = () => {
    const name = newName.trim()
    if (!name) return
    saveScript(name)
    setNewName('')
  }

  return (
    <div className="flex flex-col h-full overflow-hidden">
      <div className="p-2 border-b border-burp-border shrink-0">
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider mb-1.5">Scripts</h3>
        <div className="space-y-0.5 max-h-40 overflow-y-auto">
          {Object.keys(savedScripts).map((name) => (
            <div key={name} className="flex items-center gap-1 group">
              <button
                onClick={() => loadScript(name)}
                className="flex-1 text-left text-xs px-2 py-1 rounded text-burp-text hover:bg-burp-selected hover:text-burp-text-bright truncate"
                title={name}
              >{name}</button>
              <button
                onClick={() => deleteScript(name)}
                className="opacity-0 group-hover:opacity-100 text-burp-text-muted hover:text-burp-method-delete p-0.5 shrink-0"
              ><Trash2 size={10} /></button>
            </div>
          ))}
        </div>
        <div className="flex items-center gap-1 mt-1.5">
          <input
            type="text" value={newName}
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSave()}
            placeholder="Save current as…"
            className="burp-input flex-1 text-xs py-0.5"
          />
          <button onClick={handleSave} className="burp-btn text-xs py-0.5 px-1.5" title="Save">
            <Save size={10} />
          </button>
          <button
            onClick={() => setNewName(`Custom ${Date.now().toString(36)}`)}
            className="burp-btn text-xs py-0.5 px-1.5"
            title="New"
          ><Plus size={10} /></button>
        </div>
      </div>

      <div className="p-2 flex-1 overflow-y-auto space-y-3">
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider">Config</h3>

        <div>
          <label className="block text-xs text-burp-text-muted mb-0.5">Fallback Target URL</label>
          <input
            type="text" value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://example.com"
            className="burp-input w-full text-xs py-0.5"
          />
          <p className="text-[10px] text-burp-text-muted mt-0.5 leading-tight">Used when raw request has no Host header</p>
        </div>

        <div>
          <label className="block text-xs text-burp-text-muted mb-0.5">
            Concurrency: {concurrentConnections}
          </label>
          <input
            type="range" min={1} max={200} value={concurrentConnections}
            onChange={(e) => setConcurrentConnections(Number(e.target.value))}
            className="w-full accent-burp-accent"
          />
        </div>

        <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
          <input
            type="checkbox" checked={gateEnabled}
            onChange={(e) => setGateEnabled(e.target.checked)}
            className="accent-burp-accent"
          />
          Gate mode (simultaneous fire)
        </label>

        <div>
          <label className="block text-xs text-burp-text-muted mb-0.5">Custom Payloads</label>
          <textarea
            value={payloads}
            onChange={(e) => setPayloads(e.target.value)}
            placeholder={"One payload per line\nadmin\npassword123\nletmein"}
            className="burp-input w-full text-xs py-1 font-mono resize-none h-24"
          />
          <p className="text-[10px] text-burp-text-muted mt-0.5 leading-tight">
            Available via <code className="text-burp-accent">wordlists.fromPayloads()</code>
          </p>
        </div>
      </div>
    </div>
  )
}

// ---------- Main component ----------

export function TurboIntruder() {
  const {
    script, setScript,
    rawRequest, setRawRequest,
    engine, setEngine,
    running, setRunning,
    clearResults, addResult,
    concurrentConnections,
    targetUrl,
    payloads,
  } = useTurboIntruderStore()

  const addToast = useToastStore((s) => s.addToast)
  const [engineOpen, setEngineOpen] = useState(false)
  const [activePane, setActivePane] = useState<'request' | 'script'>('request')
  const [lastStats, setLastStats] = useState<TurboStats | null>(null)
  const unsubRef = useRef<Array<() => void>>([])

  // Wire up Wails event listeners.
  useEffect(() => {
    const rt = getRuntime()
    if (!rt) return

    const offResult = rt.EventsOn('turbo:result', (...args: unknown[]) => {
      addResult(args[0] as TurboResult)
    })
    const offDone = rt.EventsOn('turbo:done', (...args: unknown[]) => {
      const s = args[0] as TurboStats
      setLastStats(s)
      setRunning(false)
      addToast(`Attack complete — ${s.total} requests · ${s.interesting} interesting · ${s.duration}ms`, 'info')
    })
    const offError = rt.EventsOn('turbo:error', (...args: unknown[]) => {
      setRunning(false)
      addToast(`TurboIntruder error: ${String(args[0])}`, 'error')
    })

    unsubRef.current = [offResult, offDone, offError]
    return () => unsubRef.current.forEach((fn) => fn?.())
  }, [addResult, setRunning, addToast])

  const handleAttack = async () => {
    const app = getTurboApp()
    if (!app.TurboAttack) {
      addToast('TurboIntruder backend not available in this environment', 'warn')
      return
    }
    setRunning(true)
    clearResults()
    setLastStats(null)
    try {
      await app.TurboAttack({
        script,
        raw_request: rawRequest,
        target_url: targetUrl,
        engine,
        concurrency: concurrentConnections,
        payloads,
      })
    } catch (err) {
      setRunning(false)
      addToast(`TurboIntruder launch error: ${String(err)}`, 'error')
    }
  }

  const handleStop = async () => {
    const app = getTurboApp()
    if (app.TurboAbort) await app.TurboAbort()
    setRunning(false)
    addToast('TurboIntruder attack aborted', 'info')
  }

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-3 py-1.5 border-b border-burp-border bg-burp-panel shrink-0">
        <div className="flex items-center gap-1.5">
          <Zap size={14} className="text-burp-accent" />
          <span className="text-sm font-semibold text-burp-text-bright">TurboIntruder</span>
        </div>

        {/* Engine picker */}
        <div className="relative">
          <button
            onClick={() => setEngineOpen(!engineOpen)}
            className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1"
          >
            {ENGINE_LABELS[engine]}
            <ChevronDown size={10} />
          </button>
          {engineOpen && (
            <div className="absolute top-full left-0 mt-1 bg-burp-panel border border-burp-border rounded shadow-lg z-50 min-w-[200px]">
              {(Object.keys(ENGINE_LABELS) as Array<typeof engine>).map((key) => (
                <button
                  key={key}
                  onClick={() => { setEngine(key); setEngineOpen(false) }}
                  className={clsx('block w-full text-left text-xs px-3 py-1.5 hover:bg-burp-selected', engine === key ? 'text-burp-accent' : 'text-burp-text')}
                >{ENGINE_LABELS[key]}</button>
              ))}
            </div>
          )}
        </div>

        {/* Request / Script toggle */}
        <div className="flex rounded overflow-hidden border border-burp-border text-xs">
          {(['request', 'script'] as const).map((p) => (
            <button
              key={p}
              onClick={() => setActivePane(p)}
              className={clsx(
                'px-2.5 py-0.5 capitalize',
                activePane === p ? 'bg-burp-accent text-white' : 'text-burp-text-muted hover:text-burp-text'
              )}
            >{p === 'request' ? 'Request' : 'Script'}</button>
          ))}
        </div>

        <div className="flex-1" />

        {lastStats && !running && (
          <span className="text-xs text-burp-text-muted">
            {lastStats.total} reqs · {lastStats.interesting} ⭐ · {lastStats.duration}ms
          </span>
        )}

        {!running ? (
          <button onClick={handleAttack} className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1.5">
            <Play size={12} /> Attack
          </button>
        ) : (
          <button onClick={handleStop} className="burp-btn text-xs py-1 px-3 flex items-center gap-1.5 text-red-400 border-red-400/30 hover:bg-red-400/10">
            <Square size={12} /> Stop
          </button>
        )}
      </div>

      {/* Body */}
      <div className="flex flex-1 min-h-0">
        {/* Scripts/Config sidebar */}
        <div className="w-56 shrink-0 border-r border-burp-border bg-burp-sidebar overflow-hidden">
          <ScriptsPanel />
        </div>

        {/* Editor + Results */}
        <div className="flex-1 flex flex-col min-w-0">
          {/* Active pane editor */}
          <div className="flex-1 min-h-0 border-b border-burp-border">
            {activePane === 'request' ? (
              <div className="flex flex-col h-full">
                <div className="px-3 py-1 bg-burp-panel border-b border-burp-border shrink-0">
                  <span className="text-[10px] text-burp-text-muted">
                    Paste the raw HTTP request. Use <code className="text-burp-accent">§placeholder§</code> for injection points. Accessible as <code className="text-burp-accent">target.request</code> in the script.
                  </span>
                </div>
                <textarea
                  value={rawRequest}
                  onChange={(e) => setRawRequest(e.target.value)}
                  spellCheck={false}
                  className="flex-1 resize-none p-3 font-mono text-xs leading-relaxed bg-burp-bg text-burp-text focus:outline-none focus:ring-1 focus:ring-burp-accent/30 placeholder:text-burp-text-muted/40"
                  placeholder={"GET /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"user\":\"§user§\",\"pass\":\"§pass§\"}"}
                />
              </div>
            ) : (
              <div className="flex flex-col h-full">
                <div className="px-3 py-1 bg-burp-panel border-b border-burp-border shrink-0">
                  <span className="text-[10px] text-burp-text-muted">
                    Define <code className="text-burp-accent">attack(target, wordlists, engine)</code> to queue requests. Optionally define <code className="text-burp-accent">isInteresting(status, length, duration) → bool</code> to ⭐ results.
                  </span>
                </div>
                <textarea
                  value={script}
                  onChange={(e) => setScript(e.target.value)}
                  spellCheck={false}
                  className="flex-1 resize-none p-3 font-mono text-xs leading-relaxed bg-burp-bg text-burp-text focus:outline-none focus:ring-1 focus:ring-burp-accent/30 placeholder:text-burp-text-muted/40"
                  placeholder="// Write your TurboIntruder attack script here..."
                />
              </div>
            )}
          </div>

          {/* Results table */}
          <div className="h-52 min-h-[120px] shrink-0">
            <ResultsTable />
          </div>
        </div>
      </div>
    </div>
  )
}

export default TurboIntruder
