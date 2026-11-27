import { useEffect, useRef, useState, useMemo } from 'react'
import clsx from 'clsx'
import { Play, Square, AlertCircle, Wifi } from 'lucide-react'
import { useWSIntruderStore, WSIntruderResult } from '../../store/wsIntruderStore'
import { useToastStore } from '../../store/toastStore'
import { isWailsReady } from '../../store/wailsEnv'
import { decodeBody } from '../../utils/decodeBody'
import { payloadLines } from '../../utils/payloadGen'

// ---------- Wails bridge ----------

interface WSGoApp {
  WSRunIntruder?: (cfg: {
    target_url: string
    message_template: number[]
    payloads: string[]
    marker: string
    read_timeout: number
    reuse_connection: boolean
  }) => Promise<void>
  WSIntruderAbort?: () => Promise<void>
}

function getWSApp(): WSGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as WSGoApp
}

type WailsRuntime = {
  EventsOn: (event: string, cb: (...args: unknown[]) => void) => () => void
}

function getRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined') return null
  return (window as unknown as { runtime?: WailsRuntime }).runtime ?? null
}

// ---------- Results table ----------

type SortField = 'index' | 'payload' | 'duration' | 'close_code'
type SortDir = 'asc' | 'desc'

function ResultsTable() {
  const { results } = useWSIntruderStore()
  const [sortField, setSortField] = useState<SortField>('index')
  const [sortDir, setSortDir] = useState<SortDir>('asc')
  const [selected, setSelected] = useState<WSIntruderResult | null>(null)

  const toggleSort = (field: SortField) => {
    if (sortField === field) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    else { setSortField(field); setSortDir('asc') }
  }

  const sorted = useMemo(() => {
    const copy = [...results]
    copy.sort((a, b) => {
      const av = a[sortField] ?? '', bv = b[sortField] ?? ''
      if (av < bv) return sortDir === 'asc' ? -1 : 1
      if (av > bv) return sortDir === 'asc' ? 1 : -1
      return 0
    })
    return copy
  }, [results, sortField, sortDir])

  const hdr = 'px-2 py-1 text-left text-xs font-semibold text-burp-text-muted cursor-pointer select-none hover:text-burp-text-bright'
  const icon = (f: SortField) => sortField === f ? (sortDir === 'asc' ? ' ↑' : ' ↓') : null

  const errors = results.filter((r) => !!r.error).length

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-3 bg-burp-sidebar border-b border-burp-border px-2 py-1 shrink-0">
        <span className="text-xs font-semibold text-burp-text-bright">Results ({results.length})</span>
        {errors > 0 && (
          <span className="text-xs text-red-400 flex items-center gap-1">
            <AlertCircle size={10} />{errors} errors
          </span>
        )}
      </div>
      <div className="flex flex-1 min-h-0">
        <div className="flex-1 overflow-auto border-r border-burp-border">
          <table className="w-full text-xs">
            <thead className="bg-burp-panel sticky top-0">
              <tr>
                <th className={hdr} style={{ width: 50 }} onClick={() => toggleSort('index')}>#{ icon('index')}</th>
                <th className={hdr} style={{ width: 90 }} onClick={() => toggleSort('duration')}>Duration{icon('duration')}</th>
                <th className={hdr} style={{ width: 80 }} onClick={() => toggleSort('close_code')}>Close{icon('close_code')}</th>
                <th className={clsx(hdr, 'cursor-default')}>Payload</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((r) => (
                <tr
                  key={r.index}
                  onClick={() => setSelected(selected?.index === r.index ? null : r)}
                  className={clsx(
                    'border-b border-burp-border/30 hover:bg-burp-selected cursor-pointer',
                    r.error && 'opacity-60',
                    selected?.index === r.index && 'bg-burp-selected'
                  )}
                >
                  <td className="px-2 py-0.5 font-mono text-burp-text-muted">{r.index}</td>
                  <td className="px-2 py-0.5 font-mono text-burp-text">
                    {r.error ? <span className="text-red-400 text-[10px]" title={r.error}>ERR</span> : `${Math.round(r.duration / 1e6)}ms`}
                  </td>
                  <td className="px-2 py-0.5 font-mono text-burp-text-muted">{r.close_code || '—'}</td>
                  <td className="px-2 py-0.5 font-mono text-burp-text-muted truncate max-w-[200px]" title={r.payload}>{r.payload || '—'}</td>
                </tr>
              ))}
              {sorted.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-burp-text-muted">
                    No results yet. Run an attack to see results here.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {selected && (
          <div className="w-80 shrink-0 flex flex-col overflow-hidden">
            <div className="px-2 py-1 bg-burp-panel border-b border-burp-border shrink-0">
              <span className="text-xs font-semibold text-burp-text-muted">Response #{selected.index}</span>
            </div>
            <pre className="flex-1 overflow-auto p-2 font-mono text-[10px] text-burp-text whitespace-pre-wrap break-all">
              {selected.error || selected.response || '(empty)'}
            </pre>
          </div>
        )}
      </div>
    </div>
  )
}

// ---------- Main component ----------

export function WSIntruder() {
  const {
    targetURL, setTargetURL,
    messageTemplate, setMessageTemplate,
    payloads, setPayloads,
    marker, setMarker,
    readTimeoutSec, setReadTimeoutSec,
    reuseConnection, setReuseConnection,
    running, setRunning,
    clearResults, addResult, setError,
  } = useWSIntruderStore()

  const addToast = useToastStore((s) => s.addToast)
  const unsubRef = useRef<Array<() => void>>([])
  const [doneStats, setDoneStats] = useState<{ total: number; errors: number } | null>(null)

  useEffect(() => {
    const rt = getRuntime()
    if (!rt) return

    const offResult = rt.EventsOn('ws_intruder:result', (...args: unknown[]) => {
      const r = args[0] as {
        index: number; payload: string; response: unknown;
        duration: number; close_code?: number; error?: string
      }
      // The backend sends the response bytes as base64.
      addResult({ ...r, response: decodeBody(r.response, { sanitize: false, encoding: 'base64' }) })
    })

    const offDone = rt.EventsOn('ws_intruder:done', (...args: unknown[]) => {
      const s = args[0] as { total: number; errors?: number }
      setDoneStats({ total: s.total, errors: s.errors ?? 0 })
      setRunning(false)
      addToast(`WS Intruder complete — ${s.total} requests · ${s.errors ?? 0} errors`, 'info')
    })

    const offError = rt.EventsOn('ws_intruder:error', (...args: unknown[]) => {
      setRunning(false)
      const msg = String(args[0])
      setError(msg)
      addToast(`WS Intruder error: ${msg}`, 'error')
    })

    unsubRef.current = [offResult, offDone, offError]
    return () => unsubRef.current.forEach((fn) => fn?.())
  }, [addResult, setRunning, setError, addToast])

  const handleAttack = async () => {
    const app = getWSApp()
    if (!app.WSRunIntruder) {
      addToast('WSRunIntruder not available in this environment', 'warn')
      return
    }
    // Payloads are sent exactly as typed, spaces included.
    const payloadList = payloadLines(payloads)
    if (!payloadList.length) {
      addToast('Enter at least one payload', 'warn')
      return
    }
    if (!targetURL.trim()) {
      addToast('Enter a target WebSocket URL (ws:// or wss://)', 'warn')
      return
    }
    clearResults()
    setDoneStats(null)
    setRunning(true)
    try {
      const enc = new TextEncoder()
      await app.WSRunIntruder({
        target_url: targetURL,
        message_template: Array.from(enc.encode(messageTemplate)),
        payloads: payloadList,
        marker,
        read_timeout: readTimeoutSec * 1e9,  // Go time.Duration is nanoseconds
        reuse_connection: reuseConnection,
      })
    } catch (err) {
      setRunning(false)
      addToast(`WS Intruder launch error: ${String(err)}`, 'error')
    }
  }

  const handleStop = async () => {
    const app = getWSApp()
    if (app.WSIntruderAbort) await app.WSIntruderAbort()
    setRunning(false)
    addToast('WS Intruder attack aborted', 'info')
  }

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-3 py-1.5 border-b border-burp-border bg-burp-panel shrink-0">
        <div className="flex items-center gap-1.5">
          <Wifi size={14} className="text-burp-accent" />
          <span className="text-sm font-semibold text-burp-text-bright">WebSocket Intruder</span>
        </div>

        <div className="flex-1" />

        {doneStats && !running && (
          <span className="text-xs text-burp-text-muted">
            {doneStats.total} reqs · {doneStats.errors} errors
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
        {/* Config sidebar */}
        <div className="w-64 shrink-0 border-r border-burp-border bg-burp-sidebar overflow-y-auto p-3 space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-0.5">Target URL</label>
            <input
              type="text" value={targetURL}
              onChange={(e) => setTargetURL(e.target.value)}
              placeholder="ws://example.com/chat"
              className="burp-input w-full text-xs py-0.5 font-mono"
            />
            <p className="text-[10px] text-burp-text-muted mt-0.5">Must start with ws:// or wss://</p>
          </div>

          <div>
            <label className="block text-xs text-burp-text-muted mb-0.5">
              Marker: <code className="text-burp-accent">{marker}</code>
            </label>
            <input
              type="text" value={marker} maxLength={4}
              onChange={(e) => setMarker(e.target.value || '§')}
              className="burp-input w-20 text-xs py-0.5 font-mono"
            />
          </div>

          <div>
            <label className="block text-xs text-burp-text-muted mb-0.5">
              Read Timeout: {readTimeoutSec}s
            </label>
            <input
              type="range" min={1} max={30} value={readTimeoutSec}
              onChange={(e) => setReadTimeoutSec(Number(e.target.value))}
              className="w-full accent-burp-accent"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox" checked={reuseConnection}
              onChange={(e) => setReuseConnection(e.target.checked)}
              className="accent-burp-accent"
            />
            Reuse connection (single WS per attack)
          </label>

          <div>
            <label className="block text-xs text-burp-text-muted mb-0.5">Payloads (one per line)</label>
            <textarea
              value={payloads}
              onChange={(e) => setPayloads(e.target.value)}
              placeholder={"admin\npassword\nletmein"}
              className="burp-input w-full text-xs py-1 font-mono resize-none h-36"
            />
          </div>
        </div>

        {/* Message template + results */}
        <div className="flex-1 flex flex-col min-w-0">
          <div className="flex-none border-b border-burp-border">
            <div className="px-3 py-1 bg-burp-panel border-b border-burp-border">
              <span className="text-[10px] text-burp-text-muted">
                Message template — wrap injection point with marker (default <code className="text-burp-accent">§</code>).
                Example: <code className="text-burp-accent">{'{"user":"§admin§"}'}</code>
              </span>
            </div>
            <textarea
              value={messageTemplate}
              onChange={(e) => setMessageTemplate(e.target.value)}
              spellCheck={false}
              className="w-full h-24 resize-none p-3 font-mono text-xs leading-relaxed bg-burp-bg text-burp-text focus:outline-none focus:ring-1 focus:ring-burp-accent/30 placeholder:text-burp-text-muted/40"
              placeholder={'{"action":"login","user":"§username§","pass":"§password§"}'}
            />
          </div>

          <div className="flex-1 min-h-0">
            <ResultsTable />
          </div>
        </div>
      </div>
    </div>
  )
}

export default WSIntruder
