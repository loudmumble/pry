import { useState, useMemo } from 'react'
import clsx from 'clsx'
import { Zap, Play, Square, Plus, Save, Trash2, Star, ChevronDown } from 'lucide-react'
import { useTurboIntruderStore, TurboResult } from '../../store/turboIntruderStore'
import { useToastStore } from '../../store/toastStore'

type SortField = 'id' | 'status' | 'length' | 'duration'
type SortDir = 'asc' | 'desc'

const ENGINE_LABELS: Record<string, string> = {
  http2_single_packet: 'HTTP/2 Single-Packet',
  http1_threaded: 'HTTP/1.1 Threaded',
  http1_last_byte: 'HTTP/1.1 Last-Byte Sync',
}

function ScriptsPanel() {
  const {
    savedScripts, loadScript, deleteScript, saveScript, script,
    targetUrl, setTargetUrl,
    concurrentConnections, setConcurrentConnections,
    requestsPerConnection, setRequestsPerConnection,
    gateEnabled, setGateEnabled,
    gateName, setGateName,
  } = useTurboIntruderStore()
  const [newName, setNewName] = useState('')
  const scriptNames = Object.keys(savedScripts)

  const handleSave = () => {
    const name = newName.trim()
    if (!name) return
    saveScript(name)
    setNewName('')
  }

  return (
    <div className="flex flex-col h-full">
      <div className="p-2 border-b border-burp-border">
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider mb-2">Scripts</h3>
        <div className="space-y-0.5 max-h-48 overflow-y-auto">
          {scriptNames.map((name) => (
            <div
              key={name}
              className="flex items-center gap-1 group"
            >
              <button
                onClick={() => loadScript(name)}
                className="flex-1 text-left text-xs px-2 py-1 rounded text-burp-text hover:bg-burp-selected hover:text-burp-text-bright truncate"
                title={name}
              >
                {name}
              </button>
              <button
                onClick={() => deleteScript(name)}
                className="opacity-0 group-hover:opacity-100 text-burp-text-muted hover:text-burp-method-delete p-0.5 shrink-0"
                title="Delete"
              >
                <Trash2 size={10} />
              </button>
            </div>
          ))}
          {scriptNames.length === 0 && (
            <p className="text-xs text-burp-text-muted italic px-2">No saved scripts</p>
          )}
        </div>
      </div>

      <div className="p-2 border-b border-burp-border space-y-1">
        <div className="flex items-center gap-1">
          <input
            type="text"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSave()}
            placeholder="Script name..."
            className="burp-input flex-1 text-xs py-0.5"
          />
          <button onClick={handleSave} className="burp-btn text-xs py-0.5 px-1.5 flex items-center gap-0.5" title="Save current script">
            <Save size={10} />
          </button>
        </div>
        <button
          onClick={() => {
            const name = `Custom ${Date.now().toString(36)}`
            setNewName(name)
          }}
          className="burp-btn text-xs py-0.5 w-full flex items-center justify-center gap-1"
        >
          <Plus size={10} /> New
        </button>
      </div>

      <div className="p-2 flex-1 overflow-y-auto space-y-3">
        <h3 className="text-xs font-semibold text-burp-text-bright uppercase tracking-wider">Config</h3>

        <div>
          <label className="block text-xs text-burp-text-muted mb-0.5">Target URL</label>
          <input
            type="text"
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="https://example.com/api"
            className="burp-input w-full text-xs py-0.5"
          />
        </div>

        <div>
          <label className="block text-xs text-burp-text-muted mb-0.5">
            Connections: {concurrentConnections}
          </label>
          <input
            type="range"
            min={1}
            max={1000}
            value={concurrentConnections}
            onChange={(e) => setConcurrentConnections(Number(e.target.value))}
            className="w-full accent-burp-accent"
          />
        </div>

        <div>
          <label className="block text-xs text-burp-text-muted mb-0.5">
            Pipeline: {requestsPerConnection}
          </label>
          <input
            type="range"
            min={1}
            max={1000}
            value={requestsPerConnection}
            onChange={(e) => setRequestsPerConnection(Number(e.target.value))}
            className="w-full accent-burp-accent"
          />
        </div>

        <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
          <input
            type="checkbox"
            checked={gateEnabled}
            onChange={(e) => setGateEnabled(e.target.checked)}
            className="accent-burp-accent"
          />
          Gate mode
        </label>

        {gateEnabled && (
          <div>
            <label className="block text-xs text-burp-text-muted mb-0.5">Gate name</label>
            <input
              type="text"
              value={gateName}
              onChange={(e) => setGateName(e.target.value)}
              className="burp-input w-full text-xs py-0.5"
            />
          </div>
        )}
      </div>
    </div>
  )
}

function ResultsTable() {
  const { results } = useTurboIntruderStore()
  const [sortField, setSortField] = useState<SortField>('id')
  const [sortDir, setSortDir] = useState<SortDir>('asc')

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortField(field)
      setSortDir('asc')
    }
  }

  const sorted = useMemo(() => {
    const copy = [...results]
    copy.sort((a, b) => {
      const av = a[sortField]
      const bv = b[sortField]
      if (av < bv) return sortDir === 'asc' ? -1 : 1
      if (av > bv) return sortDir === 'asc' ? 1 : -1
      return 0
    })
    return copy
  }, [results, sortField, sortDir])

  const headerClass = 'px-2 py-1 text-left text-xs font-semibold text-burp-text-muted cursor-pointer select-none hover:text-burp-text-bright'

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return null
    return <span className="ml-0.5">{sortDir === 'asc' ? '↑' : '↓'}</span>
  }

  return (
    <div className="flex flex-col h-full">
      <div className="bg-burp-sidebar border-b border-burp-border px-2 py-1">
        <span className="text-xs font-semibold text-burp-text-bright">
          Results ({results.length})
        </span>
      </div>
      <div className="flex-1 overflow-auto">
        <table className="w-full text-xs">
          <thead className="bg-burp-panel sticky top-0">
            <tr>
              <th className={headerClass} style={{ width: 50 }} onClick={() => toggleSort('id')}>
                #{renderSortIcon('id')}
              </th>
              <th className={headerClass} style={{ width: 80 }} onClick={() => toggleSort('status')}>
                Status{renderSortIcon('status')}
              </th>
              <th className={headerClass} style={{ width: 80 }} onClick={() => toggleSort('length')}>
                Length{renderSortIcon('length')}
              </th>
              <th className={headerClass} style={{ width: 80 }} onClick={() => toggleSort('duration')}>
                Duration{renderSortIcon('duration')}
              </th>
              <th className={clsx(headerClass, 'cursor-default')} style={{ width: 40 }}>
                <Star size={12} className="inline" />
              </th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((r) => (
              <tr
                key={r.id}
                className="border-b border-burp-border/30 hover:bg-burp-selected"
              >
                <td className="px-2 py-0.5 font-mono text-burp-text-muted">{r.id}</td>
                <td className="px-2 py-0.5">
                  <StatusCode code={r.status} />
                </td>
                <td className="px-2 py-0.5 font-mono text-burp-text">{r.length}</td>
                <td className="px-2 py-0.5 font-mono text-burp-text">{r.duration}ms</td>
                <td className="px-2 py-0.5 text-center">
                  {r.interesting && <Star size={12} className="inline text-yellow-400 fill-yellow-400" />}
                </td>
              </tr>
            ))}
            {sorted.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-burp-text-muted">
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

function StatusCode({ code }: { code: number }) {
  const color =
    code >= 200 && code < 300
      ? 'text-green-400'
      : code >= 300 && code < 400
        ? 'text-blue-400'
        : code >= 400 && code < 500
          ? 'text-yellow-400'
          : code >= 500
            ? 'text-red-400'
            : 'text-burp-text-muted'
  return <span className={clsx('font-mono', color)}>{code}</span>
}

export function TurboIntruder() {
  const {
    script, setScript,
    engine, setEngine,
    running, setRunning,
    clearResults,
  } = useTurboIntruderStore()
  const addToast = useToastStore((s) => s.addToast)
  const [engineOpen, setEngineOpen] = useState(false)

  const handleAttack = () => {
    setRunning(true)
    clearResults()
    addToast('TurboIntruder attack started', 'info')
    addToast('TurboIntruder: backend engine not yet connected — script saved for future execution', 'warn')
    setRunning(false)
  }

  const handleStop = () => {
    setRunning(false)
    addToast('TurboIntruder attack stopped', 'info')
  }

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      <div className="flex items-center gap-3 px-3 py-1.5 border-b border-burp-border bg-burp-panel shrink-0">
        <div className="flex items-center gap-1.5 text-burp-text-bright">
          <Zap size={14} className="text-burp-accent" />
          <span className="text-sm font-semibold">TurboIntruder</span>
        </div>

        <div className="relative">
          <button
            onClick={() => setEngineOpen(!engineOpen)}
            className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1"
          >
            Engine: {ENGINE_LABELS[engine]}
            <ChevronDown size={10} />
          </button>
          {engineOpen && (
            <div className="absolute top-full left-0 mt-1 bg-burp-panel border border-burp-border rounded shadow-lg z-50 min-w-[200px]">
              {(Object.keys(ENGINE_LABELS) as Array<typeof engine>).map((key) => (
                <button
                  key={key}
                  onClick={() => { setEngine(key); setEngineOpen(false) }}
                  className={clsx(
                    'block w-full text-left text-xs px-3 py-1.5 hover:bg-burp-selected',
                    engine === key ? 'text-burp-accent' : 'text-burp-text'
                  )}
                >
                  {ENGINE_LABELS[key]}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="flex-1" />

        {!running ? (
          <button
            onClick={handleAttack}
            className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1.5"
          >
            <Play size={12} /> Attack
          </button>
        ) : (
          <button
            onClick={handleStop}
            className="burp-btn text-xs py-1 px-3 flex items-center gap-1.5 text-red-400 border-red-400/30 hover:bg-red-400/10"
          >
            <Square size={12} /> Stop
          </button>
        )}
      </div>

      <div className="flex flex-1 min-h-0">
        <div className="w-56 shrink-0 border-r border-burp-border bg-burp-sidebar overflow-hidden">
          <ScriptsPanel />
        </div>

        <div className="flex-1 flex flex-col min-w-0">
          <div className="flex-1 min-h-0 border-b border-burp-border">
            <textarea
              value={script}
              onChange={(e) => setScript(e.target.value)}
              spellCheck={false}
              className={clsx(
                'w-full h-full resize-none p-3',
                'font-mono text-xs leading-relaxed',
                'bg-burp-bg text-burp-text',
                'focus:outline-none focus:ring-1 focus:ring-burp-accent/30',
                'placeholder:text-burp-text-muted'
              )}
              placeholder="// Write your TurboIntruder attack script here..."
            />
          </div>

          <div className="h-64 min-h-[160px] shrink-0">
            <ResultsTable />
          </div>
        </div>
      </div>
    </div>
  )
}

export default TurboIntruder
