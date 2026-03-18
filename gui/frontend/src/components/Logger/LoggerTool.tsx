import { useState, useEffect, useRef, useCallback } from 'react'
import clsx from 'clsx'
import {
  Search,
  Download,
  Trash2,
  RefreshCw,
  ChevronDown,
  Send,
  ExternalLink,
  Copy,
  Terminal,
  FileCode,
  Globe,
  ScanSearch,
  Shield,
  ShieldOff,
  ArrowUpDown,
  ArrowLeftRight,
} from 'lucide-react'
import { useLoggerStore, type LogEntry, decodeBody } from '../../store/loggerStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { MonacoEditor } from '../Common/MonacoEditor'
import { SplitPane } from '../Common/SplitPane'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import {
  parseRawRequest,
  copyAsCurl,
  copyAsFetch,
  copyAsWget,
  copyAsPowershell,
  copyAsPython,
  copyAsFfuf,
  copyAsGobuster,
  copyAsSqlmap,
  writeClipboard,
  changeMethodInRaw,
} from '../../utils/copyAs'
import { detectRawRequestLanguage, detectRawResponseLanguage } from '../../utils/detectLanguage'

const TOOL_OPTIONS = ['all', 'proxy', 'scanner', 'intruder', 'repeater', 'sequencer']
const METHOD_OPTIONS = ['', 'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

function getEntryRawRequest(entry: LogEntry): string {
  const headers = entry.req_headers || {}
  const body = decodeBody(entry.req_body)
  let path = entry.url
  try {
    path = new URL(entry.url).pathname
  } catch { /* use full url */ }
  const firstLine = `${entry.method} ${path} HTTP/1.1`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${firstLine}\r\n${headerLines}\r\n\r\n${body}`
}

function getEntryRawResponse(entry: LogEntry): string {
  if (!entry.status) return ''
  const headers = entry.resp_headers || {}
  const body = decodeBody(entry.resp_body)
  const statusLine = `HTTP/1.1 ${entry.status}`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${statusLine}\r\n${headerLines}\r\n\r\n${body}`
}

function rowClass(status: number): string {
  if (status >= 200 && status < 300) return 'table-row-2xx'
  if (status >= 300 && status < 400) return 'table-row-3xx'
  if (status >= 400 && status < 500) return 'table-row-4xx'
  if (status >= 500) return 'table-row-5xx'
  return ''
}

function formatTimestamp(ts: string): string {
  try {
    return new Date(ts).toLocaleTimeString()
  } catch {
    return ts
  }
}

function formatLength(bytes: number): string {
  if (!bytes) return '—'
  if (bytes < 1024) return `${bytes}B`
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)}KB`
  return `${(bytes / 1048576).toFixed(1)}MB`
}

function ExportDropdown({ onExport }: { onExport: (fmt: string) => void }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen((v) => !v)} className="burp-btn flex items-center gap-1.5 text-xs py-1">
        <Download size={12} /> Export
        <ChevronDown size={10} className={clsx('transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <div className="absolute right-0 top-full mt-1 bg-burp-sidebar border border-burp-border rounded shadow-lg z-20 min-w-[100px]">
          {['JSON', 'CSV'].map((fmt) => (
            <button
              key={fmt}
              onClick={() => { onExport(fmt.toLowerCase()); setOpen(false) }}
              className="block w-full text-left px-3 py-2 text-xs text-burp-text hover:bg-burp-selected transition-colors"
            >
              {fmt}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function ConfirmClearButton({ onConfirm }: { onConfirm: () => void }) {
  const [confirming, setConfirming] = useState(false)
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const handleClick = () => {
    if (confirming) {
      onConfirm()
      setConfirming(false)
      if (timerRef.current) clearTimeout(timerRef.current)
    } else {
      setConfirming(true)
      timerRef.current = setTimeout(() => setConfirming(false), 3000)
    }
  }

  return (
    <button
      onClick={handleClick}
      className={clsx(
        'flex items-center gap-1.5 text-xs py-1 burp-btn transition-colors',
        confirming && 'border-burp-status-4xx text-burp-status-4xx hover:bg-burp-status-4xx/10'
      )}
    >
      <Trash2 size={12} /> {confirming ? 'Confirm?' : 'Clear'}
    </button>
  )
}

export function LoggerTool() {
  const { entries, filter, loading, fetchEntries, applyFilter, search, exportLog, clearLog, fetchCount, count } = useLoggerStore()
  const { addTab: addRepeaterTab } = useRepeaterStore()
  const { setTemplate: setIntruderTemplate } = useIntruderStore()
  const { scanURL } = useScannerStore()
  const toast = useToastStore((s) => s.addToast)
  const highlight = useNavigationStore((s) => s.highlightTool)

  const [searchQuery, setSearchQuery] = useState('')
  const [selectedEntry, setSelectedEntry] = useState<LogEntry | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; entry: LogEntry } | null>(null)
  const [activePane, setActivePane] = useState<'request' | 'response'>('request')

  useEffect(() => {
    fetchEntries()
    fetchCount()
    const unsubscribe = useLoggerStore.getState().subscribeRealtime()
    return () => unsubscribe()
  }, [])

  const handleEditorContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedEntry) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, entry: selectedEntry })
  }, [selectedEntry])

  const getLoggerContextItems = (entry: LogEntry): ContextMenuItem[] => {
    const rawReq = getEntryRawRequest(entry)
    const parsed = parseRawRequest(rawReq, entry.url)
    
    return [
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          addRepeaterTab({ rawRequest: rawReq, url: entry.url, method: entry.method })
          highlight('repeater')
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => { setIntruderTemplate(rawReq); highlight('intruder'); toast('Sent to Intruder', 'success') },
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => { void scanURL(entry.url); highlight('scanner'); toast(`Scanning ${entry.url}`, 'info') },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(rawReq); highlight('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(entry.url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as…',
        icon: <Terminal size={12} />,
        action: () => {},
        children: [
          { label: 'curl', action: () => { writeClipboard(copyAsCurl(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as curl', 'success') } },
          { label: 'fetch', action: () => { writeClipboard(copyAsFetch(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as fetch', 'success') } },
          { label: 'wget', action: () => { writeClipboard(copyAsWget(parsed.url, parsed.headers)); toast('Copied as wget', 'success') } },
          { label: 'PowerShell', action: () => { writeClipboard(copyAsPowershell(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as PowerShell', 'success') } },
          { label: 'Python', action: () => { writeClipboard(copyAsPython(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as Python', 'success') } },
        ],
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'].map((m) => ({
          label: m,
          action: () => {
            const updated = changeMethodInRaw(rawReq, m)
            addRepeaterTab({ rawRequest: updated, url: entry.url, method: m })
            highlight('repeater')
            toast(`Sent to Repeater as ${m}`, 'success')
          },
        })),
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => { useScopeStore.getState().addToScope(entry.url); toast('Added to scope', 'success') },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => { useScopeStore.getState().excludeFromScope(entry.url); toast('Excluded from scope', 'success') },
      },
    ]
  }

  const handleSearch = async () => {
    if (searchQuery.trim()) await search(searchQuery.trim())
    else await fetchEntries()
  }

  return (
    <div className="flex flex-col h-full">
      {/* Filter bar */}
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <select value={filter.tool} onChange={(e) => applyFilter({ tool: e.target.value })} className="burp-input text-xs py-1">
          {TOOL_OPTIONS.map((t) => (
            <option key={t} value={t}>{t === 'all' ? 'All Tools' : t.charAt(0).toUpperCase() + t.slice(1)}</option>
          ))}
        </select>
        <select value={filter.method} onChange={(e) => applyFilter({ method: e.target.value })} className="burp-input text-xs py-1">
          {METHOD_OPTIONS.map((m) => <option key={m} value={m}>{m || 'All Methods'}</option>)}
        </select>
        <input value={filter.url_pattern} onChange={(e) => applyFilter({ url_pattern: e.target.value })} placeholder="URL pattern…" className="burp-input text-xs py-1 w-44" />
        <div className="flex-1" />
        <div className="flex items-center gap-1">
          <input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleSearch()} placeholder="Search…" className="burp-input text-xs py-1 w-36" />
          <button onClick={handleSearch} className="burp-btn py-1 px-2"><Search size={12} /></button>
        </div>
        <button onClick={() => { fetchEntries(); fetchCount() }} className="burp-btn py-1 px-2" disabled={loading}>
          <RefreshCw size={12} className={clsx(loading && 'animate-spin')} />
        </button>
        <ExportDropdown onExport={async (fmt) => {
          const d = await exportLog(fmt); if (!d) return
          const b = new Blob([d], { type: fmt === 'json' ? 'application/json' : 'text/csv' })
          const u = URL.createObjectURL(b); const a = document.createElement('a'); a.href = u; a.download = `proteus-log.${fmt}`; a.click(); URL.revokeObjectURL(u)
        }} />
        <ConfirmClearButton onConfirm={clearLog} />
      </div>

      {/* Split View */}
      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[55, 45]}>
          <div className="h-full overflow-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="sticky top-0 z-10 bg-burp-sidebar">
                <tr>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-12">#</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-24">Time</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-20">Tool</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-16">Method</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">URL</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-16">Status</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-16">Length</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry, i) => (
                  <tr
                    key={entry.id}
                    onClick={() => setSelectedEntry(selectedEntry?.id === entry.id ? null : entry)}
                    onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, entry }) }}
                    className={clsx(
                      'border-b border-burp-border/30 cursor-pointer hover:bg-burp-selected/60',
                      rowClass(entry.status),
                      selectedEntry?.id === entry.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
                    )}
                  >
                    <td className="px-3 py-1.5 text-burp-text-muted font-mono">{i + 1}</td>
                    <td className="px-3 py-1.5 text-burp-text-muted font-mono">{formatTimestamp(entry.timestamp)}</td>
                    <td className="px-3 py-1.5 text-burp-text capitalize">{entry.tool}</td>
                    <td className="px-3 py-1.5"><MethodBadge method={entry.method} /></td>
                    <td className="px-3 py-1.5 text-burp-text truncate max-w-0 font-mono" style={{ maxWidth: '1px' }}>
                      <span className="truncate block" title={entry.url}>{entry.url}</span>
                    </td>
                    <td className="px-3 py-1.5"><StatusBadge status={entry.status} /></td>
                    <td className="px-3 py-1.5 text-burp-text-muted font-mono">{formatLength(entry.length)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="h-full flex flex-col border-t border-burp-border">
            {selectedEntry ? (
              <>
                <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                  {(['request', 'response'] as const).map((p) => (
                    <button
                      key={p}
                      onClick={() => setActivePane(p)}
                      className={clsx('px-4 py-1.5 text-xs capitalize border-b-2', activePane === p ? 'text-burp-accent border-burp-accent' : 'text-burp-text-muted border-transparent')}
                    >
                      {p}
                    </button>
                  ))}
                </div>
                <div className="flex-1 min-h-0" onContextMenu={handleEditorContextMenu}>
                  <MonacoEditor
                    value={activePane === 'request' ? getEntryRawRequest(selectedEntry) : getEntryRawResponse(selectedEntry)}
                    language={activePane === 'request' ? detectRawRequestLanguage(getEntryRawRequest(selectedEntry)) : detectRawResponseLanguage(getEntryRawResponse(selectedEntry))}
                    readOnly
                    height="100%"
                  />
                </div>
              </>
            ) : (
              <div className="flex-1 flex items-center justify-center text-burp-text-muted text-xs">Select a log entry to view details</div>
            )}
          </div>
        </SplitPane>
      </div>

      {/* Status bar */}
      <div className="flex items-center gap-4 px-3 py-1.5 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted">
        <span>Showing: <span className="text-burp-text">{entries.length}</span></span>
        {count > 0 && <span>Total: <span className="text-burp-text">{count}</span></span>}
        {selectedEntry && <span className="ml-auto truncate font-mono">{selectedEntry.url}</span>}
      </div>

      {contextMenu && (
        <ContextMenu x={contextMenu.x} y={contextMenu.y} items={getLoggerContextItems(contextMenu.entry)} onClose={() => setContextMenu(null)} />
      )}
    </div>
  )
}
