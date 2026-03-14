import { useState, useEffect, useRef } from 'react'
import clsx from 'clsx'
import { Search, Download, Trash2, RefreshCw, ChevronDown, Send, ExternalLink, Copy, Terminal, FileCode, Globe, ScanSearch, Shield, ShieldOff } from 'lucide-react'
import { useLoggerStore, type LogEntry } from '../../store/loggerStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useScopeStore } from '../../store/scopeStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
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
} from '../../utils/copyAs'

const TOOL_OPTIONS = ['all', 'proxy', 'scanner', 'intruder', 'repeater', 'sequencer']
const METHOD_OPTIONS = ['', 'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

function statusRowClass(status: number): string {
  if (status >= 200 && status < 300) return 'table-row-2xx'
  if (status >= 300 && status < 400) return 'table-row-3xx'
  if (status >= 400 && status < 500) return 'table-row-4xx'
  if (status >= 500) return 'table-row-5xx'
  return ''
}

function statusTextClass(status: number): string {
  if (status >= 200 && status < 300) return 'text-burp-status-2xx'
  if (status >= 300 && status < 400) return 'text-burp-status-3xx'
  if (status >= 400 && status < 500) return 'text-burp-status-4xx'
  if (status >= 500) return 'text-burp-status-5xx'
  return 'text-burp-text-muted'
}

function methodColor(method: string): string {
  switch (method.toUpperCase()) {
    case 'GET':    return 'text-burp-method-get'
    case 'POST':   return 'text-burp-method-post'
    case 'PUT':    return 'text-burp-method-put'
    case 'DELETE': return 'text-burp-method-delete'
    case 'PATCH':  return 'text-burp-method-patch'
    default:       return 'text-burp-text-muted'
  }
}

function formatTimestamp(ts: string): string {
  try {
    return new Date(ts).toLocaleTimeString()
  } catch {
    return ts
  }
}

function formatLength(bytes: number): string {
  if (bytes < 1024) return `${bytes}B`
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)}KB`
  return `${(bytes / 1048576).toFixed(1)}MB`
}

function ExportDropdown({ onExport }: { onExport: (fmt: string) => void }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  return (
    <div className="relative" ref={ref}>
      <button
        onClick={() => setOpen((v) => !v)}
        className="burp-btn flex items-center gap-1.5 text-xs py-1"
      >
        <Download size={12} />
        Export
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
      <Trash2 size={12} />
      {confirming ? 'Confirm?' : 'Clear'}
    </button>
  )
}

export function LoggerTool() {
  const {
    entries,
    filter,
    loading,
    fetchEntries,
    applyFilter,
    search,
    exportLog,
    clearLog,
    fetchCount,
    count,
  } = useLoggerStore()

  const { addTab: addRepeaterTab } = useRepeaterStore()
  const { setTemplate: setIntruderTemplate } = useIntruderStore()
  const [searchQuery, setSearchQuery] = useState('')
  const [selectedEntry, setSelectedEntry] = useState<LogEntry | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; entry: LogEntry } | null>(null)

  const getLoggerContextItems = (entry: LogEntry): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool
    const { scanURL } = useScannerStore.getState()
    let pathname = '/'
    let host = ''
    try {
      const parsed = new URL(entry.url)
      pathname = parsed.pathname
      host = parsed.host
    } catch { /* use defaults */ }
    const rawReq = `${entry.method} ${pathname} HTTP/1.1\r\nHost: ${host}\r\n\r\n`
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
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(entry.url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as',
        icon: <Terminal size={12} />,
        action: () => {},
        children: [
          { label: 'curl', action: () => { writeClipboard(copyAsCurl(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as curl', 'success') } },
          { label: 'fetch', action: () => { writeClipboard(copyAsFetch(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as fetch', 'success') } },
          { label: 'wget', action: () => { writeClipboard(copyAsWget(parsed.url, parsed.headers)); toast('Copied as wget', 'success') } },
          { label: 'PowerShell', action: () => { writeClipboard(copyAsPowershell(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as PowerShell', 'success') } },
          { label: 'Python', action: () => { writeClipboard(copyAsPython(parsed.method, parsed.url, parsed.headers, parsed.body)); toast('Copied as Python', 'success') } },
          { label: 'ffuf', action: () => { writeClipboard(copyAsFfuf(parsed.url)); toast('Copied as ffuf', 'success') } },
          { label: 'gobuster', action: () => { writeClipboard(copyAsGobuster(parsed.url)); toast('Copied as gobuster', 'success') } },
          { label: 'sqlmap', action: () => { writeClipboard(copyAsSqlmap(parsed.url)); toast('Copied as sqlmap', 'success') } },
        ],
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(entry.url)
          toast('Added to scope', 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(entry.url)
          toast('Excluded from scope', 'success')
        },
      },
    ]
  }

  useEffect(() => {
    fetchEntries()
    fetchCount()
  }, [])

  const handleSearch = async () => {
    if (searchQuery.trim()) {
      await search(searchQuery.trim())
    } else {
      await fetchEntries()
    }
  }

  const handleExport = async (fmt: string) => {
    const data = await exportLog(fmt)
    if (!data) return
    const blob = new Blob([data], { type: fmt === 'json' ? 'application/json' : 'text/csv' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `proteus-log.${fmt}`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleFilterChange = (field: string, value: string | number) => {
    applyFilter({ [field]: value })
  }

  return (
    <div className="flex flex-col h-full">
      {/* Filter bar */}
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        {/* Tool filter */}
        <select
          value={filter.tool}
          onChange={(e) => handleFilterChange('tool', e.target.value)}
          className="burp-input text-xs py-1"
        >
          {TOOL_OPTIONS.map((t) => (
            <option key={t} value={t}>{t === 'all' ? 'All Tools' : t.charAt(0).toUpperCase() + t.slice(1)}</option>
          ))}
        </select>

        {/* Method filter */}
        <select
          value={filter.method}
          onChange={(e) => handleFilterChange('method', e.target.value)}
          className="burp-input text-xs py-1"
        >
          {METHOD_OPTIONS.map((m) => (
            <option key={m} value={m}>{m || 'All Methods'}</option>
          ))}
        </select>

        {/* URL pattern */}
        <input
          value={filter.url_pattern}
          onChange={(e) => handleFilterChange('url_pattern', e.target.value)}
          placeholder="URL pattern…"
          className="burp-input text-xs py-1 w-44"
        />

        {/* Status range */}
        <input
          type="number"
          value={filter.min_status || ''}
          onChange={(e) => handleFilterChange('min_status', Number(e.target.value))}
          placeholder="Min status"
          className="burp-input text-xs py-1 w-24"
          min={0}
          max={599}
        />
        <span className="text-burp-text-muted text-xs">–</span>
        <input
          type="number"
          value={filter.max_status || ''}
          onChange={(e) => handleFilterChange('max_status', Number(e.target.value))}
          placeholder="Max status"
          className="burp-input text-xs py-1 w-24"
          min={0}
          max={599}
        />

        <div className="flex-1" />

        {/* Search */}
        <div className="flex items-center gap-1">
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
            placeholder="Search…"
            className="burp-input text-xs py-1 w-36"
          />
          <button onClick={handleSearch} className="burp-btn py-1 px-2" title="Search">
            <Search size={12} />
          </button>
        </div>

        <button
          onClick={() => { fetchEntries(); fetchCount() }}
          className="burp-btn py-1 px-2"
          title="Refresh"
          disabled={loading}
        >
          <RefreshCw size={12} className={clsx(loading && 'animate-spin')} />
        </button>

        <ExportDropdown onExport={handleExport} />
        <ConfirmClearButton onConfirm={clearLog} />
      </div>

      {/* Table */}
      <div className="flex-1 min-h-0 overflow-y-auto">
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
              <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-16">Duration</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry, i) => (
              <tr
                key={entry.id}
                onClick={() => setSelectedEntry(selectedEntry?.id === entry.id ? null : entry)}
                onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, entry }) }}
                className={clsx(
                  'border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60',
                  statusRowClass(entry.status),
                  selectedEntry?.id === entry.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
                )}
              >
                <td className="px-3 py-1.5 text-burp-text-muted font-mono">{i + 1}</td>
                <td className="px-3 py-1.5 text-burp-text-muted font-mono">{formatTimestamp(entry.timestamp)}</td>
                <td className="px-3 py-1.5 text-burp-text capitalize">{entry.tool}</td>
                <td className={clsx('px-3 py-1.5 font-mono font-medium', methodColor(entry.method))}>
                  {entry.method}
                </td>
                <td className="px-3 py-1.5 text-burp-text truncate max-w-0 font-mono" style={{ maxWidth: '1px' }}>
                  <span className="block truncate">{entry.url}</span>
                </td>
                <td className={clsx('px-3 py-1.5 font-mono', statusTextClass(entry.status))}>
                  {entry.status || '—'}
                </td>
                <td className="px-3 py-1.5 text-burp-text-muted font-mono">
                  {entry.length > 0 ? formatLength(entry.length) : '—'}
                </td>
                <td className="px-3 py-1.5 text-burp-text-muted font-mono">
                  {entry.duration_ms > 0 ? `${entry.duration_ms}ms` : '—'}
                </td>
              </tr>
            ))}
            {entries.length === 0 && (
              <tr>
                <td colSpan={8} className="text-center py-10 text-burp-text-muted">
                  {loading ? (
                    <div className="flex flex-col items-center gap-2">
                      <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                      Loading…
                    </div>
                  ) : (
                    'No log entries. Proxy traffic will appear here.'
                  )}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Status bar */}
      <div className="flex items-center gap-4 px-3 py-1.5 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted shrink-0">
        <span>Showing: <span className="text-burp-text">{entries.length}</span></span>
        {count > 0 && <span>Total: <span className="text-burp-text">{count}</span></span>}
        {selectedEntry && (
          <span className="ml-auto text-burp-text-muted truncate max-w-xs font-mono">{selectedEntry.url}</span>
        )}
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getLoggerContextItems(contextMenu.entry)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
