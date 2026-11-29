import { useState, useEffect, useRef, useCallback } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import clsx from 'clsx'
import {
  Search,
  Download,
  Trash2,
  RefreshCw,
  ChevronDown,
} from 'lucide-react'
import { useLoggerStore, type LogEntry, decodeBody } from '../../store/loggerStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { HttpMessageViewer } from '../Common/HttpMessageViewer'
import { SplitPane } from '../Common/SplitPane'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { requestMenu } from '../../utils/contextMenuItems'
import { bodyToBytes } from '../../utils/decodeBody'

const TOOL_OPTIONS = ['all', 'proxy', 'scanner', 'intruder', 'repeater', 'sequencer']
const METHOD_OPTIONS = ['', 'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

/** Rows for scans and findings carry this header instead of an HTTP exchange. */
const SUMMARY_HEADER = 'X-Pry-Log-Summary'

function summaryNote(entry: LogEntry): string | null {
  const v = entry.req_headers?.[SUMMARY_HEADER]
  return v && v.length ? v[0] : null
}

/** Entries written before full logging existed have no request recorded. */
function hasRecordedRequest(entry: LogEntry): boolean {
  return !!(entry.req_headers && Object.keys(entry.req_headers).length) || !!entry.req_body
}

function getEntryRawRequest(entry: LogEntry): string {
  const headers = entry.req_headers || {}
  const body = decodeBody(entry.req_body, { encoding: 'base64' })
  let path = entry.url
  let host = ''
  try {
    const u = new URL(entry.url)
    path = u.pathname + u.search
    host = u.host
  } catch { /* use full url */ }
  const lines = Object.entries(headers)
    .filter(([key]) => key !== SUMMARY_HEADER)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
  // Go keeps Host apart from the other headers; put it back first.
  if (host && !Object.keys(headers).some((k) => k.toLowerCase() === 'host')) lines.unshift(`Host: ${host}`)
  const firstLine = `${entry.method || 'GET'} ${path || '/'} HTTP/1.1`
  return `${firstLine}\r\n${lines.join('\r\n')}\r\n\r\n${body}`
}

function getEntryRawResponse(entry: LogEntry): string {
  if (!entry.status) return ''
  const headers = entry.resp_headers || {}
  const body = decodeBody(entry.resp_body, { encoding: 'base64' })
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

const LOGGER_ROW_HEIGHT = 28

function LoggerTableVirtualized({
  entries, selectedEntry, onSelectEntry, onRowContextMenu, rowClass, formatTimestamp, formatLength,
}: {
  entries: LogEntry[]
  selectedEntry: LogEntry | null
  onSelectEntry: (e: LogEntry) => void
  onRowContextMenu: (ev: React.MouseEvent, entry: LogEntry) => void
  rowClass: (status: number) => string
  formatTimestamp: (ts: string) => string
  formatLength: (n: number) => string
}) {
  const parentRef = useRef<HTMLDivElement>(null)

  const virtualizer = useVirtualizer({
    count: entries.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => LOGGER_ROW_HEIGHT,
    overscan: 20,
  })

  const COL_WIDTHS = { num: 48, time: 96, tool: 80, method: 64, status: 64, length: 64 }

  return (
    <div ref={parentRef} className="h-full overflow-auto">
      {/* Header */}
      <div className="sticky top-0 z-10 bg-burp-sidebar flex border-b border-burp-border text-xs" role="row">
        <div className="px-3 py-1.5 text-burp-text-muted font-medium shrink-0" style={{ width: COL_WIDTHS.num }}>#</div>
        <div className="px-3 py-1.5 text-burp-text-muted font-medium shrink-0" style={{ width: COL_WIDTHS.time }}>Time</div>
        <div className="px-3 py-1.5 text-burp-text-muted font-medium shrink-0" style={{ width: COL_WIDTHS.tool }}>Tool</div>
        <div className="px-3 py-1.5 text-burp-text-muted font-medium shrink-0" style={{ width: COL_WIDTHS.method }}>Method</div>
        <div className="px-3 py-1.5 text-burp-text-muted font-medium flex-1 min-w-0">URL</div>
        <div className="px-3 py-1.5 text-burp-text-muted font-medium shrink-0" style={{ width: COL_WIDTHS.status }}>Status</div>
        <div className="px-3 py-1.5 text-burp-text-muted font-medium shrink-0" style={{ width: COL_WIDTHS.length }}>Length</div>
      </div>
      {/* Rows */}
      <div style={{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }} role="rowgroup">
        {virtualizer.getVirtualItems().map((virtualRow) => {
          const entry = entries[virtualRow.index]
          return (
            <div
              key={entry.id}
              data-index={virtualRow.index}
              ref={virtualizer.measureElement}
              role="row"
              onClick={() => onSelectEntry(entry)}
              onContextMenu={(e) => onRowContextMenu(e, entry)}
              className={clsx(
                'flex border-b border-burp-border/30 cursor-pointer hover:bg-burp-selected/60 text-xs',
                rowClass(entry.status),
                selectedEntry?.id === entry.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
              )}
              style={{
                position: 'absolute',
                top: 0,
                left: 0,
                width: '100%',
                transform: `translateY(${virtualRow.start}px)`,
              }}
            >
              <div className="px-3 py-1.5 text-burp-text-muted font-mono shrink-0" style={{ width: COL_WIDTHS.num }}>{virtualRow.index + 1}</div>
              <div className="px-3 py-1.5 text-burp-text-muted font-mono shrink-0" style={{ width: COL_WIDTHS.time }}>{formatTimestamp(entry.timestamp)}</div>
              <div className="px-3 py-1.5 text-burp-text capitalize shrink-0" style={{ width: COL_WIDTHS.tool }}>{entry.tool}</div>
              <div className="px-3 py-1.5 shrink-0" style={{ width: COL_WIDTHS.method }}><MethodBadge method={entry.method} /></div>
              <div className="px-3 py-1.5 text-burp-text font-mono flex-1 min-w-0 truncate" title={entry.url}>{entry.url}</div>
              <div className="px-3 py-1.5 shrink-0" style={{ width: COL_WIDTHS.status }}><StatusBadge status={entry.status} /></div>
              <div className="px-3 py-1.5 text-burp-text-muted font-mono shrink-0" style={{ width: COL_WIDTHS.length }}>{formatLength(entry.length)}</div>
            </div>
          )
        })}
      </div>
    </div>
  )
}

export function LoggerTool() {
  const { entries, filter, loading, fetchEntries, applyFilter, search, exportLog, clearLog, fetchCount, count } = useLoggerStore()
  const [searchQuery, setSearchQuery] = useState('')
  const [selectedEntry, setSelectedEntry] = useState<LogEntry | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; entry: LogEntry; editor?: boolean } | null>(null)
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
    setContextMenu({ x: e.clientX, y: e.clientY, entry: selectedEntry, editor: true })
  }, [selectedEntry])

  const getLoggerContextItems = (entry: LogEntry, inEditor: boolean): ContextMenuItem[] => {
    const headers = Object.fromEntries(Object.entries(entry.req_headers || {})
      .filter(([k]) => k !== SUMMARY_HEADER && k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length'))
    return requestMenu({
      rawRequest: getEntryRawRequest(entry),
      url: entry.url,
      method: entry.method || 'GET',
      headers,
      body: decodeBody(entry.req_body, { encoding: 'base64' }),
      rawResponse: getEntryRawResponse(entry) || undefined,
      inEditor,
    })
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
          const u = URL.createObjectURL(b); const a = document.createElement('a'); a.href = u; a.download = `pry-log.${fmt}`; a.click(); URL.revokeObjectURL(u)
        }} />
        <ConfirmClearButton onConfirm={clearLog} />
      </div>

      {/* Split View */}
      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[55, 45]}>
          <LoggerTableVirtualized
            entries={entries}
            selectedEntry={selectedEntry}
            onSelectEntry={(e) => setSelectedEntry(selectedEntry?.id === e.id ? null : e)}
            onRowContextMenu={(ev, entry) => { ev.preventDefault(); setContextMenu({ x: ev.clientX, y: ev.clientY, entry }) }}
            rowClass={rowClass}
            formatTimestamp={formatTimestamp}
            formatLength={formatLength}
          />

          <div className="flex-1 flex flex-col min-h-0 border-t border-burp-border">
            {selectedEntry && summaryNote(selectedEntry) ? (
              <div className="flex-1 flex flex-col items-center justify-center gap-1 text-burp-text-muted text-xs px-6 text-center">
                <span className="text-burp-text">{summaryNote(selectedEntry)}</span>
                <span>This row records a {selectedEntry.tool} event, not a single request. See the Scanner or Issues tab for details.</span>
              </div>
            ) : selectedEntry && !hasRecordedRequest(selectedEntry) ? (
              <div className="flex-1 flex items-center justify-center text-burp-text-muted text-xs px-6 text-center">
                No request or response was recorded for this entry (it was logged before full logging was added, or by a tool that does not record traffic).
              </div>
            ) : selectedEntry ? (
              <>
                <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                  {(['request', 'response'] as const).map((p) => (
                    <button
                      key={p}
                      onClick={() => setActivePane(p)}
                      className={clsx('tool-tab capitalize', activePane === p && 'active')}
                    >
                      {p}
                    </button>
                  ))}
                </div>
                <div className="flex-1 min-h-0 relative" onContextMenu={handleEditorContextMenu}>
                  {activePane === 'request' ? (
                    <HttpMessageViewer
                      key={`req-${selectedEntry.id}`}
                      kind="request"
                      rawMessage={getEntryRawRequest(selectedEntry)}
                      bodyBytes={bodyToBytes(selectedEntry.req_body, 'base64')}
                      onContextMenu={handleEditorContextMenu}
                      readOnly
                    />
                  ) : (
                    <HttpMessageViewer
                      key={`resp-${selectedEntry.id}`}
                      kind="response"
                      placeholder="No response was logged for this request"
                      rawMessage={getEntryRawResponse(selectedEntry)}
                      bodyBytes={bodyToBytes(selectedEntry.resp_body, 'base64')}
                      onContextMenu={handleEditorContextMenu}
                      readOnly
                    />
                  )}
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
        <ContextMenu x={contextMenu.x} y={contextMenu.y} items={getLoggerContextItems(contextMenu.entry, !!contextMenu.editor)} onClose={() => setContextMenu(null)} />
      )}
    </div>
  )
}
