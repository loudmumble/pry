import { useState, useCallback, useEffect, useMemo, useRef } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
  ColumnDef,
  SortingState,
} from '@tanstack/react-table'
import { useVirtualizer } from '@tanstack/react-virtual'
import clsx from 'clsx'
import { Search, Trash2, Send, ArrowUpDown, X as XIcon, ArrowLeftRight, Rows3, Columns3, ExternalLink, Download, WrapText } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useScopeStore } from '../../store/scopeStore'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { SplitPane } from '../Common/SplitPane'
import { InspectorView } from '../Common/InspectorView'
import { proxy } from '../../../wailsjs/go/models'
import { format } from 'date-fns'
import { detectRawRequestLanguage, detectRawResponseLanguage, detectBodyLanguage } from '../../utils/detectLanguage'
import { decodeBody, prettifyHttpMessage, showNonPrintable, toHex, isHtmlResponse, getHeaderValue } from '../../utils/decodeBody'
import { compileHTTPQL } from '../../utils/httpql'
import { parseRequestParams, parseResponseParams } from '../../utils/parseParams'
import { changeMethodInRaw, parseRawRequest, parseRawResponse } from '../../utils/copyAs'
import { useSettingsStore } from '../../store/settingsStore'
import {
  sep, clipboardSection, copyAsSubmenu, sendToSection, scanSection,
  openInBrowserItem, launchProxyBrowserItem, domInvaderItem, openInDomEditorItem, extensionsSubmenu,
  convertSelectionSubmenu, engagementToolsSubmenu,
  scopeSection, highlightSubmenu, commentItem,
} from '../../utils/contextMenuItems'

function formatBytes(n: number): string {
  if (!n) return '—'
  if (n < 1024) return `${n}B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}KB`
  return `${(n / 1024 / 1024).toFixed(1)}MB`
}

function protoVersion(entry: proxy.RequestEntry): string {
  const p = (entry.protocol || '').toLowerCase()
  if (p === 'h2') return 'HTTP/2'
  return 'HTTP/1.1'
}

function entryScheme(entry: proxy.RequestEntry): 'http' | 'https' {
  const p = (entry.protocol || '').toLowerCase()
  if (p === 'http') return 'http'
  return 'https'
}

function getEntryRawRequest(entry: proxy.RequestEntry): string {
  const headers = entry.request_headers || {}
  const body = decodeBody(entry.request_body)
  const firstLine = `${entry.method} ${entry.path || '/'} ${protoVersion(entry)}`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${firstLine}\r\n${headerLines}\r\n\r\n${body}`
}

function getEntryRawResponse(entry: proxy.RequestEntry): string {
  const headers = entry.response_headers || {}
  const body = decodeBody(entry.response_body)
  const statusLine = `${protoVersion(entry)} ${entry.response_status}`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${statusLine}\r\n${headerLines}\r\n\r\n${body}`
}

function getMimeCategory(entry: proxy.RequestEntry): string {
  const ct = (entry.response_headers?.['Content-Type'] || entry.response_headers?.['content-type'] || [''])[0].toLowerCase()
  if (ct.includes('html')) return 'html'
  if (ct.includes('json')) return 'json'
  if (ct.includes('xml')) return 'xml'
  if (ct.includes('javascript') || ct.includes('ecmascript')) return 'javascript'
  if (ct.includes('css')) return 'css'
  if (ct.includes('image')) return 'image'
  if (ct.includes('font') || ct.includes('woff')) return 'font'
  return 'other'
}

const highlightColors: Record<string, string> = {
  red: 'bg-red-950/30',
  orange: 'bg-orange-950/30',
  yellow: 'bg-yellow-950/30',
  green: 'bg-green-950/30',
  blue: 'bg-blue-950/30',
  purple: 'bg-purple-950/30',
}

function getRowClass(status: number): string {
  if (status >= 200 && status < 300) return 'table-row-2xx'
  if (status >= 300 && status < 400) return 'table-row-3xx'
  if (status >= 400 && status < 500) return 'table-row-4xx'
  if (status >= 500) return 'table-row-5xx'
  return ''
}

interface ContextMenuState {
  x: number
  y: number
  entry: proxy.RequestEntry
  source?: 'table' | 'editor'
}

const ROW_HEIGHT = 28

function TableVirtualized({
  table, annotations, highlightColors, getRowClass, selectedEntry, onSelectEntry, onRowContextMenu,
}: {
  table: ReturnType<typeof useReactTable<proxy.RequestEntry>>
  annotations: Record<string, { highlight?: string }>
  highlightColors: Record<string, string>
  getRowClass: (status: number) => string
  selectedEntry: proxy.RequestEntry | null
  onSelectEntry: (entry: proxy.RequestEntry) => void
  onRowContextMenu: (e: React.MouseEvent, entry: proxy.RequestEntry) => void
}) {
  const parentRef = useRef<HTMLDivElement>(null)
  const { rows } = table.getRowModel()

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 20,
  })

  // Auto-scroll to the newest entry (appended last) when the setting is enabled.
  const autoScroll = useSettingsStore((s) => s.settings.auto_scroll)
  const prevRowCount = useRef(0)
  useEffect(() => {
    if (autoScroll && rows.length > prevRowCount.current && rows.length > 0) {
      virtualizer.scrollToIndex(rows.length - 1, { align: 'end' })
    }
    prevRowCount.current = rows.length
  }, [rows.length, autoScroll, virtualizer])

  const headerGroups = table.getHeaderGroups()

  return (
    <div ref={parentRef} className="h-full overflow-auto">
      {/* Header row */}
      <div className="sticky top-0 z-10 bg-burp-sidebar flex border-b border-burp-border" role="row">
        {headerGroups[0]?.headers.map((header) => (
          <div
            key={header.id}
            role="columnheader"
            className="text-left px-2 py-1.5 text-burp-text-muted font-medium text-xs whitespace-nowrap cursor-pointer hover:text-burp-text select-none shrink-0"
            style={{ width: header.getSize(), minWidth: header.getSize() }}
            onClick={header.column.getToggleSortingHandler()}
          >
            <div className="flex items-center gap-1">
              {flexRender(header.column.columnDef.header, header.getContext())}
              {header.column.getCanSort() && (
                <ArrowUpDown size={10} className="opacity-40" />
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Body rows (virtualized) */}
      <div
        style={{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }}
        role="rowgroup"
      >
        {rows.length === 0 ? (
          <div className="text-center py-8 text-burp-text-muted text-xs">
            No requests captured yet. Start the proxy and browse some pages.
          </div>
        ) : (
          virtualizer.getVirtualItems().map((virtualRow) => {
            const row = rows[virtualRow.index]
            const hl = annotations[row.original.id]?.highlight
            return (
              <div
                key={row.id}
                data-index={virtualRow.index}
                ref={virtualizer.measureElement}
                role="row"
                className={clsx(
                  'flex border-b border-burp-border/30 cursor-pointer transition-colors text-xs',
                  hl && highlightColors[hl] ? highlightColors[hl] : getRowClass(row.original.response_status),
                  selectedEntry?.id === row.original.id
                    ? 'bg-burp-selected border-l-2 border-l-burp-accent'
                    : 'hover:bg-burp-selected/60'
                )}
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  width: '100%',
                  transform: `translateY(${virtualRow.start}px)`,
                }}
                onClick={() => onSelectEntry(row.original)}
                onContextMenu={(e) => onRowContextMenu(e, row.original)}
              >
                {row.getVisibleCells().map((cell) => (
                  <div
                    key={cell.id}
                    role="cell"
                    className="px-2 py-1 truncate shrink-0"
                    style={{ width: cell.column.getSize(), minWidth: cell.column.getSize() }}
                  >
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </div>
                ))}
              </div>
            )
          })
        )}
      </div>
    </div>
  )
}

export function HttpHistory() {
  const { history, selectedEntry, setSelectedEntry, filter, setFilter, searchHistory, fetchHistory, clearHistory, annotations } = useProxyStore()
  const { addTab } = useRepeaterStore()
  const { setTemplateFromRequest } = useIntruderStore()
  const { includeRules } = useScopeStore()
  const [sorting, setSorting] = useState<SortingState>([])
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null)
  const [detailLayout, setDetailLayout] = useState<'vertical' | 'horizontal'>('horizontal')
  const [activeReqTab, setActiveReqTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'inspector'>('raw')
  const [activeRespTab, setActiveRespTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'render' | 'inspector'>('raw')
  const [reqShowNonprint, setReqShowNonprint] = useState(false)
  const [respShowNonprint, setRespShowNonprint] = useState(false)
  const [wordWrap, setWordWrap] = useState(true)
  const [mimeFilter, setMimeFilter] = useState('')
  const [httpql, setHttpql] = useState('')
  const [inScopeOnly, setInScopeOnly] = useState(false)
  const [bodySearch, setBodySearch] = useState('')
  const [notQuery, setNotQuery] = useState(false)
  const [notHost, setNotHost] = useState(false)
  const [notBody, setNotBody] = useState(false)
  const [notMime, setNotMime] = useState(false)
  const [queryRegex, setQueryRegex] = useState(false)
  const [hostRegex, setHostRegex] = useState(false)
  const [bodyRegex, setBodyRegex] = useState(false)

  const hasAnyFilter = !!(filter.query || filter.method || filter.host || filter.min_status || filter.max_status || mimeFilter || inScopeOnly || bodySearch)
  const hasNotFilter = notQuery || notHost || notBody || notMime
  const hasRegexFilter = queryRegex || hostRegex || bodyRegex

  useEffect(() => {
    const timer = setTimeout(() => {
      if (hasNotFilter || hasRegexFilter) {
        fetchHistory()
      } else if (hasAnyFilter) {
        searchHistory()
      } else {
        fetchHistory()
      }
    }, 300)
    return () => clearTimeout(timer)
  }, [filter.query, filter.method, filter.host, filter.min_status, filter.max_status, bodySearch])

  // HTTPQL compiles to a predicate; a parse error leaves the query inactive and
  // is surfaced under the input (it never silently drops all rows).
  const { pred: httpqlPred, error: httpqlError } = useMemo(() => {
    type Pred = ReturnType<typeof compileHTTPQL>
    if (!httpql.trim()) return { pred: null as null | Pred, error: '' }
    try { return { pred: compileHTTPQL(httpql) as Pred, error: '' } }
    catch (e) { return { pred: null as null | Pred, error: (e as Error).message } }
  }, [httpql])

  const filteredHistory = useMemo(() => {
    let result = history

    if (httpqlPred) {
      result = result.filter((e) => httpqlPred(e))
    }

    if (mimeFilter) {
      result = notMime
        ? result.filter(e => getMimeCategory(e) !== mimeFilter)
        : result.filter(e => getMimeCategory(e) === mimeFilter)
    }

    if (inScopeOnly && includeRules.length > 0) {
      result = result.filter(e => includeRules.some(p => { try { return new RegExp(p).test(e.url) } catch { return false } }))
    }

    if (bodySearch) {
      result = result.filter(e => {
        const body = decodeBody(e.response_body)
        let matches: boolean
        if (bodyRegex) {
          try { matches = new RegExp(bodySearch, 'i').test(body) } catch { matches = body.toLowerCase().includes(bodySearch.toLowerCase()) }
        } else {
          matches = body.toLowerCase().includes(bodySearch.toLowerCase())
        }
        return notBody ? !matches : matches
      })
    }

    if (filter.query && (notQuery || queryRegex)) {
      result = result.filter(e => {
        const target = `${e.method} ${e.host}${e.path}`
        let matches: boolean
        if (queryRegex) {
          try { matches = new RegExp(filter.query, 'i').test(target) } catch { matches = target.toLowerCase().includes(filter.query.toLowerCase()) }
        } else {
          matches = target.toLowerCase().includes(filter.query.toLowerCase())
        }
        return notQuery ? !matches : matches
      })
    }

    if (filter.host && (notHost || hostRegex)) {
      result = result.filter(e => {
        let matches: boolean
        if (hostRegex) {
          try { matches = new RegExp(filter.host, 'i').test(e.host) } catch { matches = e.host.toLowerCase().includes(filter.host.toLowerCase()) }
        } else {
          matches = e.host.toLowerCase().includes(filter.host.toLowerCase())
        }
        return notHost ? !matches : matches
      })
    }

    return result
  }, [history, httpqlPred, mimeFilter, notMime, inScopeOnly, includeRules, bodySearch, notBody, bodyRegex, filter.query, notQuery, queryRegex, filter.host, notHost, hostRegex])

  const handleExportCSV = () => {
    const rows = filteredHistory.map(e => [
      e.method, e.host, e.path, e.response_status, e.duration_ms,
      getMimeCategory(e), annotations[e.id]?.comment || ''
    ].join(','))
    const csv = ['Method,Host,Path,Status,Duration(ms),MIME,Comment', ...rows].join('\n')
    const blob = new Blob([csv], { type: 'text/csv' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'pry-history.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  const columns: ColumnDef<proxy.RequestEntry>[] = [
    {
      id: 'index',
      header: '#',
      size: 50,
      cell: (info) => (
        <span className="text-burp-text-muted font-mono text-xs">{info.row.index + 1}</span>
      ),
    },
    {
      accessorKey: 'method',
      header: 'Method',
      size: 80,
      cell: (info) => <MethodBadge method={info.getValue<string>()} />,
    },
    {
      accessorKey: 'host',
      header: 'Host',
      size: 200,
      cell: (info) => (
        <span className="text-burp-text text-xs truncate">{info.getValue<string>()}</span>
      ),
    },
    {
      accessorKey: 'path',
      header: 'Path',
      size: 300,
      cell: (info) => (
        <span className="text-burp-text-muted text-xs font-mono truncate">{info.getValue<string>()}</span>
      ),
    },
    {
      accessorKey: 'response_status',
      header: 'Status',
      size: 70,
      cell: (info) => <StatusBadge status={info.getValue<number>()} />,
    },
    {
      id: 'params',
      header: 'Params',
      size: 60,
      cell: (info) => {
        const e = info.row.original
        const hasQuery = e.path && e.path.includes('?')
        const hasBody = e.request_body && (Array.isArray(e.request_body) ? e.request_body.length > 0 : String(e.request_body).length > 0)
        const hasCookie = e.request_headers && (e.request_headers['Cookie'] || e.request_headers['cookie'])
        if (!hasQuery && !hasBody && !hasCookie) return null
        return (
          <div className="flex gap-0.5">
            {hasQuery && <span className="text-[10px] bg-blue-500/20 text-blue-400 px-0.5 rounded" title="Query params">Q</span>}
            {hasBody && <span className="text-[10px] bg-green-500/20 text-green-400 px-0.5 rounded" title="Body params">B</span>}
            {hasCookie && <span className="text-[10px] bg-yellow-500/20 text-yellow-400 px-0.5 rounded" title="Cookies">C</span>}
          </div>
        )
      }
    },
    {
      id: 'title',
      header: 'Title',
      size: 150,
      cell: (info) => {
        const body = decodeBody(info.row.original.response_body)
        const m = /<title>(.*?)<\/title>/i.exec(body)
        return m ? <span className="text-burp-text-muted text-[10px] truncate">{m[1]}</span> : null
      }
    },
    {
      accessorKey: 'was_modified',
      header: '\u270E',
      size: 35,
      cell: (info) => info.getValue<boolean>() ? <span className="text-burp-method-put text-xs" title="Modified during intercept">{'\u270E'}</span> : null,
    },
    {
      id: 'length',
      header: 'Length',
      size: 80,
      cell: (info) => {
        const body = info.row.original.response_body as unknown
        const len = Array.isArray(body) ? (body as number[]).length : (typeof body === 'string' ? body.length : 0)
        return (
          <span className="text-burp-text-muted text-xs font-mono">
            {formatBytes(Math.floor(len))}
          </span>
        )
      },
    },
    {
      accessorKey: 'duration_ms',
      header: 'Duration',
      size: 80,
      cell: (info) => (
        <span className="text-burp-text-muted text-xs font-mono">
          {info.getValue<number>() ? `${info.getValue<number>()}ms` : '—'}
        </span>
      ),
    },
    {
      accessorKey: 'timestamp',
      header: 'Time',
      size: 100,
      cell: (info) => {
        const ts = info.getValue<unknown>()
        if (!ts) return <span className="text-burp-text-muted text-xs">—</span>
        try {
          return (
            <span className="text-burp-text-muted text-xs font-mono">
              {format(new Date(ts as string), 'HH:mm:ss')}
            </span>
          )
        } catch {
          return <span className="text-burp-text-muted text-xs">—</span>
        }
      },
    },
  ]

  // Respect the "show timestamps" display setting by hiding the Time column.
  const showTimestamps = useSettingsStore((s) => s.settings.show_timestamps)
  const visibleColumns = showTimestamps
    ? columns
    : columns.filter((c) => !('accessorKey' in c && (c as { accessorKey?: string }).accessorKey === 'timestamp'))

  const table = useReactTable({
    data: filteredHistory,
    columns: visibleColumns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  const handleRowRightClick = useCallback((e: React.MouseEvent, entry: proxy.RequestEntry) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, entry, source: 'table' })
  }, [])

  const handleEditorContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedEntry) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, entry: selectedEntry, source: 'editor' })
  }, [selectedEntry])

  const buildUrl = (e: proxy.RequestEntry): string =>
    `${entryScheme(e)}://${e.host}${e.path}`

  const buildHeadersObj = (entry: proxy.RequestEntry): Record<string, string[]> => {
    const hdrs: Record<string, string[]> = {}
    Object.entries(entry.request_headers || {}).forEach(([k, vs]) => {
      if (k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length') {
        hdrs[k] = vs || []
      }
    })
    return hdrs
  }

  const getContextItems = (entry: proxy.RequestEntry): ContextMenuItem[] => {
    const url = buildUrl(entry)
    const body = decodeBody(entry.request_body)
    const raw = getEntryRawRequest(entry)
    const headersMap = buildHeadersObj(entry)
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool

    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(entry.method, url, headersMap, body),
      sep(),
      ...sendToSection(raw, url, entry.method),
      sep(),
      ...scanSection(url),
      sep(),
      extensionsSubmenu(url, raw),
      openInBrowserItem(url),
      launchProxyBrowserItem(url),
      domInvaderItem(url),
      openInDomEditorItem(url),
      sep(),
      convertSelectionSubmenu(),
      sep(),
      engagementToolsSubmenu(url, entry.method, headersMap, body),
      sep(),
      ...scopeSection(url),
      highlightSubmenu(entry.id),
      commentItem(entry.id),
      sep(),
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'].map((m) => ({
          label: m,
          action: () => {
            const updated = changeMethodInRaw(raw, m)
            addTab({ rawRequest: updated, url, method: m })
            highlight('repeater')
            toast(`Sent to Repeater as ${m}`, 'success')
          },
        })),
      },
      sep(),
      {
        label: 'Delete item',
        icon: <XIcon size={12} />,
        action: () => {
          const store = useProxyStore.getState()
          store.setHistory((store.history || []).filter((h) => h.id !== entry.id))
          if (store.selectedEntry?.id === entry.id) store.setSelectedEntry(null)
          toast('Item deleted', 'info')
        },
      },
    ]
  }

  return (
    <div className="flex flex-col h-full">
      {/* Filter bar */}
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <div
          className={`flex items-center gap-1 bg-burp-bg border rounded px-2 py-1 flex-1 min-w-[18rem] ${httpqlError ? 'border-burp-method-delete' : 'border-burp-border'}`}
          title={httpqlError || 'HTTPQL — e.g. resp.status.gte:400 AND req.ext.eq:"php"'}
        >
          <span className="text-[10px] text-burp-accent font-mono shrink-0">HTTPQL</span>
          <input
            placeholder='resp.status.gte:400 AND req.path.cont:"admin"'
            value={httpql}
            onChange={(e) => setHttpql(e.target.value)}
            className={`bg-transparent text-xs outline-none flex-1 font-mono ${httpqlError ? 'text-burp-method-delete' : 'text-burp-text'}`}
          />
          {httpql && (
            <button onClick={() => setHttpql('')} className="text-burp-text-muted hover:text-burp-text shrink-0" title="Clear HTTPQL">
              <XIcon size={11} />
            </button>
          )}
        </div>
        {httpqlError && <div className="w-full text-[10px] text-burp-method-delete font-mono">HTTPQL: {httpqlError}</div>}
        <div className="flex items-center gap-1 bg-burp-bg border border-burp-border rounded px-2 py-1">
          <Search size={12} className="text-burp-text-muted" />
          <input
            placeholder="Search..."
            value={filter.query}
            onChange={(e) => setFilter({ query: e.target.value })}
            className="bg-transparent text-xs text-burp-text outline-none w-36"
          />
          <button
            onClick={() => setNotQuery(!notQuery)}
            className={clsx('text-[9px] font-bold px-1 rounded', notQuery ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')}
            title="NOT — exclude matches"
          >NOT</button>
          <button
            onClick={() => setQueryRegex(!queryRegex)}
            className={clsx('text-[9px] font-mono px-1 rounded', queryRegex ? 'bg-burp-accent/30 text-burp-accent' : 'text-burp-text-muted hover:text-burp-text')}
            title="Regex mode"
          >.*</button>
        </div>
        <select
          value={filter.method}
          onChange={(e) => setFilter({ method: e.target.value })}
          className="burp-input text-xs py-1"
        >
          <option value="">All Methods</option>
          {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'].map((m) => (
            <option key={m} value={m}>{m}</option>
          ))}
        </select>
        <div className="flex items-center gap-1">
          <input
            placeholder="Host filter"
            value={filter.host}
            onChange={(e) => setFilter({ host: e.target.value })}
            className="burp-input text-xs py-1 w-32"
          />
          <button
            onClick={() => setNotHost(!notHost)}
            className={clsx('text-[9px] font-bold px-1 rounded', notHost ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')}
            title="NOT — exclude matches"
          >NOT</button>
          <button
            onClick={() => setHostRegex(!hostRegex)}
            className={clsx('text-[9px] font-mono px-1 rounded', hostRegex ? 'bg-burp-accent/30 text-burp-accent' : 'text-burp-text-muted hover:text-burp-text')}
            title="Regex mode"
          >.*</button>
        </div>
        <input
          type="number"
          placeholder="Min status"
          value={filter.min_status || ''}
          onChange={(e) => setFilter({ min_status: parseInt(e.target.value) || 0 })}
          className="burp-input text-xs py-1 w-24"
        />
        <input
          type="number"
          placeholder="Max status"
          value={filter.max_status || ''}
          onChange={(e) => setFilter({ max_status: parseInt(e.target.value) || 0 })}
          className="burp-input text-xs py-1 w-24"
        />
        <div className="flex items-center gap-1">
          <select
            value={mimeFilter}
            onChange={(e) => setMimeFilter(e.target.value)}
            className="burp-input text-xs py-1 w-24"
          >
            <option value="">All MIME</option>
            <option value="html">HTML</option>
            <option value="json">JSON</option>
            <option value="xml">XML</option>
            <option value="javascript">Script</option>
            <option value="css">CSS</option>
            <option value="image">Images</option>
            <option value="font">Fonts</option>
            <option value="other">Other</option>
          </select>
          <button
            onClick={() => setNotMime(!notMime)}
            className={clsx('text-[9px] font-bold px-1 rounded', notMime ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')}
            title="NOT — exclude MIME type"
          >NOT</button>
        </div>
        <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
          <input type="checkbox" checked={inScopeOnly} onChange={(e) => setInScopeOnly(e.target.checked)} className="accent-burp-accent" />
          In-scope only
        </label>
        <div className="flex items-center gap-1">
          <input
            value={bodySearch}
            onChange={(e) => setBodySearch(e.target.value)}
            placeholder="Body contains..."
            className="burp-input text-xs py-1 w-32"
          />
          <button
            onClick={() => setNotBody(!notBody)}
            className={clsx('text-[9px] font-bold px-1 rounded', notBody ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')}
            title="NOT — exclude body matches"
          >NOT</button>
          <button
            onClick={() => setBodyRegex(!bodyRegex)}
            className={clsx('text-[9px] font-mono px-1 rounded', bodyRegex ? 'bg-burp-accent/30 text-burp-accent' : 'text-burp-text-muted hover:text-burp-text')}
            title="Regex mode"
          >.*</button>
        </div>
        <button
          onClick={() => {
            setFilter({ query: '', method: '', host: '', min_status: 0, max_status: 0 })
            setMimeFilter(''); setInScopeOnly(false); setBodySearch('')
            setNotQuery(false); setNotHost(false); setNotBody(false); setNotMime(false)
            setQueryRegex(false); setHostRegex(false); setBodyRegex(false)
          }}
          className={clsx('text-[10px] py-0.5 px-1.5 rounded', hasAnyFilter || hasNotFilter || hasRegexFilter ? 'text-red-400 hover:text-red-300' : 'text-burp-text-muted')}
          title="Clear all filters"
        >✕ Clear</button>
        <button
          onClick={() => clearHistory()}
          className="burp-btn flex items-center gap-1 text-xs py-1 text-burp-method-delete"
        >
          <Trash2 size={12} />
          Clear
        </button>
        <button onClick={handleExportCSV} className="burp-btn text-xs py-1 flex items-center gap-1" title="Export to CSV">
          <Download size={12} /> CSV
        </button>
        <span className="ml-auto text-xs text-burp-text-muted">{filteredHistory.length} requests</span>
      </div>

      {/* Split: table + detail */}
      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[55, 45]}>
          {/* Table (virtualized) */}
          <TableVirtualized
            table={table}
            annotations={annotations}
            highlightColors={highlightColors}
            getRowClass={getRowClass}
            selectedEntry={selectedEntry}
            onSelectEntry={setSelectedEntry}
            onRowContextMenu={handleRowRightClick}
          />

          {/* Detail pane */}
          <div className="h-full flex flex-col">
            {selectedEntry ? (
              <>
                <div className="flex items-center border-b border-burp-border bg-burp-panel shrink-0">
                  <div className="flex items-center gap-1 pr-2 pl-2">
                    <button
                      onClick={() => {
                        addTab({
                          rawRequest: getEntryRawRequest(selectedEntry),
                          url: `${entryScheme(selectedEntry)}://${selectedEntry.host}${selectedEntry.path}`,
                          method: selectedEntry.method,
                        })
                        useNavigationStore.getState().highlightTool('repeater')
                      }}
                      className="burp-btn text-xs py-0.5 flex items-center gap-1"
                    >
                      <Send size={10} /> Repeater
                    </button>
                    <button
                      onClick={() => {
                        setTemplateFromRequest(
                          getEntryRawRequest(selectedEntry),
                          entryScheme(selectedEntry),
                        )
                        useNavigationStore.getState().highlightTool('intruder')
                      }}
                      className="burp-btn text-xs py-0.5 flex items-center gap-1"
                    >
                      <ExternalLink size={10} /> Intruder
                    </button>
                  </div>
                  <div className="flex-1" />
                  <div className="flex items-center gap-0.5 pr-2">
                    <button
                      onClick={() => setWordWrap(!wordWrap)}
                      className={clsx(
                        'p-1 rounded transition-colors',
                        wordWrap ? 'text-burp-accent bg-burp-selected' : 'text-burp-text-muted hover:text-burp-text'
                      )}
                      title={wordWrap ? 'Disable word wrap' : 'Enable word wrap'}
                    >
                      <WrapText size={14} />
                    </button>
                    <button
                      onClick={() => setDetailLayout('vertical')}
                      className={clsx(
                        'p-1 rounded transition-colors',
                        detailLayout === 'vertical' ? 'text-burp-accent bg-burp-selected' : 'text-burp-text-muted hover:text-burp-text'
                      )}
                      title="Vertical layout (stacked)"
                    >
                      <Rows3 size={14} />
                    </button>
                    <button
                      onClick={() => setDetailLayout('horizontal')}
                      className={clsx(
                        'p-1 rounded transition-colors',
                        detailLayout === 'horizontal' ? 'text-burp-accent bg-burp-selected' : 'text-burp-text-muted hover:text-burp-text'
                      )}
                      title="Horizontal layout (side-by-side)"
                    >
                      <Columns3 size={14} />
                    </button>
                  </div>
                </div>
                <div className="flex-1 min-h-0 flex flex-col">
                  <SplitPane direction={detailLayout} defaultSizes={[50, 50]}>
                    <div className="flex-1 flex flex-col border-r border-burp-border overflow-hidden" onContextMenu={handleEditorContextMenu}>
                      <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                        {(['pretty', 'raw', 'headers', 'hex', 'inspector'] as const).map((tab) => (
                          <button
                            key={tab}
                            onClick={() => setActiveReqTab(tab)}
                            className={clsx(
                              'px-3 py-0.5 text-[10px] capitalize transition-colors border-b-2',
                              activeReqTab === tab
                                ? 'text-burp-accent border-burp-accent'
                                : 'text-burp-text-muted border-transparent hover:text-burp-text'
                            )}
                          >
                            {tab}
                          </button>
                        ))}
                        <div className="flex-1" />
                        <button
                          onClick={() => setWordWrap(!wordWrap)}
                          className={`px-2 py-1 text-[10px] transition-colors ${wordWrap ? 'text-burp-accent' : 'text-burp-text-muted'}`}
                          title="Toggle Word Wrap"
                        >
                          Wrap
                        </button>
                        <button
                          onClick={() => setReqShowNonprint(!reqShowNonprint)}
                          className={`px-2 py-1 text-[10px] transition-colors ${reqShowNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted'}`}
                          title="Show non-printable"
                        >
                          \n
                        </button>
                        <div className="px-2 py-1 text-[10px] text-burp-text-muted uppercase font-semibold">Request</div>
                      </div>
                      <div className="flex-1 min-h-0 relative">
                        {activeReqTab === 'raw' && (
                          <MonacoEditor
                            value={reqShowNonprint ? showNonPrintable(getEntryRawRequest(selectedEntry)) : getEntryRawRequest(selectedEntry)}
                            language={detectRawRequestLanguage(getEntryRawRequest(selectedEntry))}
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeReqTab === 'headers' && (() => {
                          const req = getEntryRawRequest(selectedEntry);
                          const parsed = parseRawRequest(req, buildUrl(selectedEntry));
                          return (
                            <MonacoEditor
                              value={Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs as string[] || []).map(v => `${k}: ${v}`)).join('\n')}
                              language="http"
                              readOnly
                              height="100%"
                              wordWrap={wordWrap}
                            />
                          );
                        })()}
                        {activeReqTab === 'pretty' && (
                          <MonacoEditor
                            value={prettifyHttpMessage(getEntryRawRequest(selectedEntry), { showNonPrintable: reqShowNonprint }).value}
                            language="http"
                            readOnly
                            height="100%"
                          />
                        )}
                        {activeReqTab === 'hex' && (
                          <MonacoEditor
                            value={toHex(getEntryRawRequest(selectedEntry))}
                            language="text"
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeReqTab === 'inspector' && (
                          <div className="h-full overflow-auto bg-burp-panel">
                            <InspectorView
                              method={selectedEntry.method}
                              url={`${entryScheme(selectedEntry)}://${selectedEntry.host}${selectedEntry.path}`}
                              protocol={protoVersion(selectedEntry)}
                              headers={buildHeadersObj(selectedEntry)}
                              body={reqShowNonprint ? showNonPrintable(decodeBody(selectedEntry.request_body)) : decodeBody(selectedEntry.request_body)}
                            />
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex-1 flex flex-col overflow-hidden" onContextMenu={handleEditorContextMenu}>
                      <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                        {(['pretty', 'raw', 'headers', 'hex', 'render', 'inspector'] as const).map((tab) => (
                          <button
                            key={tab}
                            onClick={() => setActiveRespTab(tab)}
                            className={clsx(
                              'px-3 py-0.5 text-[10px] capitalize transition-colors border-b-2',
                              activeRespTab === tab
                                ? 'text-burp-accent border-burp-accent'
                                : 'text-burp-text-muted border-transparent hover:text-burp-text'
                            )}
                          >
                            {tab}
                          </button>
                        ))}
                        <div className="flex-1" />
                        <button
                          onClick={() => setWordWrap(!wordWrap)}
                          className={`px-2 py-1 text-[10px] transition-colors ${wordWrap ? 'text-burp-accent' : 'text-burp-text-muted'}`}
                          title="Toggle Word Wrap"
                        >
                          Wrap
                        </button>
                        <button
                          onClick={() => setRespShowNonprint(!respShowNonprint)}
                          className={`px-2 py-1 text-[10px] transition-colors ${respShowNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted'}`}
                          title="Show non-printable"
                        >
                          \n
                        </button>
                        <div className="px-2 py-1 text-[10px] text-burp-text-muted uppercase font-semibold">Response</div>
                      </div>
                      <div className="flex-1 min-h-0 relative">
                        {activeRespTab === 'raw' && (
                          <MonacoEditor
                            value={respShowNonprint ? showNonPrintable(getEntryRawResponse(selectedEntry)) : getEntryRawResponse(selectedEntry)}
                            language={detectRawResponseLanguage(getEntryRawResponse(selectedEntry))}
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeRespTab === 'headers' && (() => {
                          const res = getEntryRawResponse(selectedEntry);
                          const parsed = parseRawResponse(res);
                          return (
                            <MonacoEditor
                              value={Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs as string[] || []).map(v => `${k}: ${v}`)).join('\n')}
                              language="http"
                              readOnly
                              height="100%"
                              wordWrap={wordWrap}
                            />
                          );
                        })()}
                        {activeRespTab === 'render' && (() => {
                          const body = decodeBody(selectedEntry.response_body, { sanitize: false });
                          const ct = getHeaderValue(selectedEntry.response_headers as Record<string, string[]> | undefined, 'content-type');
                          if (isHtmlResponse(body, ct)) {
                            return (
                              <div className="h-full overflow-auto bg-white">
                                <iframe srcDoc={body} sandbox="allow-same-origin" className="w-full h-full border-0" title="Response render" />
                              </div>
                            );
                          }
                          return (
                            <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                              Response is not HTML — render not available.
                            </div>
                          );
                        })()}
                        {activeRespTab === 'pretty' && (
                          <MonacoEditor
                            value={prettifyHttpMessage(getEntryRawResponse(selectedEntry), { showNonPrintable: respShowNonprint }).value}
                            language="http"
                            readOnly
                            height="100%"
                          />
                        )}
                        {activeRespTab === 'hex' && (
                          <MonacoEditor
                            value={toHex(getEntryRawResponse(selectedEntry))}
                            language="text"
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeRespTab === 'inspector' && (
                          <div className="h-full overflow-auto bg-burp-panel">
                            <InspectorView
                              method=""
                              url=""
                              protocol={protoVersion(selectedEntry) + ' ' + selectedEntry.response_status}
                              headers={selectedEntry.response_headers || {}}
                              body={respShowNonprint ? showNonPrintable(decodeBody(selectedEntry.response_body)) : decodeBody(selectedEntry.response_body)}
                              isResponse
                              statusCode={selectedEntry.response_status}
                            />
                          </div>
                        )}
                      </div>
                    </div>
                  </SplitPane>
                </div>
              </>
            ) : (
              <div className="flex-1 flex items-center justify-center text-burp-text-muted text-sm">
                Select a request to view details
              </div>
            )}
          </div>
        </SplitPane>
      </div>

      {/* Context menu */}
      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getContextItems(contextMenu.entry)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
