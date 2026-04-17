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
import { decodeBody, prettify, showNonPrintable, toHex } from '../../utils/decodeBody'
import { changeMethodInRaw } from '../../utils/copyAs'
import {
  sep, clipboardSection, copyAsSubmenu, sendToSection, scanSection,
  openInBrowserItem, openInDomEditorItem, extensionsSubmenu,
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
  const { history, selectedEntry, setSelectedEntry, filter, setFilter, searchHistory, clearHistory, annotations } = useProxyStore()
  const { addTab } = useRepeaterStore()
  const { setTemplateFromRequest } = useIntruderStore()
  const { includeRules } = useScopeStore()
  const [sorting, setSorting] = useState<SortingState>([])
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null)
const [detailLayout, setDetailLayout] = useState<'vertical' | 'horizontal'>('horizontal')
  const [activeReqTab, setActiveReqTab] = useState<'pretty' | 'raw' | 'headers' | 'inspector'>('pretty')
  const [reqShowNonprint, setReqShowNonprint] = useState(false)
  const [activeRespTab, setActiveRespTab] = useState<'pretty' | 'raw' | 'headers' | 'render' | 'inspector'>('pretty')
  const [respShowNonprint, setRespShowNonprint] = useState(false)
  const [respShowInspector, setRespShowInspector] = useState(false)
  const [wordWrap, setWordWrap] = useState(true)
  const [mimeFilter, setMimeFilter] = useState('')
  const [inScopeOnly, setInScopeOnly] = useState(false)
  const [bodySearch, setBodySearch] = useState('')

  useEffect(() => {
    const timer = setTimeout(() => {
      searchHistory()
    }, 300)
    return () => clearTimeout(timer)
  }, [filter.query, filter.method, filter.host, filter.min_status, filter.max_status, bodySearch])

  const filteredHistory = useMemo(() => {
    let result = history
    if (mimeFilter) result = result.filter(e => getMimeCategory(e) === mimeFilter)
    if (inScopeOnly && includeRules.length > 0) {
      result = result.filter(e => includeRules.some(p => { try { return new RegExp(p).test(e.url) } catch { return false } }))
    }
    if (bodySearch) {
      const lower = bodySearch.toLowerCase()
      result = result.filter(e => {
        const body = decodeBody(e.response_body)
        return body.toLowerCase().includes(lower)
      })
    }
    return result
  }, [history, mimeFilter, inScopeOnly, includeRules, bodySearch])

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
      accessorKey: 'was_modified',
      header: '\u270E',
      size: 35,
      cell: (info) => info.getValue<boolean>() ? <span className="text-burp-method-put text-xs" title="Modified during intercept">{'\u270E'}</span> : null,
    },
    {
      id: 'length',
      header: 'Length',
      size: 80,
      cell: (info) => (
        <span className="text-burp-text-muted text-xs font-mono">
          {formatBytes(decodeBody(info.row.original.response_body).length)}
        </span>
      ),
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

  const table = useReactTable({
    data: filteredHistory,
    columns,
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

  const buildHeadersObj = (entry: proxy.RequestEntry) =>
    Object.entries(entry.request_headers || {})
      .filter(([k]) => k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length')
      .reduce<Record<string, string>>((acc, [k, vs]) => {
        acc[k] = (vs || []).join(', ')
        return acc
      }, {})

  const getContextItems = (entry: proxy.RequestEntry): ContextMenuItem[] => {
    const url = buildUrl(entry)
    const body = decodeBody(entry.request_body)
    const raw = getEntryRawRequest(entry)
    const headers = buildHeadersObj(entry)
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool

    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(entry.method, url, headers, body),
      sep(),
      ...sendToSection(raw, url, entry.method),
      sep(),
      ...scanSection(url),
      sep(),
      extensionsSubmenu(url, raw),
      openInBrowserItem(url),
      openInDomEditorItem(url),
      sep(),
      convertSelectionSubmenu(),
      sep(),
      engagementToolsSubmenu(url, entry.method, headers, body),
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
        <div className="flex items-center gap-1 bg-burp-bg border border-burp-border rounded px-2 py-1">
          <Search size={12} className="text-burp-text-muted" />
          <input
            placeholder="Search..."
            value={filter.query}
            onChange={(e) => setFilter({ query: e.target.value })}
            className="bg-transparent text-xs text-burp-text outline-none w-36"
          />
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
        <input
          placeholder="Host filter"
          value={filter.host}
          onChange={(e) => setFilter({ host: e.target.value })}
          className="burp-input text-xs py-1 w-36"
        />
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
        <select
          value={mimeFilter}
          onChange={(e) => setMimeFilter(e.target.value)}
          className="burp-input text-xs py-1 w-28"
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
        <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
          <input type="checkbox" checked={inScopeOnly} onChange={(e) => setInScopeOnly(e.target.checked)} className="accent-burp-accent" />
          In-scope only
        </label>
        <input
          value={bodySearch}
          onChange={(e) => setBodySearch(e.target.value)}
          placeholder="Body contains..."
          className="burp-input text-xs py-1 w-32"
        />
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
                <div className="flex-1 min-h-0">
                  <SplitPane direction={detailLayout} defaultSizes={[50, 50]}>
                    <div className="h-full flex flex-col">
                      <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                        {(['pretty', 'raw', 'headers', 'inspector'] as const).map((tab) => (
                          <button
                            key={tab}
                            onClick={() => setActiveReqTab(tab)}
                            className={clsx(
                              'px-3 py-1 text-xs capitalize transition-colors border-b-2',
                              activeReqTab === tab
                                ? 'text-burp-accent border-burp-accent'
                                : 'text-burp-text-muted border-transparent hover:text-burp-text'
                            )}
                          >
                            {tab}
                          </button>
                        ))}
                        <button
                          onClick={() => setReqShowNonprint(!reqShowNonprint)}
                          className={clsx(
                            'px-2 py-1 text-xs',
                            reqShowNonprint && 'text-burp-accent'
                          )}
                          title="Show non-printable"
                        >
                          \n
                        </button>
                      </div>
                      <div className="flex-1 min-h-0" onContextMenu={handleEditorContextMenu}>
{activeReqTab === 'raw' && (
                          <MonacoEditor
                            value={reqShowNonprint ? showNonPrintable(getEntryRawRequest(selectedEntry)) : getEntryRawRequest(selectedEntry)}
                            language={detectRawRequestLanguage(getEntryRawRequest(selectedEntry))}
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeReqTab === 'pretty' && (() => {
                          const raw = getEntryRawRequest(selectedEntry)
                          const lines = raw.split(/\r?\n/)
                          const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '')
                          const headers = lines.slice(0, headerEnd > 0 ? headerEnd : lines.length).join('\n')
                          const body = lines.slice(headerEnd > 0 ? headerEnd + 1 : lines.length).join('\n')
                          let ct = ''
                          for (const h of lines.slice(0, headerEnd > 0 ? headerEnd : lines.length)) {
                            const m = h.replace(/\r$/, '').match(/^content-type:\s*(.+)$/i)
                            if (m) { ct = m[1].trim(); break }
                          }
                          return (
                            <MonacoEditor value={`${headers}\n\n${reqShowNonprint ? showNonPrintable(body) : prettify(body, ct)}`} language={detectBodyLanguage(ct, body)} readOnly height="100%" wordWrap={wordWrap} />
                          )
                        })()}
                        {activeReqTab === 'headers' && (() => {
                          const raw = getEntryRawRequest(selectedEntry)
                          const lines = raw.split('\n')
                          const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '')
                          return <MonacoEditor value={lines.slice(0, headerEnd > 0 ? headerEnd : lines.length).join('\n')} language="http" readOnly height="100%" wordWrap={wordWrap} />
                        })()}
                        {activeReqTab === 'inspector' && (
                          <InspectorView
                            method={selectedEntry.method}
                            url={`${entryScheme(selectedEntry)}://${selectedEntry.host}${selectedEntry.path}`}
                            protocol={protoVersion(selectedEntry)}
                            headers={selectedEntry.request_headers || {}}
                            body={reqShowNonprint ? showNonPrintable(decodeBody(selectedEntry.request_body)) : decodeBody(selectedEntry.request_body)}
                          />
                        )}
                      </div>
                    </div>
                    <div className="h-full flex flex-col">
                      <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                        {(['pretty', 'raw', 'headers', 'render', 'inspector'] as const).map((tab) => (
                          <button
                            key={tab}
                            onClick={() => setActiveRespTab(tab)}
                            className={clsx(
                              'px-3 py-1 text-xs capitalize transition-colors border-b-2',
                              activeRespTab === tab
                                ? 'text-burp-accent border-burp-accent'
                                : 'text-burp-text-muted border-transparent hover:text-burp-text'
                            )}
                          >
                            {tab}
                          </button>
                        ))}
                        <button
                          onClick={() => setRespShowNonprint(!respShowNonprint)}
                          className={clsx(
                            'px-2 py-1 text-xs',
                            respShowNonprint && 'text-burp-accent'
                          )}
                          title="Show non-printable"
                        >
                          \n
                        </button>
                      </div>
                      <div className="flex-1 min-h-0" onContextMenu={handleEditorContextMenu}>
                        {activeRespTab === 'raw' && (
                          <MonacoEditor
                            value={respShowNonprint ? showNonPrintable(decodeBody(selectedEntry.response_body)) : getEntryRawResponse(selectedEntry)}
                            language={detectRawResponseLanguage(getEntryRawResponse(selectedEntry))}
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeRespTab === 'pretty' && (() => {
                          const body = decodeBody(selectedEntry.response_body)
                          const ct = selectedEntry.response_headers?.['Content-Type'] || selectedEntry.response_headers?.['content-type'] || ['']
                          const headerLines = Object.entries(selectedEntry.response_headers || {})
                            .flatMap(([k, vals]) => (vals || []).map((v) => `${k}: ${v}`))
                            .join('\n')
                          return (
                            <MonacoEditor
                              value={`HTTP/1.1 ${selectedEntry.response_status}\n${headerLines}\n\n${prettify(body, ct[0] || '')}`}
                              language={detectBodyLanguage(ct[0] || '', body)}
                              readOnly
                              height="100%"
                              wordWrap={wordWrap}
                            />
                          )
                        })()}
                        {activeRespTab === 'headers' && (
                          <MonacoEditor
                            value={Object.entries(selectedEntry.response_headers || {}).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')}
                            language="http"
                            readOnly
                            height="100%"
                            wordWrap={wordWrap}
                          />
                        )}
                        {activeRespTab === 'render' && (() => {
                          const body = decodeBody(selectedEntry.response_body)
                          const trimmed = body.trimStart().toLowerCase()
                          if (trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html')) {
                            return (
                              <div className="h-full overflow-auto bg-white">
                                <iframe srcDoc={body} sandbox="allow-same-origin" className="w-full h-full border-0" title="Response render" />
                              </div>
                            )
                          }
                          return (
                            <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                              Response is not HTML — render not available.
                            </div>
                          )
                        })()}
                        {activeRespTab === 'pretty' && (() => {
                          const body = decodeBody(selectedEntry.response_body)
                          const ct = selectedEntry.response_headers?.['Content-Type'] || selectedEntry.response_headers?.['content-type'] || ['']
                          const headerLines = Object.entries(selectedEntry.response_headers || {})
                            .flatMap(([k, vals]) => (vals || []).map((v) => `${k}: ${v}`))
                            .join('\n')
                          return (
                            <MonacoEditor
                              value={`HTTP/1.1 ${selectedEntry.response_status}\n${headerLines}\n\n${respShowNonprint ? showNonPrintable(body) : prettify(body, ct[0] || '')}`}
                              language={detectBodyLanguage(ct[0] || '', body)}
                              readOnly
                              height="100%"
                              wordWrap={wordWrap}
                            />
                          )
                        })()}
                        {activeRespTab === 'inspector' && (
                          <InspectorView
                            method=""
                            url=""
                            protocol={`${protoVersion(selectedEntry)} ${selectedEntry.response_status}`}
                            headers={selectedEntry.response_headers || {}}
                            body={respShowNonprint ? showNonPrintable(decodeBody(selectedEntry.response_body)) : decodeBody(selectedEntry.response_body)}
                            isResponse
                          />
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
