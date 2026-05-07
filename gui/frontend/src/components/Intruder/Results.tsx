import { useState, useMemo, useRef } from 'react'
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
import { Square, ArrowUpDown, Filter, X } from 'lucide-react'
import { useIntruderStore, IntruderResult } from '../../store/intruderStore'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { MonacoEditor } from '../Common/MonacoEditor'
import { InspectorView } from '../Common/InspectorView'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { detectBodyLanguage, detectRawRequestLanguage, detectRawResponseLanguage, extractContentType } from '../../utils/detectLanguage'
import { parseRawRequest, extractUrlFromRaw } from '../../utils/copyAs'
import { prettify, showNonPrintable, toHex } from '../../utils/decodeBody'
import {
  clipboardSection, sep, copyAsSubmenu, sendToSection, scanSection,
  openInBrowserItem, openInDomEditorItem, extensionsSubmenu, convertSelectionSubmenu,
} from '../../utils/contextMenuItems'

const INTRUDER_ROW_HEIGHT = 28

function IntruderTableVirtualized({
  table, isRunning, selectedResult, onSelectResult, onRowContextMenu,
}: {
  table: ReturnType<typeof useReactTable<IntruderResult>>
  isRunning: boolean
  selectedResult: IntruderResult | null
  onSelectResult: (r: IntruderResult) => void
  onRowContextMenu: (e: React.MouseEvent, r: IntruderResult) => void
}) {
  const parentRef = useRef<HTMLDivElement>(null)
  const { rows } = table.getRowModel()

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => INTRUDER_ROW_HEIGHT,
    overscan: 20,
  })

  const headerGroups = table.getHeaderGroups()

  return (
    <div ref={parentRef} className="h-full overflow-auto">
      {/* Header */}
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
              {header.column.getCanSort() && <ArrowUpDown size={10} className="opacity-40" />}
            </div>
          </div>
        ))}
      </div>
      {/* Body */}
      <div style={{ height: `${virtualizer.getTotalSize()}px`, position: 'relative' }} role="rowgroup">
        {rows.length === 0 && !isRunning ? (
          <div className="text-center py-8 text-burp-text-muted text-xs">
            Start an attack to see results here
          </div>
        ) : (
          virtualizer.getVirtualItems().map((virtualRow) => {
            const row = rows[virtualRow.index]
            return (
              <div
                key={row.id}
                data-index={virtualRow.index}
                ref={virtualizer.measureElement}
                role="row"
                className={clsx(
                  'flex border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60 text-xs',
                  selectedResult?.index === row.original.index && 'bg-burp-selected border-l-2 border-l-burp-accent'
                )}
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  width: '100%',
                  transform: `translateY(${virtualRow.start}px)`,
                }}
                onClick={() => onSelectResult(row.original)}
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

export function Results() {
  const { results, isRunning, stopAttack, progress, total, selectedResult, setSelectedResult, attackId, scheme } =
    useIntruderStore()
  const [sorting, setSorting] = useState<SortingState>([])
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; result: IntruderResult } | null>(null)
  const [showFilters, setShowFilters] = useState(false)
  const [activeReqTab, setActiveReqTab] = useState<'pretty' | 'raw' | 'hex' | 'inspector'>('raw')
  const [activeRespTab, setActiveRespTab] = useState<'pretty' | 'raw' | 'hex' | 'inspector'>('raw')
  const [respShowNonprint, setRespShowNonprint] = useState(false)
  const [filterPayload, setFilterPayload] = useState('')
  const [filterMinStatus, setFilterMinStatus] = useState('')
  const [filterMaxStatus, setFilterMaxStatus] = useState('')
  const [filterMinLength, setFilterMinLength] = useState('')
  const [filterMaxLength, setFilterMaxLength] = useState('')
  const [filterGrepOnly, setFilterGrepOnly] = useState(false)
  const [filterErrorOnly, setFilterErrorOnly] = useState(false)

  const filteredResults = useMemo(() => {
    return results.filter(r => {
      if (filterPayload && !r.payload.toLowerCase().includes(filterPayload.toLowerCase())) return false
      if (filterMinStatus && r.status < Number(filterMinStatus)) return false
      if (filterMaxStatus && r.status > Number(filterMaxStatus)) return false
      if (filterMinLength && r.length < Number(filterMinLength)) return false
      if (filterMaxLength && r.length > Number(filterMaxLength)) return false
      if (filterGrepOnly && (!r.grep_matches || !Object.values(r.grep_matches).some(v => v))) return false
      if (filterErrorOnly && !r.error) return false
      return true
    })
  }, [results, filterPayload, filterMinStatus, filterMaxStatus, filterMinLength, filterMaxLength, filterGrepOnly, filterErrorOnly])

  const handleRowContextMenu = (e: React.MouseEvent, result: IntruderResult) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, result })
  }

  const getResultContextItems = (result: IntruderResult): ContextMenuItem[] => {
    const parsed = result.request ? parseRawRequest(result.request, undefined, scheme) : null
    const url = result.request ? extractUrlFromRaw(result.request, scheme) : ''
    const method = parsed?.method || 'GET'
    const rawReq = result.request || ''

    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(method, url),
      sep(),
      ...sendToSection(rawReq, url, method),
      sep(),
      ...scanSection(url),
      extensionsSubmenu(url, rawReq),
      openInBrowserItem(url),
      openInDomEditorItem(url),
      sep(),
      convertSelectionSubmenu(),
    ]
  }

  const grepKeys = useMemo(() => {
    const keys = new Set<string>()
    for (const r of results) {
      if (r.grep_matches) Object.keys(r.grep_matches).forEach(k => keys.add(k))
    }
    return Array.from(keys)
  }, [results])

  const extractKeys = useMemo(() => {
    const keys = new Set<string>()
    for (const r of results) {
      if (r.extracts) Object.keys(r.extracts).forEach(k => keys.add(k))
    }
    return Array.from(keys)
  }, [results])

  const columns: ColumnDef<IntruderResult>[] = [
    {
      accessorKey: 'index',
      header: '#',
      size: 50,
      cell: (info) => <span className="text-burp-text-muted font-mono text-xs">{info.getValue<number>()}</span>,
    },
    {
      accessorKey: 'payload',
      header: 'Payload',
      size: 200,
      cell: (info) => (
        <span className="font-mono text-xs text-burp-text truncate">{info.getValue<string>()}</span>
      ),
    },
    {
      accessorKey: 'status',
      header: 'Status',
      size: 80,
      cell: (info) => <StatusBadge status={info.getValue<number>()} />,
    },
    {
      accessorKey: 'error',
      header: 'Error',
      size: 120,
      cell: (info) => (
        <span className={clsx('text-xs', info.getValue<string>() ? 'text-burp-method-delete' : 'text-burp-text-muted')}>
          {info.getValue<string>() || '—'}
        </span>
      ),
    },
    {
      accessorKey: 'length',
      header: 'Length',
      size: 80,
      cell: (info) => <span className="font-mono text-xs text-burp-text-muted">{info.getValue<number>()}</span>,
    },
    {
      accessorKey: 'duration_ms',
      header: 'Duration',
      size: 80,
      cell: (info) => (
        <span className="font-mono text-xs text-burp-text-muted">{info.getValue<number>()}ms</span>
      ),
    },
    ...grepKeys.map((key): ColumnDef<IntruderResult> => ({
      id: `grep_${key}`,
      header: `✓ ${key}`,
      size: 80,
      cell: (info) => {
        const matched = info.row.original.grep_matches?.[key]
        return (
          <span className={clsx('text-xs font-bold', matched ? 'text-burp-status-2xx' : 'text-burp-text-muted')}>
            {matched ? '✓' : '—'}
          </span>
        )
      },
    })),
    ...extractKeys.map((key): ColumnDef<IntruderResult> => ({
      id: `ext_${key}`,
      header: `⟨${key}⟩`,
      size: 120,
      cell: (info) => {
        const val = info.row.original.extracts?.[key]
        return <span className="font-mono text-xs text-burp-accent truncate">{val || '—'}</span>
      },
    })),
    {
      id: 'payload_reflected',
      header: '⟲',
      size: 35,
      cell: (info) => {
        const payload = info.row.original.payload
        const resp = info.row.original.response || ''
        const reflected = resp.toLowerCase().includes(payload.toLowerCase())
        return reflected ? <span className="text-burp-method-delete text-xs font-bold" title="Payload reflected in response">⟲</span> : null
      },
    },
  ]

  const table = useReactTable({
    data: filteredResults,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  const progressPercent = total > 0 ? Math.round((progress / total) * 100) : 0

  return (
    <div className="flex flex-col h-full">
      {/* Attack status bar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        {isRunning ? (
          <>
            <div className="w-2 h-2 rounded-full bg-burp-accent animate-pulse" />
            <span className="text-xs text-burp-text">Attack running...</span>
            {attackId && (
              <span className="text-xs text-burp-text-muted font-mono">ID: {attackId}</span>
            )}
            <div className="flex-1 bg-burp-bg border border-burp-border rounded-full h-2 overflow-hidden">
              <div
                className="h-full bg-burp-accent transition-all"
                style={{ width: `${progressPercent}%` }}
              />
            </div>
            <span className="text-xs text-burp-text-muted">{progress}/{total}</span>
            <button
              onClick={() => stopAttack()}
              className="burp-btn flex items-center gap-1.5 text-xs py-1 text-burp-method-delete border-burp-method-delete/30"
            >
              <Square size={12} />
              Stop
            </button>
          </>
        ) : (
          <>
            {results.length > 0 ? (
              <>
                <span className="text-xs text-burp-status-2xx">Attack complete</span>
                <span className="text-xs text-burp-text-muted">{results.length} results</span>
              </>
            ) : (
              <span className="text-xs text-burp-text-muted">No attack running. Configure positions and payloads, then click Start Attack.</span>
            )}
          </>
        )}
      </div>

      {/* Filter toggle bar */}
      <div className="flex items-center gap-2 px-3 py-1 bg-burp-sidebar border-b border-burp-border shrink-0">
        <button onClick={() => setShowFilters(!showFilters)} className={clsx('flex items-center gap-1 text-xs py-0.5 px-2 rounded', showFilters ? 'bg-burp-accent text-white' : 'text-burp-text-muted hover:text-burp-text')}>
          <Filter size={11} /> Filters
        </button>
        {(filterPayload || filterMinStatus || filterMaxStatus || filterMinLength || filterMaxLength || filterGrepOnly || filterErrorOnly) && (
          <button onClick={() => { setFilterPayload(''); setFilterMinStatus(''); setFilterMaxStatus(''); setFilterMinLength(''); setFilterMaxLength(''); setFilterGrepOnly(false); setFilterErrorOnly(false) }} className="text-[10px] text-red-400 hover:text-red-300">
            <X size={10} className="inline" /> Clear filters
          </button>
        )}
        <span className="ml-auto text-[10px] text-burp-text-muted">{filteredResults.length} / {results.length} results</span>
      </div>
      {showFilters && (
        <div className="flex items-center gap-2 px-3 py-1.5 bg-burp-bg border-b border-burp-border flex-wrap shrink-0">
          <input value={filterPayload} onChange={e => setFilterPayload(e.target.value)} placeholder="Payload contains..." className="burp-input text-xs py-1 w-36" />
          <span className="text-[10px] text-burp-text-muted">Status:</span>
          <input type="number" value={filterMinStatus} onChange={e => setFilterMinStatus(e.target.value)} placeholder="Min" className="burp-input text-xs py-1 w-16" />
          <span className="text-[10px] text-burp-text-muted">–</span>
          <input type="number" value={filterMaxStatus} onChange={e => setFilterMaxStatus(e.target.value)} placeholder="Max" className="burp-input text-xs py-1 w-16" />
          <span className="text-[10px] text-burp-text-muted">Length:</span>
          <input type="number" value={filterMinLength} onChange={e => setFilterMinLength(e.target.value)} placeholder="Min" className="burp-input text-xs py-1 w-16" />
          <span className="text-[10px] text-burp-text-muted">–</span>
          <input type="number" value={filterMaxLength} onChange={e => setFilterMaxLength(e.target.value)} placeholder="Max" className="burp-input text-xs py-1 w-16" />
          <label className="flex items-center gap-1 text-xs text-burp-text">
            <input type="checkbox" checked={filterGrepOnly} onChange={e => setFilterGrepOnly(e.target.checked)} className="accent-burp-accent" />
            Grep match
          </label>
          <label className="flex items-center gap-1 text-xs text-burp-text">
            <input type="checkbox" checked={filterErrorOnly} onChange={e => setFilterErrorOnly(e.target.checked)} className="accent-burp-accent" />
            Errors
          </label>
        </div>
      )}

      {/* Results split pane */}
      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[60, 40]}>
          {/* Table (virtualized) */}
          <IntruderTableVirtualized
            table={table}
            isRunning={isRunning}
            selectedResult={selectedResult}
            onSelectResult={setSelectedResult}
            onRowContextMenu={handleRowContextMenu}
          />

          {/* Detail pane with Raw / Inspector tabs */}
          <div className="h-full flex flex-col">
            {selectedResult ? (
              <>
                <div className="flex-1 flex min-h-0 bg-burp-bg">
                  {/* Request Panel */}
                  <div className="flex-1 flex flex-col border-r border-burp-border">
                    <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                      {(['pretty', 'raw', 'hex', 'inspector'] as const).map((tab) => (
                        <button
                          key={tab}
                          onClick={() => setActiveReqTab(tab)}
                          className={clsx(
                            'px-3 py-1 text-[10px] capitalize transition-colors border-b-2',
                            activeReqTab === tab
                              ? 'text-burp-accent border-burp-accent'
                              : 'text-burp-text-muted border-transparent hover:text-burp-text'
                          )}
                        >
                          {tab}
                        </button>
                      ))}
                      <div className="flex-1" />
                      <div className="px-2 py-1 text-[10px] text-burp-text-muted uppercase font-semibold">Request</div>
                    </div>
                    <div className="flex-1 min-h-0">
                      {activeReqTab === 'raw' && (
                        <MonacoEditor
                          value={respShowNonprint ? showNonPrintable(selectedResult.request || '') : (selectedResult.request || '')}
                          language={detectRawRequestLanguage(selectedResult.request || '')}
                          readOnly
                          height="100%"
                        />
                      )}
                      {activeReqTab === 'pretty' && (
                        <MonacoEditor
                          value={prettify(selectedResult.request || '', 'application/http')}
                          language="http"
                          readOnly
                          height="100%"
                        />
                      )}
                      {activeReqTab === 'hex' && (
                        <MonacoEditor
                          value={toHex(selectedResult.request || '')}
                          language="text"
                          readOnly
                          height="100%"
                        />
                      )}
                      {activeReqTab === 'inspector' && (
                        <div className="p-2 h-full overflow-auto bg-burp-panel">
                          {(() => {
                            const raw = selectedResult.request || ''
                            const lines = raw.split(/\r?\n/)
                            const firstLine = lines[0] || ''
                            const parts = firstLine.split(/\s+/)
                            const method = parts[0] || 'GET'
                            const path = parts[1] || '/'
                            const proto = parts[2] || 'HTTP/1.1'
                            const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '')
                            const hdrs: Record<string, string[]> = {}
                            for (const hl of lines.slice(1, headerEnd > 0 ? headerEnd : lines.length)) {
                              const ci = hl.indexOf(':')
                              if (ci > 0) {
                                const k = hl.slice(0, ci).trim()
                                const v = hl.slice(ci + 1).trim()
                                if (!hdrs[k]) hdrs[k] = []
                                hdrs[k].push(v)
                              }
                            }
                            const host = hdrs['Host']?.[0] || ''
                            const reqUrl = host ? `${scheme}://${host}${path}` : path
                            const bodyStart = headerEnd > 0 ? headerEnd + 1 : lines.length
                            const body = lines.slice(bodyStart).join('\n')
                            return <InspectorView method={method} url={reqUrl} protocol={proto} headers={hdrs} body={body} />
                          })()}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Response Panel */}
                  <div className="flex-1 flex flex-col">
                    <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                      {(['pretty', 'raw', 'hex', 'inspector'] as const).map((tab) => (
                        <button
                          key={tab}
                          onClick={() => setActiveRespTab(tab)}
                          className={clsx(
                            'px-3 py-1 text-[10px] capitalize transition-colors border-b-2',
                            activeRespTab === tab
                              ? 'text-burp-accent border-burp-accent'
                              : 'text-burp-text-muted border-transparent hover:text-burp-text'
                          )}
                        >
                          {tab}
                        </button>
                      ))}
                      <div className="flex-1" />
                      <div className="px-2 py-1 text-[10px] text-burp-text-muted uppercase font-semibold">Response</div>
                      <button
                        onClick={() => setRespShowNonprint(!respShowNonprint)}
                        className={clsx('px-2 py-1 text-[10px] transition-colors', respShowNonprint ? 'text-burp-accent' : 'text-burp-text-muted')}
                        title="Show non-printable"
                      >
                        \n
                      </button>
                    </div>
                    <div className="flex-1 min-h-0">
                      {activeRespTab === 'raw' && (
                        <MonacoEditor
                          value={respShowNonprint ? showNonPrintable(selectedResult.response || '') : (selectedResult.response || '')}
                          language={detectRawResponseLanguage(selectedResult.response || '')}
                          readOnly
                          height="100%"
                        />
                      )}
                      {activeRespTab === 'pretty' && (() => {
                        const raw = selectedResult.response || ''
                        const ct = extractContentType(raw)
                        return (
                          <MonacoEditor
                            value={prettify(raw, 'application/http')}
                            language="http"
                            readOnly
                            height="100%"
                          />
                        )
                      })()}
                      {activeRespTab === 'hex' && (
                        <MonacoEditor
                          value={toHex(selectedResult.response || '')}
                          language="text"
                          readOnly
                          height="100%"
                        />
                      )}
                      {activeRespTab === 'inspector' && (
                        <div className="p-2 h-full overflow-auto bg-burp-panel">
                          {(() => {
                            const raw = selectedResult.response || ''
                            const lines = raw.split(/\r?\n/)
                            const statusLine = lines[0] || ''
                            const parts = statusLine.split(/\s+/)
                            const proto = parts[0] || 'HTTP/1.1'
                            const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '')
                            const hdrs: Record<string, string[]> = {}
                            for (const hl of lines.slice(1, headerEnd > 0 ? headerEnd : lines.length)) {
                              const ci = hl.indexOf(':')
                              if (ci > 0) {
                                const k = hl.slice(0, ci).trim()
                                const v = hl.slice(ci + 1).trim()
                                if (!hdrs[k]) hdrs[k] = []
                                hdrs[k].push(v)
                              }
                            }
                            const bodyStart = headerEnd > 0 ? headerEnd + 1 : lines.length
                            const body = lines.slice(bodyStart).join('\n')
                            return <InspectorView method="" url={statusLine} protocol={proto} headers={hdrs} body={body} isResponse />
                          })()}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </>
            ) : (
              <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                Select a result to view request/response
              </div>
            )}
          </div>
        </SplitPane>
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getResultContextItems(contextMenu.result)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
