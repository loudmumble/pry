import { useState, useMemo, useRef, useCallback } from 'react'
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
import { parseRawRequest, parseRawResponse, extractUrlFromRaw, getHeaderLines } from '../../utils/copyAs'
import { prettifyHttpMessage, showNonPrintable, toHex } from '../../utils/decodeBody'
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
                  selectedResult?.id === row.original.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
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
  const { results, isRunning, stopAttack, progress, total, selectedResult, setSelectedResult, fetchResultDetail, attackId, scheme } =
    useIntruderStore()
  const [sorting, setSorting] = useState<SortingState>([])
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; result: IntruderResult } | null>(null)
  const [showFilters, setShowFilters] = useState(false)
  const [activeReqTab, setActiveReqTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'inspector'>('raw')
  const [activeRespTab, setActiveRespTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'render' | 'inspector'>('raw')
  const [respShowNonprint, setRespShowNonprint] = useState(false)
  const [filterPayload, setFilterPayload] = useState('')
  const [filterMinStatus, setFilterMinStatus] = useState('')
  const [filterMaxStatus, setFilterMaxStatus] = useState('')
  const [filterMinLength, setFilterMinLength] = useState('')
  const [filterMaxLength, setFilterMaxLength] = useState('')
  const [filterGrepOnly, setFilterGrepOnly] = useState(false)
  const [filterErrorOnly, setFilterErrorOnly] = useState(false)
  const [notPayload, setNotPayload] = useState(false)
  const [notStatus, setNotStatus] = useState(false)
  const [notLength, setNotLength] = useState(false)
  const [filterResponseBody, setFilterResponseBody] = useState('')
  const [notResponseBody, setNotResponseBody] = useState(false)
  const [filterPayloadRegex, setFilterPayloadRegex] = useState(false)
  const [showMismatchesOnly, setShowMismatchesOnly] = useState(false)

  const filteredResults = useMemo(() => {
    return results.filter(r => {
      if (filterPayload) {
        let matches: boolean
        if (filterPayloadRegex) {
          try { matches = new RegExp(filterPayload, 'i').test(r.payload) } catch { matches = r.payload.toLowerCase().includes(filterPayload.toLowerCase()) }
        } else {
          matches = r.payload.toLowerCase().includes(filterPayload.toLowerCase())
        }
        if (notPayload ? matches : !matches) return false
      }
      if (filterMinStatus || filterMaxStatus) {
        const inRange = (!filterMinStatus || r.status >= Number(filterMinStatus)) && (!filterMaxStatus || r.status <= Number(filterMaxStatus))
        if (notStatus ? inRange : !inRange) return false
      }
      if (filterMinLength || filterMaxLength) {
        const inRange = (!filterMinLength || r.length >= Number(filterMinLength)) && (!filterMaxLength || r.length <= Number(filterMaxLength))
        if (notLength ? inRange : !inRange) return false
      }
      if (filterResponseBody) {
        const resp = (r.response || '').toLowerCase()
        const matches = resp.includes(filterResponseBody.toLowerCase())
        if (notResponseBody ? matches : !matches) return false
      }
      if (filterGrepOnly && (!r.grep_matches || !Object.values(r.grep_matches).some(v => v))) return false
      if (filterErrorOnly && !r.error) return false
      if (showMismatchesOnly && r.grep_matches) {
        const vals = Object.values(r.grep_matches)
        if (vals.length > 0 && vals.every(v => v)) return false
      }
      return true
    })
  }, [results, filterPayload, filterMinStatus, filterMaxStatus, filterMinLength, filterMaxLength, filterGrepOnly, filterErrorOnly, notPayload, notStatus, notLength, filterResponseBody, notResponseBody, filterPayloadRegex, showMismatchesOnly])

  const handleRowContextMenu = (e: React.MouseEvent, result: IntruderResult) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, result })
  }

  const handleEditorContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedResult) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, result: selectedResult })
  }, [selectedResult])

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
      accessorKey: 'id',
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
        {(filterPayload || filterMinStatus || filterMaxStatus || filterMinLength || filterMaxLength || filterGrepOnly || filterErrorOnly || notPayload || notStatus || notLength || filterResponseBody || notResponseBody || filterPayloadRegex || showMismatchesOnly) && (
          <button onClick={() => { setFilterPayload(''); setFilterMinStatus(''); setFilterMaxStatus(''); setFilterMinLength(''); setFilterMaxLength(''); setFilterGrepOnly(false); setFilterErrorOnly(false); setNotPayload(false); setNotStatus(false); setNotLength(false); setFilterResponseBody(''); setNotResponseBody(false); setFilterPayloadRegex(false); setShowMismatchesOnly(false) }} className="text-[10px] text-red-400 hover:text-red-300">
            <X size={10} className="inline" /> Clear filters
          </button>
        )}
        <span className="ml-auto text-[10px] text-burp-text-muted">{filteredResults.length} / {results.length} results</span>
      </div>
      {showFilters && (
        <div className="flex items-center gap-2 px-3 py-1.5 bg-burp-bg border-b border-burp-border flex-wrap shrink-0">
          <div className="flex items-center gap-1">
            <input value={filterPayload} onChange={e => setFilterPayload(e.target.value)} placeholder="Payload contains..." className="burp-input text-xs py-1 w-36" />
            <button onClick={() => setNotPayload(!notPayload)} className={clsx('text-[9px] font-bold px-1 rounded', notPayload ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')} title="NOT — exclude payload matches">NOT</button>
            <button onClick={() => setFilterPayloadRegex(!filterPayloadRegex)} className={clsx('text-[9px] font-mono px-1 rounded', filterPayloadRegex ? 'bg-burp-accent/30 text-burp-accent' : 'text-burp-text-muted hover:text-burp-text')} title="Regex mode">.*</button>
          </div>
          <span className="text-[10px] text-burp-text-muted">Status:</span>
          <div className="flex items-center gap-1">
            <input type="number" value={filterMinStatus} onChange={e => setFilterMinStatus(e.target.value)} placeholder="Min" className="burp-input text-xs py-1 w-16" />
            <span className="text-[10px] text-burp-text-muted">–</span>
            <input type="number" value={filterMaxStatus} onChange={e => setFilterMaxStatus(e.target.value)} placeholder="Max" className="burp-input text-xs py-1 w-16" />
            <button onClick={() => setNotStatus(!notStatus)} className={clsx('text-[9px] font-bold px-1 rounded', notStatus ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')} title="NOT — exclude status range">NOT</button>
          </div>
          <span className="text-[10px] text-burp-text-muted">Length:</span>
          <div className="flex items-center gap-1">
            <input type="number" value={filterMinLength} onChange={e => setFilterMinLength(e.target.value)} placeholder="Min" className="burp-input text-xs py-1 w-16" />
            <span className="text-[10px] text-burp-text-muted">–</span>
            <input type="number" value={filterMaxLength} onChange={e => setFilterMaxLength(e.target.value)} placeholder="Max" className="burp-input text-xs py-1 w-16" />
            <button onClick={() => setNotLength(!notLength)} className={clsx('text-[9px] font-bold px-1 rounded', notLength ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')} title="NOT — exclude length range">NOT</button>
          </div>
          <div className="flex items-center gap-1">
            <input value={filterResponseBody} onChange={e => setFilterResponseBody(e.target.value)} placeholder="Response body..." className="burp-input text-xs py-1 w-32" />
            <button onClick={() => setNotResponseBody(!notResponseBody)} className={clsx('text-[9px] font-bold px-1 rounded', notResponseBody ? 'bg-red-500/30 text-red-300' : 'text-burp-text-muted hover:text-burp-text')} title="NOT — exclude body matches">NOT</button>
          </div>
          <label className="flex items-center gap-1 text-xs text-burp-text">
            <input type="checkbox" checked={filterGrepOnly} onChange={e => setFilterGrepOnly(e.target.checked)} className="accent-burp-accent" />
            Grep match
          </label>
          <label className="flex items-center gap-1 text-xs text-burp-text">
            <input type="checkbox" checked={filterErrorOnly} onChange={e => setFilterErrorOnly(e.target.checked)} className="accent-burp-accent" />
            Errors
          </label>
          <label className="flex items-center gap-1 text-xs text-burp-text">
            <input type="checkbox" checked={showMismatchesOnly} onChange={e => setShowMismatchesOnly(e.target.checked)} className="accent-burp-accent" />
            Mismatches
          </label>
        </div>
      )}

      {/* Results split pane */}
      <div className="flex-1 min-h-0 flex flex-col">
        <SplitPane vertical defaultSizes={[60, 40]}>
          {/* Table (virtualized) */}
          <IntruderTableVirtualized
            table={table}
            isRunning={isRunning}
            selectedResult={selectedResult}
            onSelectResult={(r) => {
              setSelectedResult(r)
              if (attackId) void fetchResultDetail(attackId, r.id)
            }}
            onRowContextMenu={handleRowContextMenu}
          />

          {/* Detail pane with Raw / Inspector tabs */}
          <div className="flex-1 flex flex-col min-h-0">
            {selectedResult ? (
              selectedResult.request === undefined ? (
                <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                  <div className="flex flex-col items-center gap-2">
                    <div className="w-6 h-6 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                    Loading request details...
                  </div>
                </div>
              ) : (
              <>
                <div className="flex-1 flex min-h-0 bg-burp-bg overflow-hidden">
                  {/* Request Panel */}
                  <div className="flex-1 flex flex-col border-r border-burp-border overflow-hidden">
                    <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                      {(['pretty', 'raw', 'headers', 'hex', 'inspector'] as const).map((tab) => (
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
                    <div className="flex-1 min-h-0 relative" onContextMenu={handleEditorContextMenu}>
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
                          value={prettifyHttpMessage(selectedResult.request || '', { showNonPrintable: respShowNonprint }).value}
                          language="http"
                          readOnly
                          height="100%"
                        />
                      )}
                      {activeReqTab === 'headers' && (
                        <MonacoEditor
                          value={getHeaderLines(selectedResult.request || '')}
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
                        <div className="h-full overflow-auto bg-burp-panel">
                          {(() => {
                            const parsed = parseRawRequest(selectedResult.request || '', '', scheme)
                            return <InspectorView
                              method={parsed.method}
                              url={parsed.url}
                              protocol="HTTP/1.1"
                              headers={parsed.headers || {}}
                              body={parsed.body || ''}
                            />
                          })()}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Response Panel */}
                  <div className="flex-1 flex flex-col overflow-hidden">
                    <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                      {(['pretty', 'raw', 'headers', 'hex', 'render', 'inspector'] as const).map((tab) => (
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
                        ¶
                      </button>
                    </div>
                    <div className="flex-1 min-h-0 relative" onContextMenu={handleEditorContextMenu}>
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
                        return (
                          <MonacoEditor
                            value={prettifyHttpMessage(raw, { showNonPrintable: respShowNonprint }).value}
                            language="http"
                            readOnly
                            height="100%"
                          />
                        )
                      })()}
                      {activeRespTab === 'headers' && (() => {
                        const raw = selectedResult.response || ''
                        const headersOnly = getHeaderLines(raw).split('\n').slice(1).join('\n')
                        return (
                          <MonacoEditor
                            value={headersOnly}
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
                        <div className="h-full overflow-auto bg-burp-panel">
                          {(() => {
                            const res = parseRawResponse(selectedResult.response || '')
                            return <InspectorView 
                              method="" 
                              url="" 
                              protocol={res.statusLine || "HTTP/1.1"} 
                              headers={res.headers} 
                              body={res.body} 
                              isResponse 
                              statusCode={selectedResult.status}
                            />
                          })()}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </>
              )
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
