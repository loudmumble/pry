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
import { HttpMessageViewer } from '../Common/HttpMessageViewer'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { parseRawRequest, extractUrlFromRaw } from '../../utils/copyAs'
import { requestMenu } from '../../utils/contextMenuItems'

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
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; result: IntruderResult; editor?: boolean } | null>(null)
  const [showFilters, setShowFilters] = useState(false)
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

  const handleRowContextMenu = async (e: React.MouseEvent, result: IntruderResult) => {
    e.preventDefault()
    const x = e.clientX
    const y = e.clientY
    // Rows carry metadata only; select the row and load its full request/response
    // before opening the menu so Send-to and Copy-as actions receive the full payload.
    let hydrated = result
    if (selectedResult?.id !== result.id || !selectedResult?.request) {
      setSelectedResult(result)
      if (attackId) {
        await fetchResultDetail(attackId, result.id)
        const latest = useIntruderStore.getState().selectedResult
        if (latest && latest.id === result.id) hydrated = latest
      }
    } else {
      hydrated = selectedResult
    }
    setContextMenu({ x, y, result: hydrated })
  }

  const handleEditorContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedResult) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, result: selectedResult, editor: true })
  }, [selectedResult])

  const getResultContextItems = (result: IntruderResult, inEditor = false): ContextMenuItem[] => {
    const rawReq = result.request || ''
    const parsed = rawReq ? parseRawRequest(rawReq, undefined, scheme) : null
    const url = rawReq ? extractUrlFromRaw(rawReq, scheme) : ''
    return requestMenu({
      rawRequest: rawReq,
      url,
      method: parsed?.method || 'GET',
      headers: parsed ? Object.fromEntries(Object.entries(parsed.headers || {}).filter(([k]) => k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length')) as Record<string, string[]> : undefined,
      body: parsed?.body,
      rawResponse: result.response || undefined,
      inEditor,
    })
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

  // total < 0: the backend could not count the requests in advance
  // (generator streaming, recursive grep) — show progress without a bar.
  const progressPercent = total > 0 ? Math.min(100, Math.round((progress / total) * 100)) : 0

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
                className={`h-full bg-burp-accent transition-all ${total < 0 ? 'animate-pulse' : ''}`}
                style={{ width: total < 0 ? '100%' : `${progressPercent}%` }}
              />
            </div>
            <span className="text-xs text-burp-text-muted">{progress}/{total < 0 ? '?' : total}</span>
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
                    <HttpMessageViewer
                      kind="request"
                      rawMessage={selectedResult.request || ''}
                      onContextMenu={handleEditorContextMenu}
                      readOnly
                    />
                  </div>

                  {/* Response Panel */}
                  <div className="flex-1 flex flex-col overflow-hidden">
                    <HttpMessageViewer
                      kind="response"
                      rawMessage={selectedResult.response || ''}
                      onContextMenu={handleEditorContextMenu}
                      readOnly
                    />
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
          items={getResultContextItems(selectedResult?.id === contextMenu.result.id ? selectedResult : contextMenu.result, !!contextMenu.editor)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
