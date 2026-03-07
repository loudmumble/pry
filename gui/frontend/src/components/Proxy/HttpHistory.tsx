import { useState, useCallback, useEffect } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
  ColumnDef,
  SortingState,
} from '@tanstack/react-table'
import clsx from 'clsx'
import { Search, Trash2, Send, Copy, ExternalLink, ArrowUpDown } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { SplitPane } from '../Common/SplitPane'
import { proxy } from '../../../wailsjs/go/models'
import { format } from 'date-fns'

function formatBytes(n: number): string {
  if (!n) return '—'
  if (n < 1024) return `${n}B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}KB`
  return `${(n / 1024 / 1024).toFixed(1)}MB`
}

function getEntryRawRequest(entry: proxy.RequestEntry): string {
  const headers = entry.request_headers || {}
  const bodyBytes = entry.request_body || []
  const body = new TextDecoder().decode(new Uint8Array(bodyBytes))
  const firstLine = `${entry.method} ${entry.path} HTTP/1.1`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${firstLine}\r\n${headerLines}\r\n\r\n${body}`
}

function getEntryRawResponse(entry: proxy.RequestEntry): string {
  const headers = entry.response_headers || {}
  const bodyBytes = entry.response_body || []
  const body = new TextDecoder().decode(new Uint8Array(bodyBytes))
  const statusLine = `HTTP/1.1 ${entry.response_status}`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${statusLine}\r\n${headerLines}\r\n\r\n${body}`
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
}

export function HttpHistory() {
  const { history, selectedEntry, setSelectedEntry, filter, setFilter, searchHistory, clearHistory } = useProxyStore()
  const { addTab } = useRepeaterStore()
  const { setTemplate } = useIntruderStore()
  const [sorting, setSorting] = useState<SortingState>([])
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null)
  const [activePane, setActivePane] = useState<'request' | 'response'>('request')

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
      id: 'length',
      header: 'Length',
      size: 80,
      cell: (info) => (
        <span className="text-burp-text-muted text-xs font-mono">
          {formatBytes((info.row.original.response_body || []).length)}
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
    data: history,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  const handleRowRightClick = useCallback((e: React.MouseEvent, entry: proxy.RequestEntry) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, entry })
  }, [])

  const getContextItems = (entry: proxy.RequestEntry): ContextMenuItem[] => [
    {
      label: 'Send to Repeater',
      icon: <Send size={12} />,
      action: () => {
        addTab({
          rawRequest: getEntryRawRequest(entry),
          url: `${entry.protocol === 'HTTPS' ? 'https' : 'http'}://${entry.host}${entry.path}`,
          method: entry.method,
        })
      },
    },
    {
      label: 'Send to Intruder',
      icon: <ExternalLink size={12} />,
      action: () => setTemplate(getEntryRawRequest(entry)),
    },
    { label: '', action: () => {}, divider: true },
    {
      label: 'Copy URL',
      icon: <Copy size={12} />,
      action: () => {
        const url = `${entry.protocol === 'HTTPS' ? 'https' : 'http'}://${entry.host}${entry.path}`
        navigator.clipboard.writeText(url)
      },
    },
    {
      label: 'Copy as curl',
      icon: <Copy size={12} />,
      action: () => {
        const method = entry.method
        const url = `${entry.protocol === 'HTTPS' ? 'https' : 'http'}://${entry.host}${entry.path}`
        const headers = Object.entries(entry.request_headers || {})
          .flatMap(([k, vs]) => (vs || []).map((v: string) => `-H '${k}: ${v}'`))
          .join(' ')
        navigator.clipboard.writeText(`curl -X ${method} ${headers} '${url}'`)
      },
    },
  ]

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
        <button onClick={() => searchHistory()} className="burp-btn text-xs py-1">
          Filter
        </button>
        <button
          onClick={() => clearHistory()}
          className="burp-btn flex items-center gap-1 text-xs py-1 text-burp-method-delete"
        >
          <Trash2 size={12} />
          Clear
        </button>
        <span className="ml-auto text-xs text-burp-text-muted">{(history || []).length} requests</span>
      </div>

      {/* Split: table + detail */}
      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[55, 45]}>
          {/* Table */}
          <div className="h-full overflow-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="sticky top-0 z-10 bg-burp-sidebar">
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((header) => (
                      <th
                        key={header.id}
                        className="text-left px-2 py-1.5 text-burp-text-muted font-medium border-b border-burp-border whitespace-nowrap cursor-pointer hover:text-burp-text select-none"
                        style={{ width: header.getSize() }}
                        onClick={header.column.getToggleSortingHandler()}
                      >
                        <div className="flex items-center gap-1">
                          {flexRender(header.column.columnDef.header, header.getContext())}
                          {header.column.getCanSort() && (
                            <ArrowUpDown size={10} className="opacity-40" />
                          )}
                        </div>
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody>
                {table.getRowModel().rows.map((row) => (
                  <tr
                    key={row.id}
                    className={clsx(
                      'border-b border-burp-border/30 cursor-pointer transition-colors',
                      getRowClass(row.original.response_status),
                      selectedEntry?.id === row.original.id
                        ? 'bg-burp-selected border-l-2 border-l-burp-accent'
                        : 'hover:bg-burp-selected/60'
                    )}
                    onClick={() => setSelectedEntry(row.original)}
                    onContextMenu={(e) => handleRowRightClick(e, row.original)}
                  >
                    {row.getVisibleCells().map((cell) => (
                      <td key={cell.id} className="px-2 py-1 truncate max-w-0">
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                ))}
                {table.getRowModel().rows.length === 0 && (
                  <tr>
                    <td colSpan={columns.length} className="text-center py-8 text-burp-text-muted text-xs">
                      No requests captured yet. Start the proxy and browse some pages.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Detail pane */}
          <div className="h-full flex flex-col">
            {selectedEntry ? (
              <>
                {/* Pane tabs */}
                <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                  {(['request', 'response'] as const).map((pane) => (
                    <button
                      key={pane}
                      onClick={() => setActivePane(pane)}
                      className={clsx(
                        'px-4 py-1.5 text-xs capitalize transition-colors border-b-2',
                        activePane === pane
                          ? 'text-burp-accent border-burp-accent'
                          : 'text-burp-text-muted border-transparent hover:text-burp-text'
                      )}
                    >
                      {pane}
                    </button>
                  ))}
                  <div className="flex-1" />
                  {activePane === 'response' && (
                    <div className="flex items-center gap-1 pr-2">
                      <button
                        onClick={() => addTab({
                          rawRequest: getEntryRawRequest(selectedEntry),
                          url: `${selectedEntry.protocol === 'HTTPS' ? 'https' : 'http'}://${selectedEntry.host}${selectedEntry.path}`,
                          method: selectedEntry.method,
                        })}
                        className="burp-btn text-xs py-0.5 flex items-center gap-1"
                      >
                        <Send size={10} /> Repeater
                      </button>
                      <button
                        onClick={() => setTemplate(getEntryRawRequest(selectedEntry))}
                        className="burp-btn text-xs py-0.5 flex items-center gap-1"
                      >
                        <ExternalLink size={10} /> Intruder
                      </button>
                    </div>
                  )}
                </div>
                <div className="flex-1 min-h-0">
                  <MonacoEditor
                    value={
                      activePane === 'request'
                        ? getEntryRawRequest(selectedEntry)
                        : getEntryRawResponse(selectedEntry)
                    }
                    readOnly
                    height="100%"
                  />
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
