import { useState } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
  ColumnDef,
  SortingState,
} from '@tanstack/react-table'
import clsx from 'clsx'
import { Square, ArrowUpDown } from 'lucide-react'
import { useIntruderStore, IntruderResult } from '../../store/intruderStore'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'

export function Results() {
  const { results, isRunning, stopAttack, progress, total, selectedResult, setSelectedResult, attackId } =
    useIntruderStore()
  const [sorting, setSorting] = useState<SortingState>([])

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
  ]

  const table = useReactTable({
    data: results,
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

      {/* Results split pane */}
      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[60, 40]}>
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
                          {header.column.getCanSort() && <ArrowUpDown size={10} className="opacity-40" />}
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
                      'border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60',
                      selectedResult?.index === row.original.index && 'bg-burp-selected border-l-2 border-l-burp-accent'
                    )}
                    onClick={() => setSelectedResult(row.original)}
                  >
                    {row.getVisibleCells().map((cell) => (
                      <td key={cell.id} className="px-2 py-1 truncate max-w-0">
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                ))}
                {results.length === 0 && !isRunning && (
                  <tr>
                    <td colSpan={columns.length} className="text-center py-8 text-burp-text-muted text-xs">
                      Start an attack to see results here
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Detail */}
          <div className="h-full flex flex-col">
            {selectedResult ? (
              <div className="flex h-full">
                <div className="flex-1 flex flex-col border-r border-burp-border">
                  <div className="section-header">Request</div>
                  <div className="flex-1 min-h-0">
                    <pre className="text-xs font-mono text-burp-text p-3 overflow-auto h-full">
                      {selectedResult.request || 'Request data not available'}
                    </pre>
                  </div>
                </div>
                <div className="flex-1 flex flex-col">
                  <div className="section-header">
                    Response
                    {selectedResult.status > 0 && (
                      <span className="ml-2 font-normal">
                        <StatusBadge status={selectedResult.status} />
                      </span>
                    )}
                  </div>
                  <div className="flex-1 min-h-0">
                    <pre className="text-xs font-mono text-burp-text p-3 overflow-auto h-full">
                      {selectedResult.response || 'Response data not available'}
                    </pre>
                  </div>
                </div>
              </div>
            ) : (
              <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                Select a result to view request/response
              </div>
            )}
          </div>
        </SplitPane>
      </div>
    </div>
  )
}
