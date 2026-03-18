import { useState, useMemo } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
  ColumnDef,
  SortingState,
} from '@tanstack/react-table'
import clsx from 'clsx'
import { Square, ArrowUpDown, Send, Copy, Terminal, FileCode, Globe, ScanSearch, ArrowLeftRight, Shield, ShieldOff } from 'lucide-react'
import { useIntruderStore, IntruderResult } from '../../store/intruderStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { detectBodyLanguage, extractContentType, detectRawRequestLanguage } from '../../utils/detectLanguage'
import {
  parseRawRequest,
  copyAsCurl,
  copyAsFetch,
  copyAsPython,
  copyAsWget,
  copyAsPowershell,
  copyAsFfuf,
  copyAsSqlmap,
  writeClipboard,
  extractUrlFromRaw,
  changeMethodInRaw,
} from '../../utils/copyAs'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'

export function Results() {
  const { results, isRunning, stopAttack, progress, total, selectedResult, setSelectedResult, attackId } =
    useIntruderStore()
  const { addTab: addRepeaterTab } = useRepeaterStore()
  const { scanURL } = useScannerStore()
  const [sorting, setSorting] = useState<SortingState>([])
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; result: IntruderResult } | null>(null)

  const handleRowContextMenu = (e: React.MouseEvent, result: IntruderResult) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, result })
  }

  const getResultContextItems = (result: IntruderResult): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool
    const parsed = result.request ? parseRawRequest(result.request) : null
    const url = result.request ? extractUrlFromRaw(result.request) : ''

    return [
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          if (result.request) {
            addRepeaterTab({ rawRequest: result.request })
            highlight('repeater')
            toast('Sent to Repeater', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => {
          if (url) {
            void scanURL(url)
            highlight('scanner')
            toast('Sent to Scanner', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => {
          if (result.request) { useComparerStore.getState().setTextA(result.request); highlight('comparer'); toast('Sent to Comparer', 'success') }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => {
          if (url) writeClipboard(url)
          toast('URL copied', 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsCurl(parsed.method, parsed.url, parsed.headers, parsed.body))
            toast('Copied as curl', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy as Python',
        icon: <FileCode size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsPython(parsed.method, parsed.url, parsed.headers, parsed.body))
            toast('Copied as Python', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsFetch(parsed.method, parsed.url, parsed.headers, parsed.body))
            toast('Copied as fetch', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy as wget',
        icon: <Terminal size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsWget(parsed.url, parsed.headers))
            toast('Copied as wget', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy as PowerShell',
        icon: <Terminal size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsPowershell(parsed.method, parsed.url, parsed.headers, parsed.body))
            toast('Copied as PowerShell', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy as ffuf',
        icon: <Terminal size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsFfuf(parsed.url))
            toast('Copied as ffuf', 'success')
          }
        },
        disabled: !result.request,
      },
      {
        label: 'Copy as sqlmap',
        icon: <Terminal size={12} />,
        action: () => {
          if (parsed) {
            writeClipboard(copyAsSqlmap(parsed.url))
            toast('Copied as sqlmap', 'success')
          }
        },
        disabled: !result.request,
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy request',
        icon: <Copy size={12} />,
        action: () => { if (result.request) writeClipboard(result.request); toast('Request copied', 'success') },
        disabled: !result.request,
      },
      {
        label: 'Copy response',
        icon: <Copy size={12} />,
        action: () => { if (result.response) writeClipboard(result.response); toast('Response copied', 'success') },
        disabled: !result.response,
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        disabled: !result.request,
        children: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'].map((m) => ({
          label: m,
          action: () => {
            if (result.request) {
              const updated = changeMethodInRaw(result.request, m)
              addRepeaterTab({ rawRequest: updated })
              highlight('repeater')
              toast(`Sent to Repeater as ${m}`, 'success')
            }
          },
        })),
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          if (url) {
            useScopeStore.getState().addToScope(url)
            toast('Added to scope', 'success')
          }
        },
        disabled: !url,
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          if (url) {
            useScopeStore.getState().excludeFromScope(url)
            toast('Excluded from scope', 'success')
          }
        },
        disabled: !url,
      },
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
                    onContextMenu={(e) => handleRowContextMenu(e, row.original)}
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
                    <MonacoEditor
                      value={selectedResult.request || 'Request data not available'}
                      language={detectRawRequestLanguage(selectedResult.request || '')}
                      readOnly
                      height="100%"
                    />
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
                    <MonacoEditor
                      value={selectedResult.response || 'Response data not available'}
                      language={detectBodyLanguage(
                        extractContentType(selectedResult.response || ''),
                        selectedResult.response
                      )}
                      readOnly
                      height="100%"
                    />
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
