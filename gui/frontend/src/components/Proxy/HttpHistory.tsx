import { useState, useCallback } from 'react'
import {
  useReactTable,
  getCoreRowModel,
  getSortedRowModel,
  flexRender,
  ColumnDef,
  SortingState,
} from '@tanstack/react-table'
import clsx from 'clsx'
import { Search, Trash2, Send, Copy, ExternalLink, ArrowUpDown, Terminal, FileCode, Bug, ScanSearch, Globe, X as XIcon, Shield, ShieldOff, ArrowLeftRight } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { SplitPane } from '../Common/SplitPane'
import { proxy } from '../../../wailsjs/go/models'
import { format } from 'date-fns'
import { detectRawRequestLanguage, detectRawResponseLanguage } from '../../utils/detectLanguage'
import { changeMethodInRaw } from '../../utils/copyAs'

function formatBytes(n: number): string {
  if (!n) return '—'
  if (n < 1024) return `${n}B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}KB`
  return `${(n / 1024 / 1024).toFixed(1)}MB`
}

function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (typeof bodyBytes === 'string') return bodyBytes
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder().decode(new Uint8Array(bodyBytes))
  }
  return ''
}

function getEntryRawRequest(entry: proxy.RequestEntry): string {
  const headers = entry.request_headers || {}
  const body = decodeBody(entry.request_body)
  const firstLine = `${entry.method} ${entry.path} HTTP/1.1`
  const headerLines = Object.entries(headers)
    .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
    .join('\r\n')
  return `${firstLine}\r\n${headerLines}\r\n\r\n${body}`
}

function getEntryRawResponse(entry: proxy.RequestEntry): string {
  const headers = entry.response_headers || {}
  const body = decodeBody(entry.response_body)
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
  source?: 'table' | 'editor'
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
    data: history,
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
    `${e.protocol === 'HTTPS' ? 'https' : 'http'}://${e.host}${e.path}`

  const buildCurlHeaders = (e: proxy.RequestEntry): string =>
    Object.entries(e.request_headers || {})
      .flatMap(([k, vs]) => (vs || []).map((v: string) => `-H '${k}: ${v}'`))
      .join(' ')

  const extractCookie = (e: proxy.RequestEntry): string => {
    const cookies = (e.request_headers || {})['Cookie'] || (e.request_headers || {})['cookie'] || []
    return cookies.join('; ')
  }

  const getContextItems = (entry: proxy.RequestEntry): ContextMenuItem[] => {
    const url = buildUrl(entry)
    const body = decodeBody(entry.request_body)
    const cookie = extractCookie(entry)
    const hasBody = body.length > 0
    const curlHeaders = buildCurlHeaders(entry)
    const toast = useToastStore.getState().addToast
    const scanURL = useScannerStore.getState().scanURL
    const highlight = useNavigationStore.getState().highlightTool

    const buildHeadersObj = () =>
      Object.entries(entry.request_headers || {})
        .filter(([k]) => k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length')
        .reduce<Record<string, string>>((acc, [k, vs]) => {
          acc[k] = (vs || []).join(', ')
          return acc
        }, {})

    return [
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          addTab({ rawRequest: getEntryRawRequest(entry), url, method: entry.method })
          highlight('repeater')
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => { setTemplate(getEntryRawRequest(entry)); highlight('intruder'); toast('Sent to Intruder', 'success') },
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => { void scanURL(url); highlight('scanner'); toast(`Scanning ${url}`, 'info') },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(getEntryRawRequest(entry)); highlight('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => {
          let cmd = `curl -X ${entry.method} ${curlHeaders} '${url}'`
          if (hasBody) cmd += ` -d '${body.replace(/'/g, "'\\''")}'`
          void navigator.clipboard.writeText(cmd)
          toast('Copied as curl', 'success')
        },
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => {
          const hdrs = buildHeadersObj()
          let code = `fetch("${url}", {\n  method: "${entry.method}",\n  headers: ${JSON.stringify(hdrs, null, 4)}`
          if (hasBody) code += `,\n  body: ${JSON.stringify(body)}`
          code += '\n})\n.then(r => r.text())\n.then(console.log)'
          void navigator.clipboard.writeText(code)
          toast('Copied as fetch', 'success')
        },
      },
      {
        label: 'Copy as wget',
        icon: <Terminal size={12} />,
        action: () => {
          let cmd = `wget --method=${entry.method} ${Object.entries(entry.request_headers || {})
            .flatMap(([k, vs]) => (vs || []).map((v: string) => `--header='${k}: ${v}'`))
            .join(' ')} '${url}'`
          if (hasBody) cmd += ` --body-data='${body.replace(/'/g, "'\\''")}'`
          void navigator.clipboard.writeText(cmd)
          toast('Copied as wget', 'success')
        },
      },
      {
        label: 'Copy as PowerShell',
        icon: <Terminal size={12} />,
        action: () => {
          const hdrs = buildHeadersObj()
          let code = `$headers = @{\n${Object.entries(hdrs).map(([k, v]) => `    "${k}" = "${v}"`).join('\n')}\n}\n`
          code += `Invoke-WebRequest -Uri "${url}" -Method ${entry.method} -Headers $headers`
          if (hasBody) code += ` -Body '${body.replace(/'/g, "''")}'`
          void navigator.clipboard.writeText(code)
          toast('Copied as PowerShell', 'success')
        },
      },
      {
        label: 'Copy request',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(getEntryRawRequest(entry)); toast('Request copied', 'success') },
      },
      {
        label: 'Copy response',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(getEntryRawResponse(entry)); toast('Response copied', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy as ffuf',
        icon: <Terminal size={12} />,
        action: () => {
          const baseUrl = url.includes('?') ? url.replace(/=[^&]*/g, '=FUZZ') : `${url}/FUZZ`
          let cmd = `ffuf -u '${baseUrl}' -w wordlist.txt`
          if (hasBody) cmd += ` -X ${entry.method} -d '${body.replace(/'/g, "'\\''")}'`
          if (cookie) cmd += ` -b '${cookie}'`
          curlHeaders && (cmd += ` ${Object.entries(entry.request_headers || {})
            .filter(([k]) => k.toLowerCase() !== 'cookie' && k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length')
            .flatMap(([k, vs]) => (vs || []).map((v: string) => `-H '${k}: ${v}'`))
            .join(' ')}`)
          void navigator.clipboard.writeText(cmd.replace(/\s+/g, ' ').trim())
        },
      },
      {
        label: 'Copy as gobuster',
        icon: <Terminal size={12} />,
        action: () => {
          let cmd = `gobuster dir -u '${entry.protocol === 'HTTPS' ? 'https' : 'http'}://${entry.host}/' -w wordlist.txt`
          if (cookie) cmd += ` -c '${cookie}'`
          const ua = ((entry.request_headers || {})['User-Agent'] || [])[0]
          if (ua) cmd += ` -a '${ua}'`
          void navigator.clipboard.writeText(cmd)
        },
      },
      {
        label: 'Copy as dirsearch',
        icon: <Terminal size={12} />,
        action: () => {
          let cmd = `dirsearch -u '${entry.protocol === 'HTTPS' ? 'https' : 'http'}://${entry.host}/'`
          if (cookie) cmd += ` --cookie='${cookie}'`
          const ua = ((entry.request_headers || {})['User-Agent'] || [])[0]
          if (ua) cmd += ` --user-agent='${ua}'`
          void navigator.clipboard.writeText(cmd)
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy as sqlmap',
        icon: <Bug size={12} />,
        action: () => {
          let cmd = `sqlmap -u '${url}'`
          if (hasBody) cmd += ` --data='${body.replace(/'/g, "'\\''")}'`
          if (cookie) cmd += ` --cookie='${cookie}'`
          cmd += ' --batch --random-agent'
          void navigator.clipboard.writeText(cmd)
        },
      },
      {
        label: 'Copy as Python requests',
        icon: <FileCode size={12} />,
        action: () => {
          const hdrs = buildHeadersObj()
          const headersStr = JSON.stringify(hdrs, null, 4)
          const method = entry.method.toLowerCase()
          let code = `import requests\n\nurl = "${url}"\nheaders = ${headersStr}\n\n`
          if (hasBody) {
            code += `data = """${body}"""\n\n`
            code += `response = requests.${method}(url, headers=headers, data=data)\n`
          } else {
            code += `response = requests.${method}(url, headers=headers)\n`
          }
          code += `print(response.status_code)\nprint(response.text)`
          void navigator.clipboard.writeText(code)
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'].map((m) => ({
          label: m,
          action: () => {
            const raw = getEntryRawRequest(entry)
            const updated = changeMethodInRaw(raw, m)
            addTab({ rawRequest: updated, url, method: m })
            highlight('repeater')
            toast(`Sent to Repeater as ${m}`, 'success')
          },
        })),
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(url)
          toast(`Added ${entry.host} to scope`, 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(url)
          toast(`Excluded ${entry.host} from scope`, 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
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
                        onClick={() => {
                          addTab({
                            rawRequest: getEntryRawRequest(selectedEntry),
                            url: `${selectedEntry.protocol === 'HTTPS' ? 'https' : 'http'}://${selectedEntry.host}${selectedEntry.path}`,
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
                          setTemplate(getEntryRawRequest(selectedEntry))
                          useNavigationStore.getState().highlightTool('intruder')
                        }}
                        className="burp-btn text-xs py-0.5 flex items-center gap-1"
                      >
                        <ExternalLink size={10} /> Intruder
                      </button>
                    </div>
                  )}
                </div>
                <div className="flex-1 min-h-0" onContextMenu={handleEditorContextMenu}>
                  <MonacoEditor
                    value={
                      activePane === 'request'
                        ? getEntryRawRequest(selectedEntry)
                        : getEntryRawResponse(selectedEntry)
                    }
                    language={
                      activePane === 'response'
                        ? detectRawResponseLanguage(getEntryRawResponse(selectedEntry))
                        : detectRawRequestLanguage(getEntryRawRequest(selectedEntry))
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
