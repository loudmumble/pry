import { useState, useMemo } from 'react'
import { ChevronRight, ChevronDown, Globe } from 'lucide-react'
import clsx from 'clsx'
import { useProxyStore } from '../../store/proxyStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { proxy } from '../../../wailsjs/go/models'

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

export function SiteMap() {
  const { history, selectedEntry, setSelectedEntry } = useProxyStore()
  const [expandedHosts, setExpandedHosts] = useState<Set<string>>(new Set())
  const [activePane, setActivePane] = useState<'request' | 'response'>('request')

  // Group by host
  const siteMap = useMemo(() => {
    const map = new Map<string, proxy.RequestEntry[]>()
    for (const entry of history) {
      const host = entry.host || 'unknown'
      if (!map.has(host)) map.set(host, [])
      map.get(host)!.push(entry)
    }
    return map
  }, [history])

  const toggleHost = (host: string) => {
    setExpandedHosts((prev) => {
      const next = new Set(prev)
      if (next.has(host)) next.delete(host)
      else next.add(host)
      return next
    })
  }

  return (
    <div className="flex flex-col h-full">
      <div className="section-header">Site Map — {siteMap.size} hosts</div>
      <div className="flex-1 min-h-0">
        <SplitPane defaultSizes={[30, 70]}>
          {/* Tree */}
          <div className="h-full overflow-y-auto bg-burp-sidebar">
            {siteMap.size === 0 ? (
              <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                No hosts in site map yet
              </div>
            ) : (
              Array.from(siteMap.entries()).map(([host, entries]) => (
                <div key={host}>
                  <button
                    className="w-full flex items-center gap-2 px-2 py-1.5 hover:bg-burp-selected transition-colors text-left"
                    onClick={() => toggleHost(host)}
                  >
                    {expandedHosts.has(host) ? (
                      <ChevronDown size={12} className="text-burp-text-muted shrink-0" />
                    ) : (
                      <ChevronRight size={12} className="text-burp-text-muted shrink-0" />
                    )}
                    <Globe size={12} className="text-burp-accent shrink-0" />
                    <span className="text-xs text-burp-text-bright font-medium truncate">{host}</span>
                    <span className="ml-auto text-xs text-burp-text-muted shrink-0">{entries.length}</span>
                  </button>

                  {expandedHosts.has(host) && (
                    <div className="pl-8">
                      {entries.map((entry) => (
                        <button
                          key={entry.id}
                          onClick={() => setSelectedEntry(entry)}
                          className={clsx(
                            'w-full flex items-center gap-2 px-2 py-1 text-left hover:bg-burp-selected transition-colors',
                            selectedEntry?.id === entry.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
                          )}
                        >
                          <MethodBadge method={entry.method} className="shrink-0" />
                          <span className="text-xs text-burp-text-muted truncate font-mono">{entry.path}</span>
                          <span className="ml-auto shrink-0">
                            <StatusBadge status={entry.response_status} />
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          {/* Detail pane */}
          <div className="h-full flex flex-col">
            {selectedEntry ? (
              <>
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
                Select a path to view details
              </div>
            )}
          </div>
        </SplitPane>
      </div>
    </div>
  )
}
