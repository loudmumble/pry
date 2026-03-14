import { useState, useMemo, useEffect, useCallback } from 'react'
import { ChevronRight, ChevronDown, Globe, RotateCcw, Target, ScanSearch, Copy, Plus, X, CheckCircle, Terminal, FileCode, Shield, ShieldOff } from 'lucide-react'
import clsx from 'clsx'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useScopeStore } from '../../store/scopeStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu } from '../Common/ContextMenu'
import type { ContextMenuItem } from '../Common/ContextMenu'
import { proxy } from '../../../wailsjs/go/models'
import { detectBodyLanguage, extractContentTypeFromMap } from '../../utils/detectLanguage'

function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (typeof bodyBytes === 'string') return bodyBytes
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder().decode(new Uint8Array(bodyBytes as number[]))
  }
  return ''
}

// ─── Raw request / response builders ─────────────────────────────────────────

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

// ─── Scope Rule List ──────────────────────────────────────────────────────────

function RuleList({
  label,
  rules,
  onAdd,
  onRemove,
  onUpdate,
}: {
  label: string
  rules: string[]
  onAdd: () => void
  onRemove: (idx: number) => void
  onUpdate: (idx: number, value: string) => void
}) {
  return (
    <div className="flex-1 min-w-0">
      <div className="flex items-center justify-between mb-2">
        <h4 className="text-xs font-semibold text-burp-text-bright">{label}</h4>
        <button
          onClick={onAdd}
          className="flex items-center gap-1 text-xs text-burp-accent hover:text-burp-text-bright transition-colors"
          title="Add rule"
        >
          <Plus size={11} />
          Add
        </button>
      </div>
      <div className="space-y-1.5 min-h-[48px]">
        {rules.length === 0 && (
          <div className="text-xs text-burp-text-muted italic px-2 py-2">
            No rules — all {label === 'Include Rules' ? 'targets' : 'paths'} match
          </div>
        )}
        {rules.map((rule, i) => (
          <div key={i} className="flex items-center gap-2">
            <input
              value={rule}
              onChange={(e) => onUpdate(i, e.target.value)}
              placeholder="URL pattern (regex)…"
              className="burp-input text-xs flex-1 font-mono"
            />
            <button
              onClick={() => onRemove(i)}
              className="text-burp-text-muted hover:text-burp-severity-high transition-colors p-1 rounded hover:bg-burp-selected shrink-0"
              title="Remove rule"
            >
              <X size={13} />
            </button>
          </div>
        ))}
      </div>
    </div>
  )
}

// ─── Scope Editor ─────────────────────────────────────────────────────────────

function ScopeEditor({
  includeRules,
  excludeRules,
  onIncludeAdd,
  onIncludeRemove,
  onIncludeUpdate,
  onExcludeAdd,
  onExcludeRemove,
  onExcludeUpdate,
}: {
  includeRules: string[]
  excludeRules: string[]
  onIncludeAdd: () => void
  onIncludeRemove: (i: number) => void
  onIncludeUpdate: (i: number, v: string) => void
  onExcludeAdd: () => void
  onExcludeRemove: (i: number) => void
  onExcludeUpdate: (i: number, v: string) => void
}) {
  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      <div className="bg-burp-panel border border-burp-border rounded-lg p-4">
        <p className="text-xs text-burp-text-muted mb-4">
          Define URL patterns (regex) to include or exclude from the active scope. Requests matching
          exclude rules are removed from scope even if they match an include rule.
        </p>

        <div className="flex gap-6">
          <RuleList
            label="Include Rules"
            rules={includeRules}
            onAdd={onIncludeAdd}
            onRemove={onIncludeRemove}
            onUpdate={onIncludeUpdate}
          />
          <div className="w-px bg-burp-border shrink-0" />
          <RuleList
            label="Exclude Rules"
            rules={excludeRules}
            onAdd={onExcludeAdd}
            onRemove={onExcludeRemove}
            onUpdate={onExcludeUpdate}
          />
        </div>

        <div className="mt-4 pt-4 border-t border-burp-border flex items-center gap-3">
          <button
            onClick={async () => {
              try {
                await useScopeStore.getState().applyScope()
                useToastStore.getState().addToast('Scope applied', 'success')
              } catch (e) {
                useToastStore.getState().addToast(`Failed to apply scope: ${e}`, 'error')
              }
            }}
            className="burp-btn text-xs py-1.5 px-4 flex items-center gap-1.5"
          >
            <CheckCircle size={13} />
            Apply Scope
          </button>
          <span className="text-xs text-burp-text-muted">
            {includeRules.filter(Boolean).length} include rule{includeRules.filter(Boolean).length !== 1 ? 's' : ''},{' '}
            {excludeRules.filter(Boolean).length} exclude rule{excludeRules.filter(Boolean).length !== 1 ? 's' : ''}
          </span>
        </div>
      </div>
    </div>
  )
}

// ─── SiteMap ──────────────────────────────────────────────────────────────────

export function SiteMap() {
  const { history, selectedEntry, setSelectedEntry } = useProxyStore()
  const { addTab: addRepeaterTab } = useRepeaterStore()
  const { setTemplate: setIntruderTemplate } = useIntruderStore()
  const { scanURL } = useScannerStore()
  const { includeRules, excludeRules, setIncludeRules, setExcludeRules, fetchScope } = useScopeStore()

  const [expandedHosts, setExpandedHosts] = useState<Set<string>>(new Set())
  const [activePane, setActivePane] = useState<'request' | 'response'>('request')
  const [view, setView] = useState<'sitemap' | 'scope'>('sitemap')
  const [contextMenu, setContextMenu] = useState<{
    x: number
    y: number
    entry?: proxy.RequestEntry
    host?: string
  } | null>(null)

  useEffect(() => {
    void fetchScope()
  }, [fetchScope])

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

  const buildHostContextMenuItems = useCallback((host: string): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const url = `http://${host}/`
    return [
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(url)
          toast(`Added ${host} to scope`, 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(url)
          toast(`Excluded ${host} from scope`, 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy host',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(host); toast('Host copied', 'success') },
      },
    ]
  }, [])

  const buildContextMenuItems = useCallback((entry: proxy.RequestEntry): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const body = decodeBody(entry.request_body)
    const hasBody = body.length > 0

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
        icon: <RotateCcw size={12} />,
        action: () => {
          addRepeaterTab({ rawRequest: getEntryRawRequest(entry), url: entry.url, method: entry.method })
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Intruder',
        icon: <Target size={12} />,
        action: () => { setIntruderTemplate(getEntryRawRequest(entry)); toast('Sent to Intruder', 'success') },
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => { void scanURL(entry.url); toast(`Scanning ${entry.url}`, 'info') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(entry.url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => {
          const curlHeaders = Object.entries(entry.request_headers || {})
            .flatMap(([k, vs]) => (vs || []).map((v: string) => `-H '${k}: ${v}'`))
            .join(' ')
          let cmd = `curl -X ${entry.method} ${curlHeaders} '${entry.url}'`
          if (hasBody) cmd += ` -d '${body.replace(/'/g, "'\\''")}'`
          void navigator.clipboard.writeText(cmd)
          toast('Copied as curl', 'success')
        },
      },
      {
        label: 'Copy as Python',
        icon: <FileCode size={12} />,
        action: () => {
          const hdrs = buildHeadersObj()
          const method = entry.method.toLowerCase()
          let code = `import requests\n\nresponse = requests.${method}("${entry.url}", headers=${JSON.stringify(hdrs, null, 4)}`
          if (hasBody) code += `, data="""${body}"""`
          code += `)\nprint(response.text)`
          void navigator.clipboard.writeText(code)
          toast('Copied as Python', 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(entry.url)
          toast(`Added ${entry.host} to scope`, 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(entry.url)
          toast(`Excluded ${entry.host} from scope`, 'success')
        },
      },
    ]
  }, [addRepeaterTab, setIntruderTemplate, scanURL])

  const handleDetailPaneContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedEntry) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, entry: selectedEntry })
  }, [selectedEntry])

  return (
    <div className="flex flex-col h-full" onContextMenu={(e) => e.preventDefault()}>
      {/* Header + view tabs */}
      <div className="section-header flex items-center justify-between">
        <span>Site Map — {siteMap.size} hosts</span>
        <div className="flex gap-1">
          {(['sitemap', 'scope'] as const).map((v) => (
            <button
              key={v}
              onClick={() => setView(v)}
              className={clsx(
                'px-3 py-0.5 text-xs rounded transition-colors capitalize font-medium',
                view === v
                  ? 'bg-burp-accent text-white'
                  : 'text-burp-text-muted hover:text-burp-text hover:bg-burp-selected'
              )}
            >
              {v === 'sitemap' ? 'Site Map' : 'Scope'}
            </button>
          ))}
        </div>
      </div>

      {/* Scope editor */}
      {view === 'scope' && (
        <div className="flex-1 min-h-0">
          <ScopeEditor
            includeRules={includeRules}
            excludeRules={excludeRules}
            onIncludeAdd={() => setIncludeRules([...includeRules, ''])}
            onIncludeRemove={(i) => setIncludeRules(includeRules.filter((_: string, idx: number) => idx !== i))}
            onIncludeUpdate={(i, v) => {
              const updated = [...includeRules]
              updated[i] = v
              setIncludeRules(updated)
            }}
            onExcludeAdd={() => setExcludeRules([...excludeRules, ''])}
            onExcludeRemove={(i) => setExcludeRules(excludeRules.filter((_: string, idx: number) => idx !== i))}
            onExcludeUpdate={(i, v) => {
              const updated = [...excludeRules]
              updated[i] = v
              setExcludeRules(updated)
            }}
          />
        </div>
      )}

      {/* Site map tree + detail pane */}
      {view === 'sitemap' && (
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
                      onContextMenu={(e) => {
                        e.preventDefault()
                        e.stopPropagation()
                        setContextMenu({ x: e.clientX, y: e.clientY, host })
                      }}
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
                            onContextMenu={(e) => {
                              e.preventDefault()
                              e.stopPropagation()
                              setContextMenu({ x: e.clientX, y: e.clientY, entry })
                            }}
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
                  <div className="flex-1 min-h-0" onContextMenu={handleDetailPaneContextMenu}>
                    <MonacoEditor
                      value={
                        activePane === 'request'
                          ? getEntryRawRequest(selectedEntry)
                          : getEntryRawResponse(selectedEntry)
                      }
                      language={
                        activePane === 'response'
                          ? detectBodyLanguage(
                              extractContentTypeFromMap(selectedEntry.response_headers as Record<string, string[]> | undefined),
                              decodeBody(selectedEntry.response_body)
                            )
                          : 'plaintext'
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
      )}

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={contextMenu.entry ? buildContextMenuItems(contextMenu.entry) : contextMenu.host ? buildHostContextMenuItems(contextMenu.host) : []}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
