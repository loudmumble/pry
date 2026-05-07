import { useState, useMemo, useEffect, useCallback } from 'react'
import { ChevronRight, ChevronDown, Globe, Copy, Plus, X, CheckCircle, Shield, ShieldOff, Folder, FileText, AlertTriangle } from 'lucide-react'
import clsx from 'clsx'
import { useProxyStore } from '../../store/proxyStore'
import { useToastStore } from '../../store/toastStore'
import { useScopeStore } from '../../store/scopeStore'
import { useScannerStore } from '../../store/scannerStore'
import { ReconPanel } from './ReconPanel'
import { MonacoEditor } from '../Common/MonacoEditor'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { SeverityBadge } from '../Common/SeverityBadge'
import { InspectorView } from '../Common/InspectorView'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu } from '../Common/ContextMenu'
import type { ContextMenuItem } from '../Common/ContextMenu'
import { proxy } from '../../../wailsjs/go/models'
import { detectRawRequestLanguage, detectRawResponseLanguage, detectBodyLanguage } from '../../utils/detectLanguage'
import { clipboardSection, sep, copyAsSubmenu, sendToSection, scanSection, openInBrowserItem, convertSelectionSubmenu, engagementToolsSubmenu, scopeSection } from '../../utils/contextMenuItems'
import { decodeBody, prettify, showNonPrintable, toHex } from '../../utils/decodeBody'

function protoVersion(entry: proxy.RequestEntry): string {
  const p = (entry.protocol || '').toLowerCase()
  if (p === 'h2') return 'HTTP/2'
  return 'HTTP/1.1'
}

function getEntryRawRequest(entry: proxy.RequestEntry): string {
  const headers = entry.request_headers || {}
  const body = decodeBody(entry.request_body)
  const firstLine = `${entry.method} ${entry.path} ${protoVersion(entry)}`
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

interface SiteNode {
  name: string
  fullPath: string
  status?: number
  findingsCount: number
  children: SiteNode[]
  entries: proxy.RequestEntry[]
}

function buildTree(
  entries: proxy.RequestEntry[],
  findingsCountMap: Map<string, number>,
): SiteNode {
  const root: SiteNode = { name: '/', fullPath: '/', status: undefined, findingsCount: 0, children: [], entries: [] }

  for (const entry of entries) {
    const pathStr = entry.path || '/'
    const segments = pathStr.split('/').filter(Boolean)
    let current = root

    for (let i = 0; i < segments.length; i++) {
      const seg = segments[i]
      const fp = '/' + segments.slice(0, i + 1).join('/')
      let child = current.children.find((c) => c.name === seg)
      if (!child) {
        child = { name: seg, fullPath: fp, status: undefined, findingsCount: 0, children: [], entries: [] }
        current.children.push(child)
      }
      current = child
    }

    current.entries.push(entry)
    if (!current.status && entry.response_status) {
      current.status = entry.response_status
    }
  }

  function propagateFindings(node: SiteNode, host: string): number {
    let count = findingsCountMap.get(`${host}${node.fullPath}`) || 0
    for (const child of node.children) {
      count += propagateFindings(child, host)
    }
    node.findingsCount = count
    return count
  }

  const hostKey = entries[0]?.host || ''
  propagateFindings(root, hostKey)

  return root
}

function sortChildren(node: SiteNode): void {
  node.children.sort((a, b) => {
    if (a.children.length > 0 && b.children.length === 0) return -1
    if (a.children.length === 0 && b.children.length > 0) return 1
    return a.name.localeCompare(b.name)
  })
  for (const child of node.children) sortChildren(child)
}

function TreeNode({
  node,
  host,
  depth,
  expandedPaths,
  onToggle,
  onSelect,
  selectedPath,
}: {
  node: SiteNode
  host: string
  depth: number
  expandedPaths: Set<string>
  onToggle: (path: string) => void
  onSelect: (entry: proxy.RequestEntry) => void
  selectedPath: string | null
}) {
  const nodeKey = `${host}:${node.fullPath}`
  const isExpanded = expandedPaths.has(nodeKey)
  const hasChildren = node.children.length > 0
  const isLeaf = node.children.length === 0 && node.entries.length > 0

  return (
    <div>
      <button
        className={clsx(
          'w-full flex items-center gap-1.5 py-0.5 hover:bg-burp-selected transition-colors text-left',
          node.entries.length > 0 && selectedPath === nodeKey && 'bg-burp-selected border-l-2 border-l-burp-accent'
        )}
        style={{ paddingLeft: `${depth * 16 + 8}px` }}
        onClick={() => {
          if (hasChildren) onToggle(nodeKey)
          if (node.entries.length > 0) onSelect(node.entries[0])
        }}
      >
        {hasChildren ? (
          isExpanded ? <ChevronDown size={11} className="text-burp-text-muted shrink-0" /> : <ChevronRight size={11} className="text-burp-text-muted shrink-0" />
        ) : (
          <span className="w-[11px] shrink-0" />
        )}

        {isLeaf ? (
          <FileText size={11} className="text-burp-text-muted shrink-0" />
        ) : (
          <Folder size={11} className="text-burp-accent shrink-0" />
        )}

        <span className="text-xs text-burp-text truncate">{node.name}</span>

        {node.entries.length > 0 && (
          <span className="ml-1 shrink-0">
            <StatusBadge status={node.status || 0} />
          </span>
        )}

        {node.findingsCount > 0 && (
          <span className="ml-auto mr-2 text-[9px] bg-burp-severity-high/20 text-burp-severity-high px-1.5 rounded-full shrink-0">
            {node.findingsCount}
          </span>
        )}

        {node.entries.length > 1 && node.findingsCount === 0 && (
          <span className="ml-auto mr-2 text-[10px] text-burp-text-muted shrink-0">{node.entries.length}</span>
        )}
      </button>

      {isExpanded && node.children.map((child) => (
        <TreeNode
          key={child.fullPath}
          node={child}
          host={host}
          depth={depth + 1}
          expandedPaths={expandedPaths}
          onToggle={onToggle}
          onSelect={onSelect}
          selectedPath={selectedPath}
        />
      ))}

      {isExpanded && node.entries.length > 1 && node.entries.map((entry) => (
        <button
          key={entry.id}
          className={clsx(
            'w-full flex items-center gap-1.5 py-0.5 hover:bg-burp-selected transition-colors text-left',
            selectedPath === `entry:${entry.id}` && 'bg-burp-selected border-l-2 border-l-burp-accent'
          )}
          style={{ paddingLeft: `${(depth + 1) * 16 + 8}px` }}
          onClick={() => onSelect(entry)}
        >
          <span className="w-[11px] shrink-0" />
          <MethodBadge method={entry.method} className="shrink-0" />
          <span className="text-xs text-burp-text-muted truncate font-mono">{entry.path}</span>
          <span className="ml-auto mr-2 shrink-0">
            <StatusBadge status={entry.response_status} />
          </span>
        </button>
      ))}
    </div>
  )
}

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

function matchesStatusFilter(status: number, statusFilter: string): boolean {
  if (!statusFilter) return true
  const category = Math.floor(status / 100)
  return statusFilter === `${category}xx`
}

function collectAllNodeKeys(node: SiteNode, host: string, result: Set<string>): void {
  const key = `${host}:${node.fullPath}`
  if (node.children.length > 0) result.add(key)
  for (const child of node.children) collectAllNodeKeys(child, host, result)
}

export function SiteMap() {
  const { history, selectedEntry, setSelectedEntry } = useProxyStore()
  const { includeRules, excludeRules, setIncludeRules, setExcludeRules, fetchScope } = useScopeStore()
  const { findings } = useScannerStore()

  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(new Set())
  const [activePane, setActivePane] = useState<'request' | 'response' | 'issues' | 'inspector'>('request')
  const [reqViewStyle, setReqViewStyle] = useState<'pretty' | 'raw' | 'headers'>('pretty')
  const [reqShowNonprint, setReqShowNonprint] = useState(false)
  const [respViewStyle, setRespViewStyle] = useState<'pretty' | 'raw' | 'headers' | 'render'>('pretty')
  const [respShowNonprint, setRespShowNonprint] = useState(false)
  const [respShowInspector, setRespShowInspector] = useState(false)
  const [view, setView] = useState<'sitemap' | 'scope' | 'recon'>('sitemap')
  const [searchFilter, setSearchFilter] = useState('')
  const [inScopeOnly, setInScopeOnly] = useState(false)
  const [statusFilter, setStatusFilter] = useState('')
  const [contextMenu, setContextMenu] = useState<{
    x: number
    y: number
    entry?: proxy.RequestEntry
    host?: string
  } | null>(null)

  useEffect(() => {
    void fetchScope()
  }, [fetchScope])

  const findingsCountMap = useMemo(() => {
    const map = new Map<string, number>()
    for (const f of findings) {
      try {
        const u = new URL(f.url)
        const key = `${u.host}${u.pathname}`
        map.set(key, (map.get(key) || 0) + 1)
      } catch { /* skip invalid URLs */ }
    }
    return map
  }, [findings])

  const siteMap = useMemo(() => {
    const map = new Map<string, proxy.RequestEntry[]>()
    for (const entry of history) {
      const host = entry.host || 'unknown'

      if (searchFilter) {
        const haystack = `${host}${entry.path}`.toLowerCase()
        if (!haystack.includes(searchFilter.toLowerCase())) continue
      }

      if (statusFilter && !matchesStatusFilter(entry.response_status, statusFilter)) continue

      if (inScopeOnly && includeRules.length > 0) {
        const url = entry.url
        const inScope = includeRules.some((r) => {
          if (!r) return false
          try { return new RegExp(r).test(url) } catch { return false }
        })
        const excluded = excludeRules.some((r) => {
          if (!r) return false
          try { return new RegExp(r).test(url) } catch { return false }
        })
        if (!inScope || excluded) continue
      }

      if (!map.has(host)) map.set(host, [])
      map.get(host)!.push(entry)
    }
    return map
  }, [history, searchFilter, statusFilter, inScopeOnly, includeRules, excludeRules])

  const hostTrees = useMemo(() => {
    const result = new Map<string, SiteNode>()
    for (const [host, entries] of siteMap) {
      const tree = buildTree(entries, findingsCountMap)
      sortChildren(tree)
      result.set(host, tree)
    }
    return result
  }, [siteMap, findingsCountMap])

  const hostFindingsCount = useMemo(() => {
    const counts = new Map<string, number>()
    for (const [host, tree] of hostTrees) {
      counts.set(host, tree.findingsCount)
    }
    return counts
  }, [hostTrees])

  const togglePath = useCallback((path: string) => {
    setExpandedPaths((prev) => {
      const next = new Set(prev)
      if (next.has(path)) next.delete(path)
      else next.add(path)
      return next
    })
  }, [])

  const expandAll = useCallback(() => {
    const all = new Set<string>()
    for (const [host, tree] of hostTrees) {
      all.add(host)
      collectAllNodeKeys(tree, host, all)
    }
    setExpandedPaths(all)
  }, [hostTrees])

  const collapseAll = useCallback(() => {
    setExpandedPaths(new Set())
  }, [])

  const selectedPath = selectedEntry ? `entry:${selectedEntry.id}` : null

  const matchingFindings = useMemo(() => {
    if (!selectedEntry) return []
    return findings.filter((f) => {
      try {
        const fu = new URL(f.url)
        return fu.host === selectedEntry.host && fu.pathname === selectedEntry.path
      } catch { return false }
    })
  }, [findings, selectedEntry])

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
    const raw = getEntryRawRequest(entry)
    const url = entry.url
    const method = entry.method
    const headers = Object.entries(entry.request_headers || {})
      .filter(([k]) => k.toLowerCase() !== 'host' && k.toLowerCase() !== 'content-length')
      .reduce<Record<string, string[]>>((acc, [k, vs]) => {
        acc[k] = vs || []
        return acc
      }, {})

    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(method, url, headers),
      sep(),
      ...sendToSection(raw, url, method),
      sep(),
      ...scanSection(url),
      openInBrowserItem(url),
      sep(),
      convertSelectionSubmenu(),
      engagementToolsSubmenu(url),
      sep(),
      ...scopeSection(url),
    ]
  }, [])

  const handleDetailPaneContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedEntry) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, entry: selectedEntry })
  }, [selectedEntry])

  return (
    <div className="flex flex-col h-full" onContextMenu={(e) => e.preventDefault()}>
      <div className="section-header flex items-center justify-between">
        <span>Site Map — {siteMap.size} hosts</span>
        <div className="flex gap-1">
          {(['sitemap', 'scope', 'recon'] as const).map((v) => (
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
              {v === 'sitemap' ? 'Site Map' : v === 'scope' ? 'Scope' : 'Recon'}
            </button>
          ))}
        </div>
      </div>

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

      {view === 'recon' && (
        <div className="flex-1 min-h-0">
          <ReconPanel />
        </div>
      )}

      {view === 'sitemap' && (
        <div className="flex-1 min-h-0 flex flex-col">
          <div className="flex items-center gap-2 px-3 py-1.5 bg-burp-sidebar border-b border-burp-border shrink-0">
            <input
              value={searchFilter}
              onChange={(e) => setSearchFilter(e.target.value)}
              placeholder="Filter..."
              className="burp-input text-xs py-1 flex-1"
            />
            <label className="flex items-center gap-1 text-xs text-burp-text">
              <input
                type="checkbox"
                checked={inScopeOnly}
                onChange={(e) => setInScopeOnly(e.target.checked)}
                className="accent-burp-accent"
              />
              In-scope
            </label>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="burp-input text-xs py-1 w-24"
            >
              <option value="">All Status</option>
              <option value="2xx">2xx</option>
              <option value="3xx">3xx</option>
              <option value="4xx">4xx</option>
              <option value="5xx">5xx</option>
            </select>
            <button onClick={expandAll} className="burp-btn text-xs py-0.5">Expand All</button>
            <button onClick={collapseAll} className="burp-btn text-xs py-0.5">Collapse All</button>
          </div>

          <div className="flex-1 min-h-0">
            <SplitPane defaultSizes={[30, 70]}>
              <div className="h-full overflow-y-auto bg-burp-sidebar">
                {siteMap.size === 0 ? (
                  <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                    No hosts in site map yet
                  </div>
                ) : (
                  Array.from(hostTrees.entries()).map(([host, tree]) => (
                    <div key={host}>
                      <button
                        className="w-full flex items-center gap-2 px-2 py-1.5 hover:bg-burp-selected transition-colors text-left"
                        onClick={() => {
                          setExpandedPaths((prev) => {
                            const next = new Set(prev)
                            if (next.has(host)) next.delete(host)
                            else next.add(host)
                            return next
                          })
                        }}
                        onContextMenu={(e) => {
                          e.preventDefault()
                          e.stopPropagation()
                          setContextMenu({ x: e.clientX, y: e.clientY, host })
                        }}
                      >
                        {expandedPaths.has(host) ? (
                          <ChevronDown size={12} className="text-burp-text-muted shrink-0" />
                        ) : (
                          <ChevronRight size={12} className="text-burp-text-muted shrink-0" />
                        )}
                        <Globe size={12} className="text-burp-accent shrink-0" />
                        <span className="text-xs text-burp-text-bright font-medium truncate">{host}</span>
                        {(hostFindingsCount.get(host) || 0) > 0 && (
                          <span className="text-[9px] bg-burp-severity-high/20 text-burp-severity-high px-1.5 rounded-full shrink-0">
                            {hostFindingsCount.get(host)}
                          </span>
                        )}
                        <span className="ml-auto text-xs text-burp-text-muted shrink-0">{siteMap.get(host)?.length || 0}</span>
                      </button>

                      {expandedPaths.has(host) && tree.children.map((child) => (
                        <TreeNode
                          key={child.fullPath}
                          node={child}
                          host={host}
                          depth={1}
                          expandedPaths={expandedPaths}
                          onToggle={togglePath}
                          onSelect={(entry) => setSelectedEntry(entry)}
                          selectedPath={selectedPath}
                        />
                      ))}

                      {expandedPaths.has(host) && tree.children.length === 0 && tree.entries.map((entry) => (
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
                          style={{ paddingLeft: '32px' }}
                        >
                          <MethodBadge method={entry.method} className="shrink-0" />
                          <span className="text-xs text-burp-text-muted truncate font-mono">{entry.path}</span>
                          <span className="ml-auto shrink-0">
                            <StatusBadge status={entry.response_status} />
                          </span>
                        </button>
                      ))}
                    </div>
                  ))
                )}
              </div>

              <div className="h-full flex flex-col">
                {selectedEntry ? (
                  <>
                    <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                      {(['request', 'response', 'issues', 'inspector'] as const).map((pane) => (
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
                          {pane === 'issues' ? (
                            <span className="flex items-center gap-1">
                              Issues
                              {matchingFindings.length > 0 && (
                                <span className="text-[9px] bg-burp-severity-high/20 text-burp-severity-high px-1 rounded-full">
                                  {matchingFindings.length}
                                </span>
                              )}
                            </span>
                          ) : pane}
                        </button>
                      ))}
                    </div>
                    <div className="flex-1 min-h-0">
                      {activePane === 'request' && (
                        <div className="h-full flex flex-col">
                          <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                            {(['pretty', 'raw', 'headers'] as const).map((v) => (
                              <button key={v} onClick={() => setReqViewStyle(v)} className={clsx('px-2 py-1 text-xs', reqViewStyle === v && 'text-burp-accent')}>{v}</button>
                            ))}
                            <button onClick={() => setReqShowNonprint(!reqShowNonprint)} className={clsx('px-2 py-1 text-xs', reqShowNonprint && 'text-burp-accent')} title="Show non-printable">\n</button>
                          </div>
                          <div className="flex-1 min-h-0 relative" onContextMenu={handleDetailPaneContextMenu}>
                            {reqViewStyle === 'raw' && <MonacoEditor value={reqShowNonprint ? showNonPrintable(getEntryRawRequest(selectedEntry)) : getEntryRawRequest(selectedEntry)} language={detectRawRequestLanguage(getEntryRawRequest(selectedEntry))} readOnly height="100%" />}
                            {reqViewStyle === 'pretty' && (() => {
                              const raw = getEntryRawRequest(selectedEntry)
                              const lines = raw.split('\n')
                              const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '')
                              const headers = lines.slice(0, headerEnd > 0 ? headerEnd : lines.length).join('\n')
                              const body = lines.slice(headerEnd > 0 ? headerEnd + 1 : lines.length).join('\n')
                              let ct = ''
                              for (const h of lines.slice(0, headerEnd > 0 ? headerEnd : lines.length)) {
                                const m = h.match(/^content-type:\s*(.+)$/i)
                                if (m) { ct = m[1].trim(); break }
                              }
                              return <MonacoEditor value={`${headers}\n\n${reqShowNonprint ? showNonPrintable(body) : prettify(body, ct)}`} language={detectBodyLanguage(ct, body)} readOnly height="100%" />
                            })()}
                            {reqViewStyle === 'headers' && (() => {
                              const raw = getEntryRawRequest(selectedEntry)
                              const lines = raw.split('\n')
                              const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '')
                              return <MonacoEditor value={lines.slice(0, headerEnd > 0 ? headerEnd : lines.length).join('\n')} language="http" readOnly height="100%" />
                            })()}
                          </div>
                        </div>
                      )}
                      {activePane === 'response' && (
                        <div className="h-full flex flex-col">
                          <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                            {(['pretty', 'raw', 'headers', 'render'] as const).map((v) => (
                              <button key={v} onClick={() => setRespViewStyle(v)} className={clsx('px-2 py-1 text-xs', respViewStyle === v && 'text-burp-accent')}>{v}</button>
                            ))}
                            <button onClick={() => setRespShowNonprint(!respShowNonprint)} className={clsx('px-2 py-1 text-xs', respShowNonprint && 'text-burp-accent')} title="Show non-printable">\n</button>
                            <button onClick={() => setRespShowInspector(!respShowInspector)} className={clsx('px-2 py-1 text-xs', respShowInspector && 'text-burp-accent')}>Insp</button>
                          </div>
                          <div className="flex-1 min-h-0 relative flex" onContextMenu={handleDetailPaneContextMenu}>
                            {respViewStyle === 'raw' && <MonacoEditor value={respShowNonprint ? showNonPrintable(decodeBody(selectedEntry.response_body)) : getEntryRawResponse(selectedEntry)} language={detectRawResponseLanguage(getEntryRawResponse(selectedEntry))} readOnly height="100%" />}
                            {respViewStyle === 'pretty' && (() => {
                              const raw = getEntryRawResponse(selectedEntry)
                              const lines = raw.split(/\r?\n/)
                              const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '') || lines.length
                              const headerLines = lines.slice(0, headerEnd).join('\n')
                              const body = lines.slice(headerEnd > 0 ? headerEnd + 1 : lines.length).join('\n')
                              const ct = selectedEntry.response_headers?.['content-type']?.[0] || ''
                              return <MonacoEditor value={`${headerLines}\n\n${respShowNonprint ? showNonPrintable(body) : prettify(body, ct)}`} language={detectBodyLanguage(ct, body)} readOnly height="100%" />
                            })()}
                            {respViewStyle === 'headers' && (() => {
                              const raw = getEntryRawResponse(selectedEntry)
                              const lines = raw.split(/\r?\n/)
                              const headerEnd = lines.findIndex((l, i) => i > 0 && l.trim() === '') || lines.length
                              return <MonacoEditor value={lines.slice(1, headerEnd > 0 ? headerEnd : lines.length).join('\n')} language="http" readOnly height="100%" />
                            })()}
                            {respViewStyle === 'render' && (() => {
                              const body = decodeBody(selectedEntry.response_body)
                              const trimmed = body.trimStart().toLowerCase()
                              if (trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html')) {
                                return <div className="flex-1 h-full overflow-auto bg-white"><iframe srcDoc={body} sandbox="allow-same-origin" className="w-full h-full border-0" /></div>
                              }
                              return <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">Response is not HTML</div>
                            })()}
                            {respShowInspector && (
                              <div className="w-1/3 border-l border-burp-border">
                                <InspectorView method="" url="" protocol={`HTTP/1.1 ${selectedEntry.response_status}`} headers={selectedEntry.response_headers || {}} body={respShowNonprint ? showNonPrintable(decodeBody(selectedEntry.response_body)) : decodeBody(selectedEntry.response_body)} isResponse />
                              </div>
                            )}
                          </div>
                        </div>
                      )}
                      {activePane === 'issues' && (
                        <div className="h-full overflow-y-auto p-3 space-y-2">
                          {matchingFindings.length === 0 ? (
                            <div className="flex flex-col items-center justify-center h-full text-burp-text-muted gap-2">
                              <AlertTriangle size={24} className="opacity-20" />
                              <span className="text-xs">No findings for this URL</span>
                            </div>
                          ) : (
                            matchingFindings.map((f, i) => (
                              <div key={i} className="bg-burp-bg border border-burp-border rounded p-3 space-y-1.5">
                                <div className="flex items-center gap-2">
                                  <SeverityBadge severity={f.severity} />
                                  <span className="text-xs text-burp-text-bright font-medium">{f.check_name}</span>
                                </div>
                                {f.description && <p className="text-xs text-burp-text">{f.description}</p>}
                                {f.parameter && (
                                  <p className="text-xs text-burp-text-muted">
                                    <span className="font-semibold">Parameter:</span> {f.parameter}
                                  </p>
                                )}
                                {f.evidence && (
                                  <pre className="text-xs font-mono text-burp-text bg-burp-sidebar border border-burp-border rounded p-2 whitespace-pre-wrap break-all max-h-24 overflow-auto">
                                    {f.evidence}
                                  </pre>
                                )}
                              </div>
                            ))
                          )}
                        </div>
                      )}
                      {activePane === 'inspector' && (
                        <div className="h-full overflow-y-auto">
                          <InspectorView
                            method={selectedEntry.method}
                            url={selectedEntry.url}
                            protocol={selectedEntry.protocol || 'HTTP/1.1'}
                            headers={(selectedEntry.request_headers || {}) as Record<string, string[]>}
                            body={decodeBody(selectedEntry.request_body)}
                          />
                        </div>
                      )}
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
