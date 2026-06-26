import { useState, useCallback, useEffect } from 'react'
import clsx from 'clsx'
import { Bug, Play, Trash2, ExternalLink, Link, FileText, Globe, Monitor, ChevronRight, ScanSearch, List, GitBranch } from 'lucide-react'
import { useCrawlerStore, type CrawlResult } from '../../store/crawlerStore'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import {
  clipboardSection, sep, copyAsSubmenu, sendToSection, scanSection, openInBrowserItem, launchProxyBrowserItem, domInvaderItem,
} from '../../utils/contextMenuItems'
import { ScanURL } from '../../../wailsjs/go/main/App'
import { useToastStore } from '../../store/toastStore'
import { useSettingsStore } from '../../store/settingsStore'

interface TreeNode {
  path: string
  fullPath: string
  status?: number
  children: TreeNode[]
}

function buildTree(pages: CrawlResult[]): TreeNode[] {
  const root: TreeNode = { path: '', fullPath: '', children: [] }
  for (const page of pages) {
    try {
      const url = new URL(page.URL)
      const segments = url.pathname.split('/').filter(Boolean)
      let current = root
      let accumulated = ''
      for (const seg of segments) {
        accumulated += '/' + seg
        let child = current.children.find(c => c.path === seg)
        if (!child) {
          child = { path: seg, fullPath: url.origin + accumulated, children: [] }
          current.children.push(child)
        }
        current = child
      }
      if (current !== root) current.status = page.StatusCode
      else {
        let rootChild = root.children.find(c => c.path === '/' && c.fullPath === url.origin + '/')
        if (!rootChild) {
          rootChild = { path: '/', fullPath: url.origin + '/', status: page.StatusCode, children: [] }
          root.children.unshift(rootChild)
        } else {
          rootChild.status = page.StatusCode
        }
      }
    } catch { /* skip invalid URLs */ }
  }
  return root.children
}

function StatusCodeColor(code: number): string {
  if (code >= 500) return 'text-burp-status-5xx'
  if (code >= 400) return 'text-burp-status-4xx'
  if (code >= 300) return 'text-burp-status-3xx'
  if (code >= 200) return 'text-burp-status-2xx'
  return 'text-burp-text-muted'
}

function TreeNodeView({ node, depth, onSelect }: { node: TreeNode; depth: number; onSelect: (fullPath: string) => void }) {
  const [expanded, setExpanded] = useState(depth < 2)
  const hasChildren = node.children.length > 0

  return (
    <div>
      <div
        className="flex items-center gap-1 py-0.5 px-2 hover:bg-burp-selected/40 cursor-pointer text-xs font-mono"
        style={{ paddingLeft: `${depth * 16 + 8}px` }}
        onClick={() => {
          if (hasChildren) setExpanded(!expanded)
          if (node.status !== undefined) onSelect(node.fullPath)
        }}
      >
        {hasChildren ? (
          <ChevronRight size={10} className={clsx('shrink-0 text-burp-text-muted transition-transform', expanded && 'rotate-90')} />
        ) : (
          <span className="w-[10px] shrink-0" />
        )}
        <span className="text-burp-text truncate">{node.path}</span>
        {node.status !== undefined && (
          <span className={clsx('ml-auto shrink-0 text-[10px] font-bold', StatusCodeColor(node.status))}>
            {node.status}
          </span>
        )}
      </div>
      {expanded && node.children.map((child, i) => (
        <TreeNodeView key={i} node={child} depth={depth + 1} onSelect={onSelect} />
      ))}
    </div>
  )
}

function PageDetail({ page }: { page: CrawlResult }) {
  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      <div>
        <h2 className="text-sm font-semibold text-burp-text-bright truncate">{page.Title || '(no title)'}</h2>
        <p className="text-[10px] font-mono text-burp-text-muted break-all mt-0.5">{page.URL}</p>
      </div>

      <div className="grid grid-cols-3 gap-2">
        <div className="bg-burp-sidebar border border-burp-border rounded p-2">
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Status</div>
          <div className={clsx('text-sm font-mono font-bold', StatusCodeColor(page.StatusCode))}>
            {page.StatusCode}
          </div>
        </div>
        <div className="bg-burp-sidebar border border-burp-border rounded p-2">
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Depth</div>
          <div className="text-sm font-mono text-burp-text-bright">{page.Depth}</div>
        </div>
        <div className="bg-burp-sidebar border border-burp-border rounded p-2">
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Forms</div>
          <div className="text-sm font-mono text-burp-accent">{page.Forms?.length ?? 0}</div>
        </div>
      </div>

      <div>
        <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Content-Type</div>
        <span className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded px-2 py-0.5">
          {page.ContentType || '—'}
        </span>
      </div>

      {page.Links && page.Links.length > 0 && (
        <div>
          <div className="section-header rounded-t">Internal Links ({page.Links.length})</div>
          <div className="border border-burp-border border-t-0 rounded-b max-h-36 overflow-y-auto divide-y divide-burp-border/30">
            {page.Links.map((link, i) => (
              <div key={i} className="px-3 py-1.5 text-xs font-mono text-burp-text-muted truncate hover:text-burp-text">
                {link}
              </div>
            ))}
          </div>
        </div>
      )}

      {page.ExternalLinks && page.ExternalLinks.length > 0 && (
        <div>
          <div className="section-header rounded-t">External Links ({page.ExternalLinks.length})</div>
          <div className="border border-burp-border border-t-0 rounded-b max-h-36 overflow-y-auto divide-y divide-burp-border/30">
            {page.ExternalLinks.map((link, i) => (
              <div key={i} className="px-3 py-1.5 text-xs font-mono text-burp-status-4xx truncate">
                {link}
              </div>
            ))}
          </div>
        </div>
      )}

      {page.Forms && page.Forms.length > 0 && (
        <div>
          <div className="section-header rounded-t">Forms ({page.Forms.length})</div>
          <div className="border border-burp-border border-t-0 rounded-b divide-y divide-burp-border/30">
            {page.Forms.map((form, i) => (
              <div key={i} className="px-3 py-2 space-y-0.5">
                <div className="text-xs text-burp-text font-mono">
                  <span className="text-burp-accent">{form.method?.toUpperCase() || 'POST'}</span>{' '}
                  {form.action || '/'}
                </div>
                <div className="text-[10px] text-burp-text-muted">
                  Fields: {form.fields?.join(', ') || '—'}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}

export function CrawlerTool() {
  const {
    crawlResult, loading, error, startCrawl, startHeadlessCrawl, clearResults,
    headlessMode, setHeadlessMode, subscribePageEvents,
    authHeaders, setAuthHeaders, cookies, setCookies,
    respectRobots, setRespectRobots, contentTypeFilter, setContentTypeFilter,
    rateLimit, setRateLimit,
  } = useCrawlerStore()

  const [seedsInput, setSeedsInput] = useState('')
  // Defaults seed from saved settings (Settings → Crawler) on first mount.
  const [maxDepth, setMaxDepth] = useState(() => useSettingsStore.getState().settings.crawler_max_depth)
  const [maxPages, setMaxPages] = useState(() => useSettingsStore.getState().settings.crawler_max_pages)
  const [concurrency, setConcurrency] = useState(() => useSettingsStore.getState().settings.crawler_concurrency)
  const [scopeInput, setScopeInput] = useState('')
  const [excludeInput, setExcludeInput] = useState('')
  const [selectedPage, setSelectedPage] = useState<CrawlResult | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; page: CrawlResult } | null>(null)
  const [viewMode, setViewMode] = useState<'table' | 'tree'>('table')

  useEffect(() => {
    const unsub = subscribePageEvents()
    return unsub
  }, [subscribePageEvents])

  const getPageContextItems = useCallback((page: CrawlResult): ContextMenuItem[] => {
    let pathname = '/'
    let host = ''
    try {
      const parsed = new URL(page.URL)
      pathname = parsed.pathname
      host = parsed.host
    } catch { /* use defaults */ }
    const rawReq = `GET ${pathname} HTTP/1.1\r\nHost: ${host}\r\n\r\n`
    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu('GET', page.URL),
      sep(),
      ...sendToSection(rawReq, page.URL, 'GET'),
      sep(),
      ...scanSection(page.URL),
      openInBrowserItem(page.URL),
      launchProxyBrowserItem(page.URL),
      domInvaderItem(page.URL),
    ]
  }, [])

  const handleStart = async () => {
    const seeds = seedsInput.split('\n').map((s) => s.trim()).filter(Boolean)
    if (seeds.length === 0) return
    const scopePatterns = scopeInput.split('\n').map((s) => s.trim()).filter(Boolean)
    const excludePatterns = excludeInput.split('\n').map((s) => s.trim()).filter(Boolean)
    setSelectedPage(null)
    if (headlessMode) {
      await startHeadlessCrawl(seeds, maxDepth, maxPages, scopePatterns)
    } else {
      await startCrawl(seeds, maxDepth, maxPages, concurrency, scopePatterns, excludePatterns)
    }
  }

  const handleScanAll = async () => {
    const toast = useToastStore.getState().addToast
    const urls = pages.map(p => p.URL)
    for (const url of urls) {
      try { await ScanURL(url) } catch { /* continue */ }
    }
    toast(`Scanning ${urls.length} URLs`, 'success')
  }

  const pages = crawlResult?.Pages ?? []
  const treeNodes = viewMode === 'tree' ? buildTree(pages) : []

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <Bug size={14} className="text-burp-accent shrink-0" />
        <span className="text-xs font-semibold text-burp-text-bright">Web Crawler</span>

        <div className="flex-1" />

        {crawlResult && (
          <div className="flex items-center gap-3 text-xs text-burp-text-muted">
            <span className="flex items-center gap-1">
              <Globe size={11} />
              {crawlResult.TotalURLs} URLs
            </span>
            <span className="flex items-center gap-1">
              <Link size={11} />
              {crawlResult.Links?.length ?? 0} links
            </span>
            <span className="flex items-center gap-1">
              <FileText size={11} />
              {crawlResult.FormCount} forms
            </span>
          </div>
        )}

        <button
          onClick={handleScanAll}
          disabled={pages.length === 0}
          className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
        >
          <ScanSearch size={12} />
          Scan All
        </button>

        <button
          onClick={() => { clearResults(); setSelectedPage(null) }}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
        >
          <Trash2 size={12} />
          Clear
        </button>

        <button
          onClick={handleStart}
          disabled={loading || !seedsInput.trim()}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
        >
          {loading ? (
            <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
          ) : (
            <Play size={12} />
          )}
          Start Crawl
        </button>
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      {/* Main area */}
      <div className="flex flex-1 min-h-0">
        {/* Config panel */}
        <div className="flex flex-col w-64 shrink-0 border-r border-burp-border overflow-y-auto">
          <div className="section-header">Seed URLs</div>
          <textarea
            value={seedsInput}
            onChange={(e) => setSeedsInput(e.target.value)}
            placeholder="https://example.com&#10;https://app.example.com"
            className="h-24 resize-none bg-burp-bg border-0 text-xs font-mono text-burp-text p-3 focus:outline-none placeholder:text-burp-text-muted/50 border-b border-burp-border"
          />

          <div className="p-3 border-b border-burp-border">
            <details className="group">
              <summary className="text-xs font-semibold text-burp-text-bright cursor-pointer mb-2 flex items-center gap-1">
                <ChevronRight size={12} className="group-open:rotate-90 transition-transform" />
                Authentication
              </summary>
              <div className="space-y-2 pl-4">
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Custom Headers (one per line)</label>
                  <textarea
                    value={authHeaders}
                    onChange={(e) => setAuthHeaders(e.target.value)}
                    placeholder="Authorization: Bearer token123&#10;Cookie: session=abc"
                    className="burp-input w-full text-xs font-mono h-16"
                  />
                </div>
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Cookies</label>
                  <input
                    value={cookies}
                    onChange={(e) => setCookies(e.target.value)}
                    placeholder="session=abc123; token=xyz"
                    className="burp-input w-full text-xs"
                  />
                </div>
              </div>
            </details>
          </div>

          <div className="p-3 space-y-3 border-b border-burp-border">
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">
                Max Depth: {maxDepth}
              </label>
              <input
                type="range" min={1} max={10} step={1}
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
                className="w-full accent-burp-accent"
              />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">
                Max Pages: {maxPages}
              </label>
              <input
                type="range" min={10} max={1000} step={10}
                value={maxPages}
                onChange={(e) => setMaxPages(Number(e.target.value))}
                className="w-full accent-burp-accent"
              />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">
                Concurrency: {concurrency}
              </label>
              <input
                type="range" min={1} max={20} step={1}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="w-full accent-burp-accent"
                disabled={headlessMode}
              />
            </div>
            <div>
              <label className="flex items-center gap-2 cursor-pointer select-none">
                <div
                  onClick={() => setHeadlessMode(!headlessMode)}
                  className={clsx(
                    'relative w-8 h-4 rounded-full transition-colors',
                    headlessMode ? 'bg-burp-accent' : 'bg-burp-border'
                  )}
                >
                  <div
                    className={clsx(
                      'absolute top-0.5 w-3 h-3 rounded-full bg-white transition-transform',
                      headlessMode ? 'translate-x-4' : 'translate-x-0.5'
                    )}
                  />
                </div>
                <div className="flex items-center gap-1">
                  <Monitor size={11} className={clsx(headlessMode ? 'text-burp-accent' : 'text-burp-text-muted')} />
                  <span className={clsx('text-[10px] uppercase tracking-wider', headlessMode ? 'text-burp-accent' : 'text-burp-text-muted')}>
                    {headlessMode ? 'Headless (JS)' : 'HTTP only'}
                  </span>
                </div>
              </label>
            </div>
            <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
              <input
                type="checkbox"
                checked={respectRobots}
                onChange={(e) => setRespectRobots(e.target.checked)}
                className="accent-burp-accent"
              />
              Respect robots.txt
            </label>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Content Type Filter</label>
              <select
                multiple
                value={contentTypeFilter}
                onChange={(e) => setContentTypeFilter(Array.from(e.target.selectedOptions, o => o.value))}
                className="burp-input text-xs h-20 w-full"
              >
                <option value="text/html">HTML</option>
                <option value="application/json">JSON</option>
                <option value="application/xml">XML</option>
                <option value="text/javascript">JavaScript</option>
                <option value="text/css">CSS</option>
              </select>
              <p className="text-[10px] text-burp-text-muted">Hold Ctrl to select multiple. Empty = all types.</p>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Rate Limit (req/sec, 0 = unlimited)</label>
              <input
                type="number"
                min={0}
                max={100}
                value={rateLimit}
                onChange={(e) => setRateLimit(Number(e.target.value))}
                className="burp-input text-xs w-24"
              />
            </div>
          </div>

          <div className="section-header">Scope Patterns</div>
          <textarea
            value={scopeInput}
            onChange={(e) => setScopeInput(e.target.value)}
            placeholder=".*\.example\.com.*"
            className="h-16 resize-none bg-burp-bg border-0 text-xs font-mono text-burp-text p-3 focus:outline-none placeholder:text-burp-text-muted/50 border-b border-burp-border"
          />

          <div className="section-header">Exclude Patterns</div>
          <textarea
            value={excludeInput}
            onChange={(e) => setExcludeInput(e.target.value)}
            placeholder=".*logout.*&#10;.*\.pdf$"
            className="h-16 resize-none bg-burp-bg border-0 text-xs font-mono text-burp-text p-3 focus:outline-none placeholder:text-burp-text-muted/50"
          />
        </div>

        {/* Results split */}
        <div className="flex-1 min-w-0">
          {crawlResult ? (
            <SplitPane defaultSizes={[55, 45]}>
              {/* Pages table / tree */}
              <div className="h-full flex flex-col">
                <div className="section-header shrink-0 flex items-center justify-between">
                  <span>Pages — {pages.length}</span>
                  <div className="flex items-center gap-1">
                    <button
                      onClick={() => setViewMode('table')}
                      className={clsx('p-0.5 rounded', viewMode === 'table' ? 'text-burp-accent bg-burp-selected' : 'text-burp-text-muted hover:text-burp-text')}
                    >
                      <List size={12} />
                    </button>
                    <button
                      onClick={() => setViewMode('tree')}
                      className={clsx('p-0.5 rounded', viewMode === 'tree' ? 'text-burp-accent bg-burp-selected' : 'text-burp-text-muted hover:text-burp-text')}
                    >
                      <GitBranch size={12} />
                    </button>
                  </div>
                </div>
                <div className="flex-1 overflow-y-auto">
                  {viewMode === 'table' ? (
                    <table className="w-full text-xs border-collapse">
                      <thead className="sticky top-0 z-10 bg-burp-sidebar">
                        <tr>
                          <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-16">Status</th>
                          <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-12">Depth</th>
                          <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">URL</th>
                          <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-24">Content-Type</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pages.map((page, i) => (
                          <tr
                            key={i}
                            onClick={() => setSelectedPage(page)}
                            onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, page }) }}
                            className={clsx(
                              'border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60',
                              selectedPage === page && 'bg-burp-selected border-l-2 border-l-burp-accent'
                            )}
                          >
                            <td className={clsx('px-3 py-1.5 font-mono font-bold', StatusCodeColor(page.StatusCode))}>
                              {page.StatusCode}
                            </td>
                            <td className="px-3 py-1.5 text-center text-burp-text-muted">{page.Depth}</td>
                            <td className="px-3 py-1.5 font-mono text-burp-text truncate max-w-0 w-full">
                              <div className="flex items-center gap-1 min-w-0">
                                <ExternalLink size={10} className="shrink-0 text-burp-text-muted" />
                                <span className="truncate">{page.URL}</span>
                              </div>
                            </td>
                            <td className="px-3 py-1.5 text-burp-text-muted truncate">
                              {page.ContentType?.split(';')[0] || '—'}
                            </td>
                          </tr>
                        ))}
                        {pages.length === 0 && (
                          <tr>
                            <td colSpan={4} className="text-center py-8 text-burp-text-muted">
                              No pages crawled
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  ) : (
                    <div className="py-1">
                      {treeNodes.length > 0 ? (
                        treeNodes.map((node, i) => (
                          <TreeNodeView
                            key={i}
                            node={node}
                            depth={0}
                            onSelect={(fullPath) => {
                              const found = pages.find(p => p.URL === fullPath)
                              if (found) setSelectedPage(found)
                            }}
                          />
                        ))
                      ) : (
                        <div className="text-center py-8 text-burp-text-muted text-xs">
                          No pages crawled
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Page detail */}
              <div className="h-full">
                {selectedPage ? (
                  <PageDetail page={selectedPage} />
                ) : (
                  <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                    Select a page to view details
                  </div>
                )}
              </div>
            </SplitPane>
          ) : (
            <div className="flex flex-col items-center justify-center h-full text-burp-text-muted gap-3">
              <Bug size={40} className="opacity-20" />
              <div className="text-sm">
                {loading ? (
                  <div className="flex flex-col items-center gap-2">
                    <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                    <span>Crawling...</span>
                  </div>
                ) : (
                  'Enter seed URLs and click Start Crawl'
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getPageContextItems(contextMenu.page)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
