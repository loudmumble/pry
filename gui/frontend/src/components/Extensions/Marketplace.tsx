import { useEffect, useState } from 'react'
import { Search, Star, Download, Check, Loader, Package } from 'lucide-react'
import { useExtensionStore } from '../../store/extensionStore'
import clsx from 'clsx'

const tagColors: Record<string, string> = {
  sql: 'bg-red-900/50 text-red-300',
  xss: 'bg-orange-900/50 text-orange-300',
  recon: 'bg-blue-900/50 text-blue-300',
  auth: 'bg-purple-900/50 text-purple-300',
  ssrf: 'bg-yellow-900/50 text-yellow-300',
  rce: 'bg-red-950/50 text-red-400',
  scanner: 'bg-green-900/50 text-green-300',
  util: 'bg-gray-800 text-gray-300',
}

type SortMode = 'popular' | 'newest' | 'alpha'
type ViewMode = 'marketplace' | 'builtin'

export function Marketplace() {
  const { marketplace, installingId, fetchMarketplace, installFromMarketplace, extensions, error, loading, fetchExtensions } = useExtensionStore()
  const [search, setSearch] = useState('')
  const [sortMode, setSortMode] = useState<SortMode>('popular')
  const [viewMode, setViewMode] = useState<ViewMode>('marketplace')

  useEffect(() => {
    fetchMarketplace()
    fetchExtensions()
  }, [])

  const installedIds = new Set(extensions.map((e) => e.id))
  const builtinExtensions = extensions.filter((e) => e.builtin)

  const filteredBuiltins = builtinExtensions.filter((ext) => {
    if (!search) return true
    const q = search.toLowerCase()
    return (
      ext.name.toLowerCase().includes(q) ||
      (ext.description || '').toLowerCase().includes(q) ||
      (ext.author || '').toLowerCase().includes(q)
    )
  })

  const filtered = marketplace
    .filter((item) => {
      if (!search) return true
      const q = search.toLowerCase()
      return (
        item.name.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        (item.tags || []).some((t) => t.toLowerCase().includes(q))
      )
    })
    .sort((a, b) => {
      if (sortMode === 'popular') return (b.downloads || 0) - (a.downloads || 0)
      if (sortMode === 'newest') return b.id.localeCompare(a.id)
      return a.name.localeCompare(b.name)
    })

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <div className="flex items-center gap-1">
          <button
            onClick={() => setViewMode('marketplace')}
            className={clsx(
              'px-2.5 py-0.5 rounded text-xs transition-all',
              viewMode === 'marketplace'
                ? 'bg-burp-accent text-white'
                : 'text-burp-text-muted hover:text-burp-text border border-burp-border'
            )}
          >
            Marketplace
          </button>
          <button
            onClick={() => setViewMode('builtin')}
            className={clsx(
              'px-2.5 py-0.5 rounded text-xs transition-all',
              viewMode === 'builtin'
                ? 'bg-burp-accent text-white'
                : 'text-burp-text-muted hover:text-burp-text border border-burp-border'
            )}
          >
            Built-in ({builtinExtensions.length})
          </button>
        </div>

        <div className="flex items-center gap-1.5 bg-burp-bg border border-burp-border rounded px-2 py-1.5">
          <Search size={12} className="text-burp-text-muted" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={viewMode === 'marketplace' ? 'Search extensions...' : 'Search built-in...'}
            className="bg-transparent text-xs text-burp-text outline-none w-48"
          />
        </div>

        {viewMode === 'marketplace' && (
          <div className="flex items-center gap-1">
            {(['popular', 'newest', 'alpha'] as SortMode[]).map((mode) => (
              <button
                key={mode}
                onClick={() => setSortMode(mode)}
                className={clsx(
                  'px-2.5 py-0.5 rounded text-xs capitalize transition-all',
                  sortMode === mode
                    ? 'bg-burp-accent text-white'
                    : 'text-burp-text-muted hover:text-burp-text border border-burp-border'
                )}
              >
                {mode === 'popular' ? 'Most Popular' : mode === 'newest' ? 'Newest' : 'A-Z'}
              </button>
            ))}
          </div>
        )}

        <span className="ml-auto text-xs text-burp-text-muted">
          {viewMode === 'marketplace' ? `${filtered.length} extensions` : `${filteredBuiltins.length} built-in`}
        </span>
      </div>

      <div className="flex-1 overflow-y-auto p-4">
        {viewMode === 'builtin' ? (
          filteredBuiltins.length === 0 ? (
            <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
              {builtinExtensions.length === 0 ? 'No built-in extensions detected' : 'No built-in extensions match your search'}
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {filteredBuiltins.map((ext) => (
                <div
                  key={ext.id}
                  className="bg-burp-panel border border-burp-border rounded-lg p-4 flex flex-col gap-3"
                >
                  <div className="flex items-start justify-between">
                    <div>
                      <h3 className="text-sm font-semibold text-burp-text-bright flex items-center gap-1.5">
                        <Package size={12} className="text-burp-accent" />
                        {ext.name}
                      </h3>
                      {ext.author && <p className="text-xs text-burp-text-muted mt-0.5">by {ext.author}</p>}
                    </div>
                    <span className="text-xs text-burp-text-muted font-mono">{ext.version}</span>
                  </div>
                  <p className="text-xs text-burp-text leading-relaxed flex-1 line-clamp-3">
                    {ext.description || 'No description'}
                  </p>
                  <div className="flex items-center justify-between pt-1 border-t border-burp-border">
                    <span className="px-1.5 py-0.5 bg-burp-accent/20 text-burp-accent rounded text-[10px] font-medium">
                      built-in
                    </span>
                    <span className={clsx(
                      'text-xs',
                      ext.enabled ? 'text-burp-status-2xx' : 'text-burp-text-muted'
                    )}>
                      {ext.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )
        ) : error ? (
          <div className="flex flex-col items-center justify-center h-full gap-3 text-center px-8">
            <div className="text-burp-text-muted text-sm">No extensions registry configured</div>
            <p className="text-xs text-burp-text-muted/70 max-w-md leading-relaxed">
              Set the <code className="text-burp-accent font-mono bg-burp-selected px-1.5 py-0.5 rounded">PROTEUS_EXTENSIONS_URL</code> environment
              variable to a marketplace manifest URL to browse and install extensions.
            </p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
            {loading ? 'Loading marketplace...' : 'No extensions match your search'}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {filtered.map((item) => {
              const isInstalled = installedIds.has(item.id)
              const isInstalling = installingId === item.id

              return (
                <div
                  key={item.id}
                  className="bg-burp-panel border border-burp-border rounded-lg p-4 flex flex-col gap-3 hover:border-burp-accent/40 transition-colors"
                >
                  <div className="flex items-start justify-between">
                    <div>
                      <h3 className="text-sm font-semibold text-burp-text-bright">{item.name}</h3>
                      <p className="text-xs text-burp-text-muted mt-0.5">by {item.author}</p>
                    </div>
                    <span className="text-xs text-burp-text-muted font-mono">{item.version}</span>
                  </div>

                  <p className="text-xs text-burp-text leading-relaxed flex-1 line-clamp-3">
                    {item.description}
                  </p>

                  {item.tags && item.tags.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {item.tags.map((tag) => (
                        <span
                          key={tag}
                          className={clsx(
                            'px-1.5 py-0.5 rounded text-[10px] font-medium',
                            tagColors[tag.toLowerCase()] || 'bg-burp-selected text-burp-text-muted'
                          )}
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="flex items-center justify-between pt-1 border-t border-burp-border">
                    <div className="flex items-center gap-3 text-xs text-burp-text-muted">
                      <span className="flex items-center gap-1">
                        <Star size={10} className="text-yellow-400" />
                        {item.stars || 0}
                      </span>
                      <span className="flex items-center gap-1">
                        <Download size={10} />
                        {(item.downloads || 0).toLocaleString()}
                      </span>
                    </div>
                    <button
                      onClick={() => installFromMarketplace(item.id)}
                      disabled={isInstalled || isInstalling}
                      className={clsx(
                        'flex items-center gap-1.5 text-xs py-1 px-3 rounded transition-all',
                        isInstalled
                          ? 'bg-burp-selected text-burp-status-2xx border border-burp-status-2xx/30 cursor-default'
                          : isInstalling
                          ? 'bg-burp-accent/60 text-white cursor-not-allowed'
                          : 'bg-burp-accent text-white hover:bg-burp-accent-hover'
                      )}
                    >
                      {isInstalled ? (
                        <><Check size={12} /> Installed</>
                      ) : isInstalling ? (
                        <><Loader size={12} className="animate-spin" /> Installing...</>
                      ) : (
                        <><Download size={12} /> Install</>
                      )}
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
