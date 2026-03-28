import { useState, useEffect, useRef } from 'react'
import { Play, Square, Power, Puzzle, CheckCircle, XCircle, ChevronDown, Layers, ToggleLeft, ToggleRight } from 'lucide-react'
import clsx from 'clsx'
import { useProxyStore } from '../../store/proxyStore'
import { useExtensionStore } from '../../store/extensionStore'
import { useNavigationStore } from '../../store/navigationStore'

// ─── Extensions Drawer ─────────────────────────────────────────────────────

function ExtensionsDrawer() {
  const [open, setOpen] = useState(false)
  const drawerRef = useRef<HTMLDivElement>(null)
  const {
    extensions,
    profiles,
    customProfiles,
    activeProfile,
    logs,
    toggleExtension,
    applyProfile,
    fetchExtensions,
    fetchProfiles,
  } = useExtensionStore()
  const navigate = useNavigationStore((s) => s.highlightTool)

  // Close on outside click
  useEffect(() => {
    if (!open) return
    const handler = (e: MouseEvent) => {
      if (drawerRef.current && !drawerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [open])

  useEffect(() => {
    if (open) {
      fetchExtensions()
      fetchProfiles()
    }
  }, [open, fetchExtensions, fetchProfiles])

  const enabled = extensions.filter((e) => e.enabled)
  const errored = extensions.filter((e) => e.has_errors)
  const allProfiles = [...profiles, ...customProfiles]
  const recentLogs = logs.slice(-5).reverse()

  return (
    <div className="relative" ref={drawerRef}>
      <button
        onClick={() => setOpen((v) => !v)}
        className={clsx(
          'flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium transition-all select-none',
          open
            ? 'bg-burp-accent text-white'
            : 'bg-burp-selected text-burp-text-muted border border-burp-border hover:border-burp-accent/50 hover:text-burp-text'
        )}
        title="Extensions"
      >
        <Puzzle size={11} />
        <span>Extensions</span>
        {errored.length > 0 && (
          <span className="px-1 rounded bg-red-900/60 text-red-300 text-[10px]">{errored.length}!</span>
        )}
        <span className={clsx(
          'px-1 rounded text-[10px]',
          enabled.length > 0 ? 'bg-green-900/40 text-green-300' : 'bg-burp-selected text-burp-text-muted'
        )}>
          {enabled.length}/{extensions.length}
        </span>
        <ChevronDown size={10} className={clsx('transition-transform', open && 'rotate-180')} />
      </button>

      {open && (
        <div className="absolute left-0 top-full mt-1 z-50 w-[420px] bg-burp-sidebar border border-burp-border rounded shadow-2xl flex flex-col max-h-[520px]">
          {/* Header */}
          <div className="flex items-center justify-between px-3 py-2 border-b border-burp-border shrink-0">
            <span className="text-xs font-semibold text-burp-text-bright">
              Extensions — {enabled.length} active / {extensions.length} loaded
            </span>
            <button
              onClick={() => { navigate('extensions'); setOpen(false) }}
              className="text-xs text-burp-accent hover:underline"
            >
              Manage →
            </button>
          </div>

          {/* Profile selector */}
          {allProfiles.length > 0 && (
            <div className="flex items-center gap-2 px-3 py-1.5 border-b border-burp-border shrink-0 bg-burp-panel">
              <Layers size={11} className="text-burp-text-muted shrink-0" />
              <select
                value={activeProfile || ''}
                onChange={(e) => { if (e.target.value) applyProfile(e.target.value) }}
                className="burp-input text-xs py-0.5 px-1.5 flex-1"
              >
                <option value="">Profile: Custom</option>
                {allProfiles.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>
          )}

          {/* Extension list */}
          <div className="flex-1 overflow-y-auto min-h-0">
            {extensions.length === 0 ? (
              <div className="text-xs text-burp-text-muted text-center py-6">
                No extensions loaded
              </div>
            ) : (
              <div className="py-1">
                {extensions.map((ext) => (
                  <div
                    key={ext.id}
                    className="flex items-center gap-2 px-3 py-1.5 hover:bg-burp-selected/40 transition-colors"
                  >
                    <button
                      onClick={() => toggleExtension(ext.id, !ext.enabled)}
                      className="shrink-0 text-burp-text-muted hover:text-burp-accent transition-colors"
                      title={ext.enabled ? 'Disable' : 'Enable'}
                    >
                      {ext.enabled
                        ? <ToggleRight size={16} className="text-burp-accent" />
                        : <ToggleLeft size={16} />
                      }
                    </button>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs text-burp-text truncate font-medium">{ext.name}</span>
                        {ext.builtin && (
                          <span className="text-[9px] px-1 bg-burp-accent/20 text-burp-accent rounded shrink-0">built-in</span>
                        )}
                        {ext.has_errors && (
                          <span className="text-[9px] px-1 bg-red-900/40 text-red-300 rounded shrink-0">error</span>
                        )}
                      </div>
                      {ext.description && (
                        <div className="text-[10px] text-burp-text-muted truncate">{ext.description}</div>
                      )}
                    </div>
                    <div className="shrink-0">
                      {ext.has_errors
                        ? <XCircle size={12} className="text-red-400" />
                        : ext.enabled
                          ? <CheckCircle size={12} className="text-burp-status-2xx" />
                          : <div className="w-3 h-3 rounded-full border border-burp-border" />
                      }
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Recent output */}
          {recentLogs.length > 0 && (
            <div className="border-t border-burp-border shrink-0">
              <div className="px-3 py-1 text-[10px] text-burp-text-muted uppercase tracking-wider bg-burp-panel">
                Recent Output
              </div>
              <div className="px-3 pb-2 space-y-0.5 max-h-24 overflow-y-auto font-mono">
                {recentLogs.map((log) => (
                  <div key={log.id} className="text-[10px] flex gap-1.5">
                    <span className={clsx(
                      'shrink-0',
                      log.level === 'error' ? 'text-red-400' : log.level === 'warn' ? 'text-yellow-400' : 'text-burp-text-muted'
                    )}>
                      [{log.level}]
                    </span>
                    <span className="text-burp-text truncate">{log.message}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ─── TitleBar ───────────────────────────────────────────────────────────────

export function TitleBar() {
  const { status, startProxy, stopProxy, setInterceptEnabled } = useProxyStore()
  const [addr, setAddr] = useState(status?.addr || '127.0.0.1')
  const [port, setPort] = useState(status?.port ? String(status.port) : '8888')
  const synced = useRef(false)

  useEffect(() => {
    if (!synced.current && status?.port && !status?.running) {
      setAddr(status.addr || '127.0.0.1')
      setPort(String(status.port))
      synced.current = true
    }
  }, [status?.addr, status?.port, status?.running])

  const handleToggleProxy = async () => {
    if (status?.running) {
      await stopProxy()
    } else {
      await startProxy(addr, parseInt(port, 10))
    }
  }

  const handleInterceptToggle = async () => {
    await setInterceptEnabled(!status?.intercept_enabled)
  }

  return (
    <div
      className="flex items-center h-10 bg-burp-sidebar border-b border-burp-border px-3 gap-3 shrink-0 select-none"
      style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
    >
      {/* Logo */}
      <div className="flex items-center gap-1.5" style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}>
        <svg width="18" height="18" viewBox="32 32 960 960" className="shrink-0">
          <defs>
            <linearGradient id="titleBarGrad" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" style={{ stopColor: '#c4440f' }} />
              <stop offset="40%" style={{ stopColor: '#e8612c' }} />
              <stop offset="100%" style={{ stopColor: '#ff7a42' }} />
            </linearGradient>
          </defs>
          <path d="M240 780 L600 340 L680 340 L320 780Z" fill="url(#titleBarGrad)"/>
          <path d="M240 780 L320 780 L340 800 Q330 830 300 840 L250 850 Q210 852 198 828 Q186 804 208 786Z" fill="url(#titleBarGrad)"/>
          <path d="M600 340 L680 340 L740 270 Q760 240 764 200 L764 170 Q764 138 742 132 Q720 126 710 148 L676 224 L628 310Z" fill="url(#titleBarGrad)"/>
          <path d="M640 340 L680 340 L760 376 Q796 392 826 386 L858 374 Q886 362 890 336 Q894 310 868 304 L822 308 L746 332 L680 340Z" fill="url(#titleBarGrad)"/>
          <path d="M254 772 L612 348 L622 354 L264 778Z" fill="white" opacity="0.4"/>
        </svg>
        <span className="text-burp-accent font-bold text-sm tracking-wider">pry</span>
      </div>

      <div className="w-px h-5 bg-burp-border" />

      {/* Proxy Controls */}
      <div
        className="flex items-center gap-2"
        style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
      >
        {/* Intercept Toggle */}
        <button
          onClick={handleInterceptToggle}
          className={clsx(
            'flex items-center gap-1.5 px-2.5 py-1 rounded text-xs font-medium transition-all',
            status?.intercept_enabled
              ? 'bg-burp-accent text-white'
              : 'bg-burp-selected text-burp-text-muted border border-burp-border'
          )}
        >
          <Power size={10} />
          Intercept {status?.intercept_enabled ? 'ON' : 'OFF'}
        </button>

        <div className="w-px h-5 bg-burp-border" />

        {/* Address input */}
        <input
          value={addr}
          onChange={(e) => setAddr(e.target.value)}
          className="w-28 text-xs bg-burp-bg border border-burp-border rounded px-2 py-1 text-burp-text focus:border-burp-accent focus:outline-none font-mono"
          placeholder="127.0.0.1"
        />
        <span className="text-burp-text-muted text-xs">:</span>
        <input
          value={port}
          onChange={(e) => setPort(e.target.value)}
          className="w-16 text-xs bg-burp-bg border border-burp-border rounded px-2 py-1 text-burp-text focus:border-burp-accent focus:outline-none font-mono"
          placeholder="8888"
        />

        {/* Start/Stop */}
        <button
          onClick={handleToggleProxy}
          className={clsx(
            'flex items-center gap-1.5 px-3 py-1 rounded text-xs font-semibold transition-all',
            status?.running
              ? 'bg-red-900/60 text-red-300 border border-red-800 hover:bg-red-900/80'
              : 'bg-green-900/60 text-green-300 border border-green-800 hover:bg-green-900/80'
          )}
        >
          {status?.running ? (
            <>
              <Square size={10} /> Stop
            </>
          ) : (
            <>
              <Play size={10} /> Start
            </>
          )}
        </button>
      </div>

      <div className="w-px h-5 bg-burp-border" />

      {/* Extensions Drawer — always visible in top bar */}
      <div style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}>
        <ExtensionsDrawer />
      </div>

      <div className="flex-1" />

      {/* Status */}
      <div
        className="flex items-center gap-3"
        style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
      >
        <div className="flex items-center gap-1.5">
          <div
            className={clsx(
              'w-2 h-2 rounded-full transition-colors duration-300',
              status?.running ? 'bg-green-400 status-dot-running' : 'bg-red-500/80'
            )}
          />
          <span className="text-xs text-burp-text-muted">
            {status?.running ? 'Running' : 'Stopped'}
          </span>
        </div>

        {status?.request_count > 0 && (
          <div className="flex items-center gap-1">
            <span className="text-xs text-burp-text-muted">Reqs:</span>
            <span className="text-xs font-mono text-burp-text-bright bg-burp-selected px-1.5 py-0.5 rounded">
              {status?.request_count?.toLocaleString() ?? '0'}
            </span>
          </div>
        )}
      </div>
    </div>
  )
}
