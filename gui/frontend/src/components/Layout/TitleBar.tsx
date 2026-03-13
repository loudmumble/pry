import { useState, useEffect, useRef } from 'react'
import { Shield, Play, Square, Power } from 'lucide-react'
import clsx from 'clsx'
import { useProxyStore } from '../../store/proxyStore'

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
      className="flex items-center h-10 bg-burp-sidebar border-b border-burp-border px-3 gap-4 shrink-0 select-none"
      style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
    >
      {/* Logo */}
      <div className="flex items-center gap-2" style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}>
        <Shield size={18} className="text-burp-accent" />
        <span className="text-burp-accent font-bold text-sm tracking-wider">PROTEUS</span>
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

      <div className="flex-1" />

      {/* Status */}
      <div
        className="flex items-center gap-3"
        style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
      >
        <div className="flex items-center gap-1.5">
          <div
            className={clsx(
              'w-2 h-2 rounded-full',
              status?.running ? 'bg-green-400 shadow-[0_0_6px_rgba(74,222,128,0.8)]' : 'bg-red-500'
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
