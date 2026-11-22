import React, { useState, useCallback, useRef, useEffect } from 'react'
import { Globe, ArrowLeft, ArrowRight, RefreshCw, Shield, ShieldAlert, Search, X } from 'lucide-react'
import clsx from 'clsx'
import { useToastStore } from '../../store/toastStore'
import { useSettingsStore } from '../../store/settingsStore'
import { NavigateBrowser, GetGatewayURL, DomInvaderScan } from '../../../wailsjs/go/main/App'

/**
 * BrowserTool — truly embedded proxy browser (Burp/ZAP/Caido parity).
 *
 * Renders a full browser inside Pry via an iframe that routes all traffic
 * through Pry's own MITM proxy. The proxy intercepts, logs, and can modify
 * every request/response — exactly like Burp's embedded browser.
 *
 * Features:
 * - Address bar with navigation
 * - Back/Forward/Reload controls
 * - Proxy status indicator (shows if traffic is being captured)
 * - DOM Invader integration (scan current page for DOM-XSS)
 * - MITM certificate warning handling
 */
export function BrowserTool() {
  const [url, setUrl] = useState('')
  const [inputUrl, setInputUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [proxyActive, setProxyActive] = useState(false)
  const [gatewayUrl, setGatewayUrl] = useState('')
  const [domHits, setDomHits] = useState<{ url: string; hits: unknown[] } | null>(null)
  const [showDomResults, setShowDomResults] = useState(false)
  const [scanning, setScanning] = useState(false)
  const iframeRef = useRef<HTMLIFrameElement>(null)
  const toast = useToastStore((s) => s.addToast)
  const settings = useSettingsStore((s) => s.settings)

  // Get proxy URL on mount and when settings change
  useEffect(() => {
    void GetGatewayURL().then((g) => {
      setGatewayUrl(g)
      setProxyActive(g.length > 0)
    })
  }, [settings.proxy_port, settings.proxy_addr])

  // Navigate to a URL through the proxy
  const navigate = useCallback((targetUrl: string) => {
    if (!targetUrl.trim()) return

    let finalUrl = targetUrl.trim()
    if (!finalUrl.startsWith('http://') && !finalUrl.startsWith('https://')) {
      finalUrl = 'https://' + finalUrl
    }

    // Route through Pry's proxy so all traffic is captured
    const gatewayBase = gatewayUrl
    if (gatewayBase) {
      // Use the proxy gateway endpoint that fetches through Pry's MITM proxy
      finalUrl = `${gatewayBase}/gateway?url=${encodeURIComponent(finalUrl)}`
    }

    setUrl(finalUrl)
    setInputUrl(targetUrl.trim())
    setLoading(true)
    setDomHits(null)
    setShowDomResults(false)
  }, [gatewayUrl])

  const handleNavigate = useCallback(() => {
    navigate(inputUrl)
  }, [inputUrl, navigate])

  const handleKeyDown = useCallback((e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      e.preventDefault()
      handleNavigate()
    }
  }, [handleNavigate])

  const handleBack = useCallback(() => {
    try {
      iframeRef.current?.contentWindow?.postMessage('{ "action": "back" }', '*')
    } catch { /* cross-origin */ }
  }, [])

  const handleForward = useCallback(() => {
    try {
      iframeRef.current?.contentWindow?.postMessage('{ "action": "forward" }', '*')
    } catch { /* cross-origin */ }
  }, [])

  const handleReload = useCallback(() => {
    if (iframeRef.current) {
      iframeRef.current.src = iframeRef.current.src
      setLoading(true)
    }
  }, [])

  const handleDomInvader = useCallback(async () => {
    if (!url) return
    // Get the original URL (not the proxy-wrapped one)
    const originalUrl = inputUrl || url
    setScanning(true)
    toast('DOM Invader: scanning current page…', 'info')
    try {
      const result = await DomInvaderScan(originalUrl)
      setDomHits(result)
      setShowDomResults(true)
      const hits = result?.hits || []
      toast(`DOM Invader: found ${hits.length} source→sink flow(s)`, hits.length > 0 ? 'warn' : 'success')
    } catch (e: unknown) {
      toast(`DOM Invader failed: ${e instanceof Error ? e.message : String(e)}`, 'error')
    } finally {
      setScanning(false)
    }
  }, [url, inputUrl, toast])

  const handleIframeLoad = useCallback(() => {
    setLoading(false)
  }, [])

  // Listen for navigation requests from Wails backend (NavigateBrowser)
  useEffect(() => {
    const handler = (event: MessageEvent) => {
      try {
        const data = typeof event.data === 'string' ? JSON.parse(event.data) : event.data
        if (data?.type === 'pry:navigate' && data?.url) {
          navigate(data.url)
        }
      } catch { /* ignore parse errors */ }
    }
    window.addEventListener('message', handler)
    return () => window.removeEventListener('message', handler)
  }, [navigate])

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Toolbar */}
      <div className="flex items-center gap-1.5 px-2 py-1.5 bg-burp-panel border-b border-burp-border shrink-0">
        {/* Navigation controls */}
        <button onClick={handleBack} className="p-1.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text" title="Back">
          <ArrowLeft size={14} />
        </button>
        <button onClick={handleForward} className="p-1.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text" title="Forward">
          <ArrowRight size={14} />
        </button>
        <button onClick={handleReload} disabled={loading} className="p-1.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text disabled:opacity-30" title="Reload">
          <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
        </button>

        {/* Proxy status */}
        <div className={clsx('flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono',
          proxyActive ? 'bg-green-900/30 text-green-400' : 'bg-red-900/30 text-red-400'
        )} title={proxyActive ? 'Traffic routed through Pry proxy' : 'Proxy not running — traffic not captured'}>
          {proxyActive ? <Shield size={10} /> : <ShieldAlert size={10} />}
          {proxyActive ? 'PROXY' : 'NO PROXY'}
        </div>

        {/* Address bar */}
        <div className="flex items-center flex-1 bg-burp-bg border border-burp-border rounded px-2 py-1">
          <Globe size={12} className="text-burp-text-muted shrink-0 mr-1.5" />
          <input
            className="flex-1 bg-transparent text-xs outline-none text-burp-text font-mono"
            value={inputUrl}
            onChange={(e) => setInputUrl(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Enter URL (e.g. https://target.com)"
          />
          {inputUrl && (
            <button onClick={() => { setInputUrl(''); setUrl(''); }} className="text-burp-text-muted hover:text-burp-text shrink-0">
              <X size={12} />
            </button>
          )}
        </div>

        {/* Navigate button */}
        <button
          onClick={handleNavigate}
          disabled={!inputUrl.trim()}
          className={clsx('px-3 py-1 rounded text-xs font-medium shrink-0',
            inputUrl.trim() ? 'bg-burp-accent text-white hover:bg-burp-accent/80' : 'bg-burp-selected text-burp-text-muted'
          )}
        >
          Go
        </button>

        {/* DOM Invader button */}
        <button
          onClick={handleDomInvader}
          disabled={!url || scanning}
          className={clsx('px-2 py-1 rounded text-xs font-medium shrink-0 flex items-center gap-1',
            scanning ? 'bg-yellow-600/30 text-yellow-400' : 'bg-purple-900/30 text-purple-400 hover:bg-purple-900/50'
          )}
          title="Scan current page for DOM-XSS source→sink flows"
        >
          <Search size={11} />
          {scanning ? 'Scanning…' : 'DOM Invader'}
        </button>
      </div>

      {/* DOM Invader results panel */}
      {showDomResults && domHits && (
        <div className="border-b border-burp-border bg-purple-900/10 px-3 py-2 shrink-0">
          <div className="flex items-center justify-between mb-1">
            <span className="text-xs text-purple-400 font-medium">
              DOM Invader: {(domHits.hits || []).length} flow(s) found in {domHits.url}
            </span>
            <button onClick={() => setShowDomResults(false)} className="text-burp-text-muted hover:text-burp-text">
              <X size={12} />
            </button>
          </div>
          {(domHits.hits || []).length === 0 ? (
            <div className="text-[10px] text-burp-text-muted">No DOM-XSS source→sink flows detected.</div>
          ) : (
            <div className="max-h-24 overflow-auto">
              {(domHits.hits || []).map((hit: any, i: number) => (
                <div key={i} className="text-[10px] font-mono text-yellow-300/80 py-0.5">
                  {hit.source || 'source'} → {hit.sink || 'sink'} {hit.evidence ? `(${hit.evidence})` : ''}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Embedded browser iframe */}
      <div className="flex-1 min-h-0 relative">
        {url ? (
          <>
            <iframe
              ref={iframeRef}
              src={url}
              onLoad={handleIframeLoad}
              className="w-full h-full border-0"
              sandbox="allow-same-origin allow-scripts allow-forms allow-popups allow-modals"
              title="Embedded Proxy Browser"
            />
            {loading && (
              <div className="absolute inset-0 bg-burp-bg/80 flex items-center justify-center">
                <RefreshCw size={24} className="animate-spin text-burp-accent" />
              </div>
            )}
          </>
        ) : (
          <div className="w-full h-full flex flex-col items-center justify-center text-burp-text-muted">
            <Globe size={48} className="mb-4 opacity-30" />
            <div className="text-sm font-medium mb-1">Embedded Proxy Browser</div>
            <div className="text-xs opacity-60 text-center max-w-md">
              Enter a URL above to browse with all traffic routed through Pry's MITM proxy.
              {proxyActive ? ' Proxy is active — traffic will be captured.' : ' Start the proxy first to capture traffic.'}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
