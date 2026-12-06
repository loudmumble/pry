import React, { useState, useCallback, useEffect } from 'react'
import { Globe, Shield, ShieldAlert, Search, X, ExternalLink, Play } from 'lucide-react'
import clsx from 'clsx'
import { useToastStore } from '../../store/toastStore'
import { useProxyStore } from '../../store/proxyStore'
import { useNavigationStore } from '../../store/navigationStore'
import { DomInvaderScan } from '../../../wailsjs/go/main/App'

interface BrowserGoApp {
  LaunchBrowser?: (url: string) => Promise<void>
}

function goApp(): BrowserGoApp | undefined {
  return (window as unknown as { go?: { main?: { App?: BrowserGoApp } } }).go?.main?.App
}

interface DomHit { source?: string; sink?: string; evidence?: string }

/**
 * Proxy browser (Burp's "Open browser"): opens a Chrome/Chromium window with
 * its own profile whose traffic goes through Pry's proxy, so every request
 * the page makes — documents, scripts, XHR, WebSockets — is captured,
 * intercepted and logged. Pages are not rendered inside Pry: a real browser
 * window is the only way to proxy everything a page loads.
 */
export function BrowserTool() {
  const [inputUrl, setInputUrl] = useState('')
  const [recent, setRecent] = useState<string[]>([])
  const [launching, setLaunching] = useState(false)
  const [domHits, setDomHits] = useState<{ url: string; hits: DomHit[] } | null>(null)
  const [scanning, setScanning] = useState(false)
  const toast = useToastStore((s) => s.addToast)
  const status = useProxyStore((s) => s.status)
  const proxyActive = !!status?.running

  const open = useCallback(async (target: string) => {
    const url = target.trim()
    if (!url) return
    const app = goApp()
    if (!app?.LaunchBrowser) {
      toast('The proxy browser needs a rebuilt application (run ./install.sh)', 'warn')
      return
    }
    setLaunching(true)
    try {
      await app.LaunchBrowser(url)
      setRecent((r) => [url, ...r.filter((x) => x !== url)].slice(0, 10))
      toast(`Opened ${url} in the proxy browser`, 'success')
    } catch (e) {
      toast(`Could not open the proxy browser: ${e instanceof Error ? e.message : String(e)}`, 'error')
    } finally {
      setLaunching(false)
    }
  }, [toast])

  // URLs sent from a context menu ("Open in Proxy Browser").
  const pendingBrowserUrl = useNavigationStore((s) => s.pendingBrowserUrl)
  useEffect(() => {
    if (!pendingBrowserUrl) return
    useNavigationStore.getState().setPendingBrowserUrl(null)
    setInputUrl(pendingBrowserUrl)
    void open(pendingBrowserUrl)
  }, [pendingBrowserUrl, open])

  const handleKeyDown = useCallback((e: React.KeyboardEvent) => {
    if (e.key === 'Enter') {
      e.preventDefault()
      if (!proxyActive) return
      void open(inputUrl)
    }
  }, [inputUrl, open, proxyActive])

  const handleDomInvader = useCallback(async () => {
    const target = inputUrl.trim()
    if (!target) return
    setScanning(true)
    toast('DOM Invader: scanning…', 'info')
    try {
      const result = await DomInvaderScan(target)
      const hits = (result?.hits || []) as DomHit[]
      setDomHits({ url: result?.url || target, hits })
      toast(`DOM Invader: found ${hits.length} source→sink flow(s)`, hits.length > 0 ? 'warn' : 'success')
    } catch (e: unknown) {
      toast(`DOM Invader failed: ${e instanceof Error ? e.message : String(e)}`, 'error')
    } finally {
      setScanning(false)
    }
  }, [inputUrl, toast])

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      <div className="flex items-center gap-1.5 px-2 py-1.5 bg-burp-panel border-b border-burp-border shrink-0">
        <div className={clsx('flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono',
          proxyActive ? 'bg-green-900/30 text-green-400' : 'bg-red-900/30 text-red-400'
        )} title={proxyActive ? 'Browser traffic will be captured by the proxy' : 'Start the proxy first — the browser sends its traffic through it'}>
          {proxyActive ? <Shield size={10} /> : <ShieldAlert size={10} />}
          {proxyActive ? `PROXY ${status?.addr}:${status?.port}` : 'PROXY STOPPED'}
        </div>

        <div className="flex items-center flex-1 bg-burp-bg border border-burp-border rounded px-2 py-1">
          <Globe size={12} className="text-burp-text-muted shrink-0 mr-1.5" />
          <input
            className="flex-1 bg-transparent text-xs outline-none text-burp-text font-mono"
            value={inputUrl}
            onChange={(e) => setInputUrl(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="https://target.example (Enter to open in the proxy browser)"
          />
          {inputUrl && (
            <button onClick={() => setInputUrl('')} className="text-burp-text-muted hover:text-burp-text shrink-0">
              <X size={12} />
            </button>
          )}
        </div>

        <button
          onClick={() => void open(inputUrl || 'about:blank')}
          disabled={launching || !proxyActive}
          className={clsx('px-3 py-1 rounded text-xs font-medium shrink-0 flex items-center gap-1',
            proxyActive ? 'bg-burp-accent text-white hover:bg-burp-accent/80' : 'bg-burp-selected text-burp-text-muted'
          )}
          title={proxyActive ? 'Open a proxied Chrome/Chromium window' : 'Start the proxy first'}
        >
          <ExternalLink size={11} /> {launching ? 'Opening…' : 'Open Browser'}
        </button>

        <button
          onClick={() => void handleDomInvader()}
          disabled={!inputUrl.trim() || scanning}
          className={clsx('px-2 py-1 rounded text-xs font-medium shrink-0 flex items-center gap-1',
            scanning ? 'bg-yellow-600/30 text-yellow-400' : 'bg-purple-900/30 text-purple-400 hover:bg-purple-900/50'
          )}
          title="Scan the URL for DOM-XSS source→sink flows in a headless browser"
        >
          <Search size={11} />
          {scanning ? 'Scanning…' : 'DOM Invader'}
        </button>
      </div>

      {domHits && (
        <div className="border-b border-burp-border bg-purple-900/10 px-3 py-2 shrink-0">
          <div className="flex items-center justify-between mb-1">
            <span className="text-xs text-purple-400 font-medium">
              DOM Invader: {domHits.hits.length} flow(s) found in {domHits.url}
            </span>
            <button onClick={() => setDomHits(null)} className="text-burp-text-muted hover:text-burp-text">
              <X size={12} />
            </button>
          </div>
          {domHits.hits.length === 0 ? (
            <div className="text-[10px] text-burp-text-muted">No DOM-XSS source→sink flows detected.</div>
          ) : (
            <div className="max-h-24 overflow-auto">
              {domHits.hits.map((hit, i) => (
                <div key={i} className="text-[10px] font-mono text-yellow-300/80 py-0.5">
                  {hit.source || 'source'} → {hit.sink || 'sink'} {hit.evidence ? `(${hit.evidence})` : ''}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="flex-1 min-h-0 flex flex-col items-center justify-center text-burp-text-muted px-6">
        <Globe size={48} className="mb-4 opacity-30" />
        <div className="text-sm font-medium mb-1 text-burp-text">Proxy Browser</div>
        <div className="text-xs opacity-70 text-center max-w-lg leading-relaxed">
          Opens a Chrome/Chromium window with its own profile that sends all of its traffic through Pry's proxy,
          so everything a page loads shows up in HTTP history and can be intercepted. The profile lives in
          <span className="font-mono"> ~/.pry/browser-profile</span> and is kept apart from your own browser.
          {proxyActive ? '' : ' Start the proxy first.'}
        </div>
        {recent.length > 0 && (
          <div className="mt-6 w-full max-w-lg">
            <div className="text-[10px] uppercase font-bold tracking-wider mb-1">Recent</div>
            {recent.map((u) => (
              <button key={u} onClick={() => void open(u)} className="w-full flex items-center gap-2 text-left text-xs font-mono px-2 py-1 rounded hover:bg-burp-selected text-burp-text truncate">
                <Play size={10} className="shrink-0" /> {u}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
