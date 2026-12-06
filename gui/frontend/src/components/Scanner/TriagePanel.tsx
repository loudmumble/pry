import { useEffect, useRef, useState, useCallback } from 'react'
import clsx from 'clsx'
import { RefreshCw, Trash2, Send, Zap, Brain, Sparkles } from 'lucide-react'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useScannerStore } from '../../store/scannerStore'
import { useAiStore } from '../../store/aiStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useToastStore } from '../../store/toastStore'
import { rawRequestForUrl } from '../../utils/requestText'

export interface TriageSuggestion {
  id: string
  entry_id: string
  url: string
  method: string
  category: string
  title: string
  detail: string
  action_tool: string
  severity: string
}

function getTriageApp() {
  const w = window as unknown as {
    go?: {
      main?: {
        App?: {
          GetTriageSuggestions?: () => Promise<TriageSuggestion[]>
          ClearTriageSuggestions?: () => Promise<void>
        }
      }
    }
  }
  return w.go?.main?.App ?? {}
}

function sevBadge(sev: string): string {
  switch (sev.toLowerCase()) {
    case 'high': return 'text-orange-300 bg-orange-950/40 border-orange-700/50'
    case 'medium': return 'text-yellow-300 bg-yellow-950/40 border-yellow-700/50'
    case 'low': return 'text-blue-300 bg-blue-950/40 border-blue-700/50'
    default: return 'text-burp-text-muted bg-burp-sidebar border-burp-border'
  }
}

export function TriagePanel() {
  const [items, setItems] = useState<TriageSuggestion[]>([])
  const [loading, setLoading] = useState(false)
  const liveSinceRefreshRef = useRef<TriageSuggestion[]>([])
  const refreshPendingRef = useRef(false)
  const toast = useToastStore((s) => s.addToast)
  const highlight = useNavigationStore((s) => s.highlightTool)

  const refresh = useCallback(async () => {
    const app = getTriageApp()
    if (!app.GetTriageSuggestions) return
    liveSinceRefreshRef.current = []
    refreshPendingRef.current = true
    setLoading(true)
    try {
      const list = (await app.GetTriageSuggestions()) || []
      const liveArrivals = liveSinceRefreshRef.current
      if (liveArrivals.length === 0) {
        setItems(list)
      } else {
        const byId = new Set(list.map((i) => i.id))
        const fresh = liveArrivals.filter((i) => !byId.has(i.id))
        setItems([...fresh, ...list].slice(0, 200))
      }
    } catch {
      // ignore if backend not ready
    } finally {
      refreshPendingRef.current = false
      liveSinceRefreshRef.current = []
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
    const rt = (window as unknown as { runtime?: { EventsOn?: (ev: string, cb: (d: unknown) => void) => () => void } }).runtime
    if (!rt?.EventsOn) return
    return rt.EventsOn('triage:suggestion', (data: unknown) => {
      const item = data as TriageSuggestion | null
      if (!item?.url) return
      if (refreshPendingRef.current) {
        liveSinceRefreshRef.current = [item, ...liveSinceRefreshRef.current.filter((p) => p.id !== item.id)]
      }
      setItems((prev) => [item, ...prev.filter((p) => p.id !== item.id)].slice(0, 200))
    })
  }, [refresh])

  const handleClear = async () => {
    const app = getTriageApp()
    if (app.ClearTriageSuggestions) {
      await app.ClearTriageSuggestions()
      setItems([])
      toast('Triage suggestions cleared', 'info')
    }
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <Sparkles size={13} className="text-burp-accent" />
        <span className="text-xs font-semibold text-burp-text-bright">Passive Triage Queue ({items.length})</span>
        <span className="text-[10px] text-burp-text-muted">High-signal endpoints automatically flagged from proxied traffic</span>
        <button onClick={refresh} disabled={loading} className="burp-btn text-xs py-0.5 ml-auto flex items-center gap-1">
          <RefreshCw size={11} className={clsx(loading && 'animate-spin')} /> Refresh
        </button>
        <button onClick={handleClear} disabled={items.length === 0} className="burp-btn text-xs py-0.5 flex items-center gap-1 disabled:opacity-40">
          <Trash2 size={11} /> Clear
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-burp-border/40">
        {items.length === 0 ? (
          <div className="flex items-center justify-center h-full text-xs text-burp-text-muted">
            No passive triage suggestions yet. Browse through the proxy to populate candidates.
          </div>
        ) : (
          items.map((item) => (
            <div key={item.id} className="p-3 hover:bg-burp-panel/60 flex items-start gap-3">
              <div className="flex-1 min-w-0 space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={clsx('text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border', sevBadge(item.severity))}>
                    {item.severity}
                  </span>
                  <span className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded bg-burp-accent/10 text-burp-accent">
                    {item.category}
                  </span>
                  <span className="text-xs font-medium text-burp-text-bright">{item.title}</span>
                </div>
                <div className="text-[11px] font-mono text-burp-text truncate" title={item.url}>
                  <span className="text-burp-accent font-bold mr-1">{item.method}</span>
                  {item.url}
                </div>
                <p className="text-[11px] text-burp-text-muted">{item.detail}</p>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  onClick={() => {
                    useRepeaterStore.getState().addTab({
                      rawRequest: rawRequestForUrl(item.url, item.method),
                      url: item.url,
                      method: item.method,
                    })
                    highlight('repeater')
                    toast('Sent to Repeater', 'success')
                  }}
                  className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1"
                  title="Open in Repeater"
                >
                  <Send size={10} /> Repeater
                </button>
                <button
                  onClick={() => {
                    void useScannerStore.getState().scanURL(item.url)
                    toast(`Active scan started on ${item.url}`, 'info')
                  }}
                  className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1"
                  title="Active Scan URL"
                >
                  <Zap size={10} /> Scan
                </button>
                <button
                  onClick={() => {
                    void useAiStore.getState().sendWithContext(
                      `Analyze this triage suggestion (${item.category}): ${item.title}\n${item.detail}`,
                      `${item.method} ${item.url}`,
                    )
                    highlight('ai')
                    toast('Sent to AI', 'success')
                  }}
                  className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1"
                  title="Analyze with AI"
                >
                  <Brain size={10} /> AI
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
