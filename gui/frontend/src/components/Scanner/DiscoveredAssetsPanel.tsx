import { useCallback, useEffect, useRef, useState } from 'react'
import { RefreshCw, Trash2, Copy, Send, Sparkles } from 'lucide-react'
import { useIntruderStore } from '../../store/intruderStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useToastStore } from '../../store/toastStore'
import { writeClipboard } from '../../utils/clipboard'

export interface DiscoveredAssets {
  host: string
  endpoints: string[]
  params: string[]
  secrets: Array<{ type: string; severity: string; url: string; evidence: string; description: string }>
}

function getDiscoveryApp() {
  const w = window as unknown as {
    go?: {
      main?: {
        App?: {
          GetDiscoveredAssets?: (host: string) => Promise<DiscoveredAssets>
          ClearDiscoveredAssets?: (host: string) => Promise<void>
        }
      }
    }
  }
  return w.go?.main?.App ?? {}
}

export function DiscoveredAssetsPanel() {
  const [hostFilter, setHostFilter] = useState('')
  const [assets, setAssets] = useState<DiscoveredAssets>({ host: '', endpoints: [], params: [], secrets: [] })
  const [loading, setLoading] = useState(false)
  const seqRef = useRef(0)
  const toast = useToastStore((s) => s.addToast)

  const refresh = useCallback(async () => {
    const app = getDiscoveryApp()
    if (!app.GetDiscoveredAssets) return
    const seq = ++seqRef.current
    setLoading(true)
    try {
      const res = await app.GetDiscoveredAssets(hostFilter.trim())
      if (seq !== seqRef.current) return
      if (res) {
        setAssets({
          host: res.host || '',
          endpoints: res.endpoints || [],
          params: res.params || [],
          secrets: res.secrets || [],
        })
      }
    } finally {
      if (seq === seqRef.current) {
        setLoading(false)
      }
    }
  }, [hostFilter])

  useEffect(() => { void refresh() }, [refresh])

  const sendParamsToIntruder = () => {
    if (assets.params.length === 0) return
    const store = useIntruderStore.getState()
    const idx = store.activePayloadSetIndex || 0
    store.updatePayloadSet(idx, { type: 'list', payloads: assets.params.join('\n') })
    store.setActiveTab('payloads')
    useNavigationStore.getState().highlightTool('intruder')
    toast(`Loaded ${assets.params.length} discovered parameter(s) into Intruder`, 'success')
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <Sparkles size={13} className="text-burp-accent" />
        <span className="text-xs font-semibold text-burp-text-bright">Passively Discovered Assets</span>
        <input
          value={hostFilter}
          onChange={(e) => setHostFilter(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && void refresh()}
          placeholder="Filter by host (empty = all)..."
          className="burp-input text-xs font-mono w-56"
        />
        <button onClick={() => void refresh()} disabled={loading} className="burp-btn text-xs py-0.5 flex items-center gap-1">
          <RefreshCw size={11} className={loading ? 'animate-spin' : ''} /> Refresh
        </button>
        <button
          onClick={async () => {
            const ok = await writeClipboard(assets.params.join('\n'))
            if (ok) {
              toast(`Copied ${assets.params.length} param(s)`, 'success')
            } else {
              toast('Failed to copy parameters to clipboard', 'error')
            }
          }}
          disabled={assets.params.length === 0}
          className="burp-btn text-xs py-0.5 flex items-center gap-1 disabled:opacity-40 ml-auto"
        >
          <Copy size={11} /> Copy Params ({assets.params.length})
        </button>
        <button
          onClick={sendParamsToIntruder}
          disabled={assets.params.length === 0}
          className="burp-btn-accent text-xs py-0.5 px-2 flex items-center gap-1 disabled:opacity-40"
        >
          <Send size={11} /> Params → Intruder
        </button>
        <button
          onClick={async () => {
            const app = getDiscoveryApp()
            if (app.ClearDiscoveredAssets) {
              const seq = ++seqRef.current
              setLoading(false)
              await app.ClearDiscoveredAssets(hostFilter.trim())
              if (seq !== seqRef.current) return
              setAssets({ host: hostFilter.trim(), endpoints: [], params: [], secrets: [] })
              toast('Cleared discovered assets', 'info')
            }
          }}
          className="burp-btn text-xs py-0.5 flex items-center gap-1"
        >
          <Trash2 size={11} /> Clear
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-auto grid grid-cols-1 md:grid-cols-3 gap-3 p-3">
        <div className="bg-burp-panel border border-burp-border rounded flex flex-col min-h-[200px]">
          <div className="px-3 py-1.5 border-b border-burp-border text-xs font-semibold text-burp-text-bright">
            Discovered Parameters ({assets.params.length})
          </div>
          <div className="flex-1 overflow-y-auto p-2 flex flex-wrap gap-1 content-start">
            {assets.params.length === 0 ? (
              <span className="text-xs text-burp-text-muted">Browse through the proxy to harvest JSON/form/query params.</span>
            ) : (
              assets.params.map((p) => (
                <span key={p} className="px-1.5 py-0.5 text-[11px] font-mono rounded bg-burp-bg border border-burp-border text-burp-text">
                  {p}
                </span>
              ))
            )}
          </div>
        </div>

        <div className="bg-burp-panel border border-burp-border rounded flex flex-col min-h-[200px]">
          <div className="px-3 py-1.5 border-b border-burp-border text-xs font-semibold text-burp-text-bright">
            JS-Extracted Routes ({assets.endpoints.length})
          </div>
          <div className="flex-1 overflow-y-auto p-2 space-y-1 font-mono text-[11px]">
            {assets.endpoints.length === 0 ? (
              <span className="text-xs font-sans text-burp-text-muted">No JS routes extracted yet.</span>
            ) : (
              assets.endpoints.map((ep) => (
                <div key={ep} className="truncate text-burp-accent" title={ep}>{ep}</div>
              ))
            )}
          </div>
        </div>

        <div className="bg-burp-panel border border-burp-border rounded flex flex-col min-h-[200px]">
          <div className="px-3 py-1.5 border-b border-burp-border text-xs font-semibold text-burp-text-bright">
            JS Secrets & DOM Sinks ({assets.secrets.length})
          </div>
          <div className="flex-1 overflow-y-auto p-2 space-y-1.5 text-xs">
            {assets.secrets.length === 0 ? (
              <span className="text-burp-text-muted">No client-side secrets or DOM sinks detected yet.</span>
            ) : (
              assets.secrets.map((s, i) => (
                <div key={i} className="p-1.5 rounded bg-burp-bg border border-burp-border">
                  <div className="font-semibold text-orange-300 text-[11px]">{s.type} ({s.severity})</div>
                  <div className="font-mono text-[10px] text-burp-text truncate" title={s.evidence}>{s.evidence}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
