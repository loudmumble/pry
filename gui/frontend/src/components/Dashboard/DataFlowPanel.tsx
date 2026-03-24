import { useEffect, useState, useCallback, useRef } from 'react'
import clsx from 'clsx'
import {
  Activity,
  CheckCircle,
  XCircle,
  RefreshCw,
  Loader2,
  Database,
  Brain,
  Shield,
  Network,
  Radio,
  FileText,
  ArrowRight,
  Clock,
  Users,
} from 'lucide-react'

// ─── Types ───────────────────────────────────────────────────────────────────

interface ServiceStatus {
  name: string
  key: string
  icon: React.ReactNode
  connected: boolean
  loading: boolean
  detail?: string
  error?: string
}

interface DataFlowEvent {
  id: string
  timestamp: Date
  message: string
  source: string
  type: 'push' | 'register' | 'query' | 'error'
}

// ─── Wails bridge helpers ────────────────────────────────────────────────────

function callWails<T>(method: string, ...args: unknown[]): Promise<T> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const w = window as any
  const app = w?.go?.main?.App
  if (!app?.[method]) {
    return Promise.reject(new Error(`Wails method ${method} not available`))
  }
  return app[method](...args)
}

async function checkServiceReachable(method: string, ...args: unknown[]): Promise<{ ok: boolean; detail?: string; error?: string }> {
  try {
    const result = await callWails<unknown>(method, ...args)
    if (typeof result === 'string') {
      try {
        const parsed = JSON.parse(result)
        const count = Array.isArray(parsed) ? parsed.length : undefined
        return { ok: true, detail: count !== undefined ? `${count} items` : undefined }
      } catch {
        return { ok: true, detail: result.slice(0, 60) }
      }
    }
    if (result && typeof result === 'object') {
      return { ok: true }
    }
    return { ok: true }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    if (msg.includes('not available') || msg.includes('not enabled')) {
      return { ok: false, error: 'Not configured' }
    }
    return { ok: false, error: msg.slice(0, 80) }
  }
}

// ─── StatusCard ──────────────────────────────────────────────────────────────

function StatusCard({ svc }: { svc: ServiceStatus }) {
  return (
    <div className="bg-burp-panel border border-burp-border rounded-lg p-3 flex items-start gap-3 min-w-0">
      <div className={clsx('mt-0.5 shrink-0', svc.connected ? 'text-green-400' : 'text-burp-text-muted')}>
        {svc.icon}
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold text-burp-text-bright">{svc.name}</span>
          {svc.loading ? (
            <Loader2 size={10} className="animate-spin text-burp-text-muted" />
          ) : svc.connected ? (
            <CheckCircle size={10} className="text-green-400" />
          ) : (
            <XCircle size={10} className="text-red-400" />
          )}
        </div>
        <div className="text-[10px] text-burp-text-muted mt-0.5 truncate">
          {svc.loading ? 'Checking...' : svc.connected ? (svc.detail || 'Connected') : (svc.error || 'Disconnected')}
        </div>
      </div>
    </div>
  )
}

// ─── EventFeed ───────────────────────────────────────────────────────────────

function EventFeed({ events }: { events: DataFlowEvent[] }) {
  const typeColors: Record<string, string> = {
    push: 'text-green-400',
    register: 'text-blue-400',
    query: 'text-burp-accent',
    error: 'text-red-400',
  }

  return (
    <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
      <div className="section-header flex items-center gap-2">
        <Activity size={12} className="text-burp-accent" />
        <span>Recent Data Flow Events</span>
        <span className="text-burp-text-muted text-xs font-normal ml-auto">{events.length} events</span>
      </div>
      <div className="flex-1 overflow-y-auto max-h-64">
        {events.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-8 gap-1 text-burp-text-muted text-xs">
            <Network size={16} className="opacity-30" />
            <span>No data flow events yet</span>
          </div>
        ) : (
          <div className="divide-y divide-burp-border/30">
            {events.map((evt) => (
              <div key={evt.id} className="px-3 py-1.5 flex items-start gap-2 text-xs hover:bg-burp-selected/40 transition-colors">
                <ArrowRight size={10} className={clsx('mt-0.5 shrink-0', typeColors[evt.type] || 'text-burp-text-muted')} />
                <span className="flex-1 text-burp-text min-w-0 break-words">{evt.message}</span>
                <span className="text-[10px] text-burp-text-muted font-mono shrink-0 ml-2">
                  {evt.timestamp.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

// ─── DataFlowPanel ───────────────────────────────────────────────────────────

export function DataFlowPanel() {
  const [services, setServices] = useState<ServiceStatus[]>([
    { name: 'Sidekick', key: 'sidekick', icon: <Database size={16} />, connected: false, loading: true },
    { name: 'Athena', key: 'athena', icon: <Brain size={16} />, connected: false, loading: true },
    { name: 'Agora', key: 'agora', icon: <Users size={16} />, connected: false, loading: true },
    { name: 'Sentinel', key: 'sentinel', icon: <Shield size={16} />, connected: false, loading: true },
    { name: 'Burrow', key: 'burrow', icon: <Network size={16} />, connected: false, loading: true },
    { name: 'SysReptor', key: 'sysreptor', icon: <FileText size={16} />, connected: false, loading: true },
  ])
  const [events, setEvents] = useState<DataFlowEvent[]>([])
  const [refreshing, setRefreshing] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const eventIdCounter = useRef(0)

  const addEvent = useCallback((message: string, source: string, type: DataFlowEvent['type']) => {
    const id = `evt-${++eventIdCounter.current}`
    setEvents((prev) => [{ id, timestamp: new Date(), message, source, type }, ...prev].slice(0, 20))
  }, [])

  const updateService = useCallback((key: string, update: Partial<ServiceStatus>) => {
    setServices((prev) => prev.map((s) => (s.key === key ? { ...s, ...update } : s)))
  }, [])

  const refreshStatuses = useCallback(async () => {
    setRefreshing(true)

    // Mark all loading
    setServices((prev) => prev.map((s) => ({ ...s, loading: true })))

    // Check Sidekick via SidekickQueryVulns (empty query just tests connectivity)
    checkServiceReachable('SidekickQueryVulns', '127.0.0.1').then((r) => {
      updateService('sidekick', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
    })

    // Check Athena via AthenaSearch
    checkServiceReachable('AthenaSearch', 'test').then((r) => {
      updateService('athena', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
    })

    // Check Agora via AgoraListAgents
    checkServiceReachable('AgoraListAgents').then((r) => {
      updateService('agora', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
      if (r.ok) {
        addEvent('Agora reachable — agents list fetched', 'agora', 'query')
      }
    })

    // Check Burrow via BurrowStatus
    checkServiceReachable('BurrowStatus').then((r) => {
      updateService('burrow', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
    })

    // Check Sentinel — no direct Wails method, check via Agora task status or mark as config-based
    // Sentinel is a separate process; we check if Agora knows about it
    checkServiceReachable('AgoraListAgents').then((r) => {
      if (r.ok && typeof r.detail === 'string') {
        try {
          // If agents list contains sentinel-monitor, it's registered
          const hasSentinel = r.detail.includes('sentinel')
          updateService('sentinel', {
            connected: hasSentinel,
            loading: false,
            detail: hasSentinel ? 'Registered in Agora' : 'Not registered',
            error: hasSentinel ? undefined : 'Not registered in Agora',
          })
        } catch {
          updateService('sentinel', { connected: false, loading: false, error: 'Check failed' })
        }
      } else {
        updateService('sentinel', { connected: false, loading: false, error: r.error || 'Agora unavailable' })
      }
    })

    // SysReptor — no direct Wails method yet, check via TLS status as proxy
    checkServiceReachable('TLSStatus').then((r) => {
      updateService('sysreptor', { connected: false, loading: false, error: 'Not yet integrated' })
    })

    setLastRefresh(new Date())
    setRefreshing(false)
  }, [updateService, addEvent])

  // Initial check + polling
  useEffect(() => {
    refreshStatuses()
    pollRef.current = setInterval(refreshStatuses, 30000)
    return () => {
      if (pollRef.current) clearInterval(pollRef.current)
    }
  }, [refreshStatuses])

  // Register all agents in Agora
  const handleRegisterAll = useCallback(async () => {
    try {
      addEvent('Registering all agents in Agora...', 'agora', 'register')
      const result = await callWails<Record<string, unknown>>('AgoraRegisterAll')
      if (result) {
        for (const [agent, res] of Object.entries(result)) {
          const r = res as Record<string, unknown>
          if (r.error) {
            addEvent(`Failed to register ${agent}: ${r.error}`, 'agora', 'error')
          } else {
            addEvent(`Agent registered in Agora: ${agent}`, 'agora', 'register')
          }
        }
      }
      // Refresh after registration
      setTimeout(refreshStatuses, 1000)
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      addEvent(`Agora registration failed: ${msg}`, 'agora', 'error')
    }
  }, [addEvent, refreshStatuses])

  const connectedCount = services.filter((s) => s.connected).length

  return (
    <div className="h-full overflow-y-auto p-4 space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-bold text-burp-text-bright flex items-center gap-2">
            <Radio size={16} className="text-burp-accent" />
            Ecosystem Data Flow
          </h2>
          <p className="text-[10px] text-burp-text-muted mt-0.5">
            {connectedCount}/{services.length} services connected
            {lastRefresh && (
              <span className="ml-2">
                <Clock size={8} className="inline mr-0.5" />
                Last check: {lastRefresh.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
              </span>
            )}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleRegisterAll}
            className="burp-btn text-[11px] px-2.5 py-1 flex items-center gap-1.5"
          >
            <Users size={11} />
            Register All in Agora
          </button>
          <button
            onClick={refreshStatuses}
            disabled={refreshing}
            className="burp-btn text-[11px] px-2.5 py-1 flex items-center gap-1.5"
          >
            <RefreshCw size={11} className={clsx(refreshing && 'animate-spin')} />
            Refresh
          </button>
        </div>
      </div>

      {/* Connection Status Grid */}
      <div className="grid grid-cols-2 xl:grid-cols-3 gap-3">
        {services.map((svc) => (
          <StatusCard key={svc.key} svc={svc} />
        ))}
      </div>

      {/* Activity Feed + Auto-sync Status */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Event Feed — 2/3 width */}
        <div className="xl:col-span-2">
          <EventFeed events={events} />
        </div>

        {/* Auto-sync Status — 1/3 width */}
        <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
          <div className="section-header flex items-center gap-2">
            <RefreshCw size={12} className="text-burp-accent" />
            <span>Auto-Sync Settings</span>
          </div>
          <div className="p-3 space-y-3">
            <SyncToggle
              label="Auto-push findings to Sidekick"
              description="Scanner findings auto-forwarded to knowledge base"
              enabled={services.find((s) => s.key === 'sidekick')?.connected || false}
            />
            <SyncToggle
              label="Auto-investigate high severity"
              description="AI agent auto-investigates High+ findings"
              enabled={false}
            />
            <SyncToggle
              label="Auto-push to SysReptor"
              description="Findings auto-exported to report templates"
              enabled={false}
            />
          </div>
          <div className="px-3 py-2 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted">
            Configure integrations in Settings &gt; Toolchain
          </div>
        </div>
      </div>
    </div>
  )
}

// ─── SyncToggle ──────────────────────────────────────────────────────────────

function SyncToggle({ label, description, enabled }: { label: string; description: string; enabled: boolean }) {
  return (
    <div className="flex items-center gap-3">
      <div className={clsx(
        'w-7 h-4 rounded-full relative transition-colors cursor-default shrink-0',
        enabled ? 'bg-green-600' : 'bg-burp-border'
      )}>
        <div className={clsx(
          'absolute top-0.5 w-3 h-3 rounded-full bg-white transition-transform',
          enabled ? 'left-3.5' : 'left-0.5'
        )} />
      </div>
      <div className="min-w-0">
        <div className="text-xs text-burp-text-bright">{label}</div>
        <div className="text-[10px] text-burp-text-muted">{description}</div>
      </div>
    </div>
  )
}
