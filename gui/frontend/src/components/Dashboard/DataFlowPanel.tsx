import { useEffect, useState, useCallback, useRef } from 'react'
import clsx from 'clsx'
import {
  CheckCircle, XCircle, RefreshCw, Loader2, Database, Brain, Shield,
  Network, Radio, FileText, ArrowRight, Clock, Users, Settings, Save,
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
  type: 'push' | 'register' | 'query' | 'error' | 'config'
}

interface ToolchainConfig {
  burrow_binary: string
  burrow_api_url: string
  wraith_url: string
  scry_url: string
  sidekick: { enabled: boolean; base_url: string; engagement_id: string }
  athena: { enabled: boolean; base_url: string }
  marshald: { enabled: boolean; base_url: string }
}

// ─── Wails bridge ────────────────────────────────────────────────────────────

interface WailsWindow extends Window {
  go?: {
    main?: {
      App?: Record<string, (...args: unknown[]) => Promise<unknown>>  // eslint-disable-line @typescript-eslint/no-redundant-type-constituents
    }
  }
}

function callWails<T>(method: string, ...args: unknown[]): Promise<T> {
  const w = window as WailsWindow
  const app = w?.go?.main?.App
  if (!app?.[method]) return Promise.reject(new Error(`${method} not available`))
  return app[method](...args).then(r => r as T)
}

async function checkService(method: string, ...args: unknown[]): Promise<{ ok: boolean; detail?: string; error?: string }> {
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
      return { ok: true, detail: JSON.stringify(result).slice(0, 60) }
    }
    return { ok: true }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err)
    return { ok: false, error: msg.includes('not available') ? 'Not configured' : msg.slice(0, 80) }
  }
}

// ─── Components ──────────────────────────────────────────────────────────────

function StatusCard({ svc }: { svc: ServiceStatus }) {
  return (
    <div className={clsx(
      'bg-burp-panel border rounded-lg p-3 flex items-start gap-3 transition-colors',
      svc.connected ? 'border-green-800/50' : 'border-burp-border'
    )}>
      <div className={clsx('mt-0.5', svc.connected ? 'text-green-400' : 'text-burp-text-muted')}>{svc.icon}</div>
      <div className="flex-1 min-w-0">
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
        <div className="text-[10px] text-burp-text-muted truncate mt-0.5">
          {svc.loading ? 'Checking...' : svc.connected ? (svc.detail || 'Connected') : (svc.error || 'Offline')}
        </div>
      </div>
    </div>
  )
}

function EventFeed({ events }: { events: DataFlowEvent[] }) {
  const typeColors: Record<string, string> = {
    push: 'text-blue-400', register: 'text-green-400', query: 'text-burp-accent', error: 'text-red-400', config: 'text-yellow-400',
  }
  return (
    <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
      <div className="section-header flex items-center gap-2">
        <Radio size={12} className="text-burp-accent" />
        <span>Activity Feed</span>
        <span className="ml-auto text-[10px] text-burp-text-muted">{events.length} events</span>
      </div>
      <div className="flex-1 overflow-y-auto max-h-48">
        {events.length === 0 ? (
          <div className="p-3 text-xs text-burp-text-muted text-center">No events yet — refresh to check services</div>
        ) : events.map((evt) => (
          <div key={evt.id} className="px-3 py-1.5 flex items-start gap-2 text-xs hover:bg-burp-selected/40">
            <ArrowRight size={10} className={clsx('mt-0.5 shrink-0', typeColors[evt.type])} />
            <span className="flex-1 text-burp-text break-words">{evt.message}</span>
            <span className="text-[10px] text-burp-text-muted font-mono shrink-0">
              {evt.timestamp.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

// ─── DataFlowPanel ───────────────────────────────────────────────────────────

const DEFAULT_CONFIG: ToolchainConfig = {
  burrow_binary: 'burrow',
  burrow_api_url: 'http://localhost:9203',
  wraith_url: 'http://localhost:9208',
  scry_url: 'http://localhost:9210',
  sidekick: { enabled: false, base_url: 'http://localhost:9303', engagement_id: '' },
  athena: { enabled: false, base_url: 'http://localhost:9304' },
  marshald: { enabled: false, base_url: 'http://localhost:9010' },
}

export function DataFlowPanel() {
  const [services, setServices] = useState<ServiceStatus[]>([
    { name: 'Sidekick', key: 'sidekick', icon: <Database size={16} />, connected: false, loading: true },
    { name: 'Athena', key: 'athena', icon: <Brain size={16} />, connected: false, loading: true },
    { name: 'Marshald', key: 'marshald', icon: <Users size={16} />, connected: false, loading: true },
    { name: 'Sentinel', key: 'sentinel', icon: <Shield size={16} />, connected: false, loading: true },
    { name: 'Burrow', key: 'burrow', icon: <Network size={16} />, connected: false, loading: true },
    { name: 'SysReptor', key: 'sysreptor', icon: <FileText size={16} />, connected: false, loading: true },
  ])
  const [events, setEvents] = useState<DataFlowEvent[]>([])
  const [refreshing, setRefreshing] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null)
  const [showConfig, setShowConfig] = useState(false)
  const [config, setConfig] = useState<ToolchainConfig>(DEFAULT_CONFIG)
  const [configSaving, setConfigSaving] = useState(false)
  const [autoInvestigate, setAutoInvestigate] = useState('')
  const [sysReptorConfig, setSysReptorConfig] = useState({ enabled: false, base_url: '', api_token: '', project_id: '' })
  const [sysReptorSaving, setSysReptorSaving] = useState(false)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const eventIdCounter = useRef(0)

  const addEvent = useCallback((message: string, source: string, type: DataFlowEvent['type']) => {
    const id = `evt-${++eventIdCounter.current}`
    setEvents((prev) => [{ id, timestamp: new Date(), message, source, type }, ...prev].slice(0, 30))
  }, [])

  const updateService = useCallback((key: string, update: Partial<ServiceStatus>) => {
    setServices((prev) => prev.map((s) => (s.key === key ? { ...s, ...update } : s)))
  }, [])

  // Load config on mount
  useEffect(() => {
    callWails<ToolchainConfig>('GetToolchainConfig').then((cfg) => {
      if (cfg) setConfig({ ...DEFAULT_CONFIG, ...cfg })
    }).catch(() => {})

    callWails<string>('GetAutoInvestigateSeverity').then((sev) => {
      if (sev) setAutoInvestigate(sev)
    }).catch(() => {})

    callWails<{ enabled: boolean; base_url: string; api_token: string; project_id: string }>('GetSysReptorConfig').then((cfg) => {
      if (cfg) setSysReptorConfig(cfg)
    }).catch(() => {})
  }, [])

  const saveConfig = useCallback(async () => {
    setConfigSaving(true)
    try {
      await callWails('SetToolchainConfig', config)
      addEvent('Toolchain configuration saved', 'config', 'config')
    } catch (err) {
      addEvent(`Config save failed: ${err instanceof Error ? err.message : String(err)}`, 'config', 'error')
    }
    setConfigSaving(false)
  }, [config, addEvent])

  const refreshStatuses = useCallback(async () => {
    setRefreshing(true)
    setServices((prev) => prev.map((s) => ({ ...s, loading: true })))

    // Sidekick — use configured URL, not hardcoded localhost
    checkService('SidekickQueryVulns', config.sidekick.base_url?.replace(/https?:\/\//, '').split(':')[0] || '127.0.0.1').then((r) => {
      updateService('sidekick', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
    })

    // Athena
    checkService('AthenaSearch', 'health').then((r) => {
      updateService('athena', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
    })

    // Marshald
    checkService('MarshaldListAgents').then((r) => {
      updateService('marshald', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
      if (r.ok) addEvent('Marshald reachable', 'marshald', 'query')
    })

    // Burrow
    checkService('BurrowStatus').then((r) => {
      updateService('burrow', { connected: r.ok, loading: false, detail: r.ok ? r.detail : undefined, error: r.error })
    })

    // Sentinel — check via Marshald registration
    checkService('MarshaldListAgents').then((r) => {
      const hasSentinel = r.ok && typeof r.detail === 'string' && r.detail.includes('sentinel')
      updateService('sentinel', {
        connected: hasSentinel, loading: false,
        detail: hasSentinel ? 'Registered in Marshald' : undefined,
        error: hasSentinel ? undefined : r.ok ? 'Not registered in Marshald' : (r.error || 'Marshald unavailable'),
      })
    })

    // SysReptor — uses dedicated health check method
    callWails<Record<string, unknown>>('SysReptorHealthCheck').then((result) => {
      const connected = result?.connected === true
      const detail = typeof result?.detail === 'string' ? result.detail : undefined
      const error = typeof result?.error === 'string' ? result.error : (connected ? undefined : 'Not configured')
      updateService('sysreptor', { connected, loading: false, detail, error })
    }).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err)
      updateService('sysreptor', { connected: false, loading: false, error: msg.includes('not available') ? 'Not configured' : msg })
    })

    setLastRefresh(new Date())
    setRefreshing(false)
  }, [updateService, addEvent, config])

  useEffect(() => {
    refreshStatuses()
    pollRef.current = setInterval(refreshStatuses, 30000)
    return () => { if (pollRef.current) clearInterval(pollRef.current) }
  }, [refreshStatuses])

  const handleRegisterAll = useCallback(async () => {
    try {
      addEvent('Registering all agents in Marshald...', 'marshald', 'register')
      const result = await callWails<Record<string, unknown>>('MarshaldRegisterAll')
      if (result) {
        for (const [agent, res] of Object.entries(result)) {
          const r = res as Record<string, unknown>
          addEvent(r.error ? `Failed: ${agent}: ${r.error}` : `Registered: ${agent}`, 'marshald', r.error ? 'error' : 'register')
        }
      }
      setTimeout(refreshStatuses, 1000)
    } catch (err) {
      addEvent(`Marshald registration failed: ${err instanceof Error ? err.message : String(err)}`, 'marshald', 'error')
    }
  }, [addEvent, refreshStatuses])

  const toggleAutoInvestigate = useCallback(async () => {
    const newSev = autoInvestigate === 'high' ? '' : 'high'
    try {
      await callWails('SetAutoInvestigateSeverity', newSev)
      setAutoInvestigate(newSev)
      addEvent(newSev ? `Auto-investigate enabled: ${newSev}+ severity` : 'Auto-investigate disabled', 'ai', 'config')
    } catch (err) {
      addEvent(`Failed: ${err instanceof Error ? err.message : String(err)}`, 'ai', 'error')
    }
  }, [autoInvestigate, addEvent])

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
            {lastRefresh && <span className="ml-2"><Clock size={8} className="inline mr-0.5" />
              {lastRefresh.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            </span>}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={handleRegisterAll} className="burp-btn text-[11px] px-2.5 py-1 flex items-center gap-1.5">
            <Users size={11} /> Register All
          </button>
          <button onClick={() => setShowConfig(!showConfig)}
            className={clsx('burp-btn text-[11px] px-2.5 py-1 flex items-center gap-1.5', showConfig && 'text-burp-accent border-burp-accent/50')}>
            <Settings size={11} /> Config
          </button>
          <button onClick={refreshStatuses} disabled={refreshing} className="burp-btn text-[11px] px-2.5 py-1 flex items-center gap-1.5">
            <RefreshCw size={11} className={clsx(refreshing && 'animate-spin')} /> Refresh
          </button>
        </div>
      </div>

      {/* Configuration Panel */}
      {showConfig && (
        <div className="bg-burp-panel border border-burp-border rounded-lg p-3 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-burp-text-bright">Service Configuration</span>
            <button onClick={saveConfig} disabled={configSaving} className="burp-btn-accent text-[10px] px-2.5 py-1 flex items-center gap-1">
              <Save size={10} /> {configSaving ? 'Saving...' : 'Save'}
            </button>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Burrow API URL</label>
              <input value={config.burrow_api_url} onChange={(e) => setConfig({ ...config, burrow_api_url: e.target.value })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="http://localhost:9203" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Burrow Binary</label>
              <input value={config.burrow_binary} onChange={(e) => setConfig({ ...config, burrow_binary: e.target.value })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="burrow" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Sidekick URL</label>
              <input value={config.sidekick.base_url} onChange={(e) => setConfig({ ...config, sidekick: { ...config.sidekick, base_url: e.target.value } })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="http://localhost:9303" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Athena URL</label>
              <input value={config.athena.base_url} onChange={(e) => setConfig({ ...config, athena: { ...config.athena, base_url: e.target.value } })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="http://localhost:9304" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Marshald URL</label>
              <input value={config.marshald.base_url} onChange={(e) => setConfig({ ...config, marshald: { ...config.marshald, base_url: e.target.value } })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="http://localhost:9010" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Wraith URL</label>
              <input value={config.wraith_url} onChange={(e) => setConfig({ ...config, wraith_url: e.target.value })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="http://localhost:9208" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Scry URL</label>
              <input value={config.scry_url} onChange={(e) => setConfig({ ...config, scry_url: e.target.value })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="http://localhost:9210" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted mb-0.5">Sidekick Engagement ID</label>
              <input value={config.sidekick.engagement_id} onChange={(e) => setConfig({ ...config, sidekick: { ...config.sidekick, engagement_id: e.target.value } })}
                className="burp-input w-full text-xs px-2 py-1" placeholder="default" />
            </div>
          </div>

          {/* SysReptor config */}
          <div className="mt-3 pt-3 border-t border-burp-border">
            <div className="flex items-center gap-2 mb-2">
              <FileText size={12} className="text-burp-accent" />
              <span className="text-xs font-semibold text-burp-text-bright">SysReptor</span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="col-span-2">
                <label className="block text-[10px] text-burp-text-muted mb-0.5">Base URL</label>
                <input value={sysReptorConfig.base_url}
                  onChange={(e) => setSysReptorConfig({ ...sysReptorConfig, base_url: e.target.value })}
                  className="burp-input w-full text-xs px-2 py-1" placeholder="https://sysreptor.local/api/v1" />
              </div>
              <div className="col-span-2">
                <label className="block text-[10px] text-burp-text-muted mb-0.5">API Token</label>
                <input type="password" value={sysReptorConfig.api_token}
                  onChange={(e) => setSysReptorConfig({ ...sysReptorConfig, api_token: e.target.value })}
                  className="burp-input w-full text-xs px-2 py-1" placeholder="sysreptor-api-token" />
              </div>
              <div>
                <label className="block text-[10px] text-burp-text-muted mb-0.5">Project ID</label>
                <input value={sysReptorConfig.project_id}
                  onChange={(e) => setSysReptorConfig({ ...sysReptorConfig, project_id: e.target.value })}
                  className="burp-input w-full text-xs px-2 py-1 font-mono" placeholder="uuid" />
              </div>
              <div className="flex items-end">
                <button
                  disabled={sysReptorSaving}
                  onClick={async () => {
                    setSysReptorSaving(true)
                    try {
                      await callWails('SetSysReptorConfig', sysReptorConfig)
                      addEvent('SysReptor config saved', 'sysreptor', 'config')
                      refreshStatuses()
                    } catch (err) {
                      addEvent(`SysReptor config save failed: ${err instanceof Error ? err.message : String(err)}`, 'sysreptor', 'error')
                    } finally {
                      setSysReptorSaving(false)
                    }
                  }}
                  className="burp-btn-accent text-xs py-1 w-full disabled:opacity-60"
                >
                  {sysReptorSaving ? 'Saving...' : 'Save SysReptor'}
                </button>
              </div>
            </div>
          </div>

          <p className="text-[9px] text-burp-text-muted mt-3">Set remote URLs for services running on other machines. Saved to ~/.pry/toolchain.json.</p>
        </div>
      )}

      {/* Status Grid */}
      <div className="grid grid-cols-2 xl:grid-cols-3 gap-3">
        {services.map((svc) => <StatusCard key={svc.key} svc={svc} />)}
      </div>

      {/* Activity Feed + Auto-sync */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2">
          <EventFeed events={events} />
        </div>

        <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
          <div className="section-header flex items-center gap-2">
            <RefreshCw size={12} className="text-burp-accent" />
            <span>Auto-Sync</span>
          </div>
          <div className="p-3 space-y-3">
            <SyncToggle
              label="Auto-push findings to Sidekick"
              description="Scanner findings forwarded to knowledge base"
              enabled={config.sidekick.enabled}
              onChange={() => {
                const updated = { ...config, sidekick: { ...config.sidekick, enabled: !config.sidekick.enabled } }
                setConfig(updated)
                callWails('SetToolchainConfig', updated).then(() => {
                  addEvent(updated.sidekick.enabled ? 'Sidekick auto-push enabled' : 'Sidekick auto-push disabled', 'sidekick', 'config')
                }).catch(() => {})
              }}
            />
            <SyncToggle
              label="Auto-investigate High+ severity"
              description="AI agent auto-investigates critical/high findings"
              enabled={autoInvestigate === 'high'}
              onChange={toggleAutoInvestigate}
            />
            <SyncToggle
              label="Marshald agent registration"
              description="Auto-register pry in Marshald on startup"
              enabled={config.marshald.enabled}
              onChange={() => {
                const updated = { ...config, marshald: { ...config.marshald, enabled: !config.marshald.enabled } }
                setConfig(updated)
                callWails('SetToolchainConfig', updated).then(() => {
                  addEvent(updated.marshald.enabled ? 'Marshald auto-register enabled' : 'Marshald auto-register disabled', 'marshald', 'config')
                }).catch(() => {})
              }}
            />
            <SyncToggle
              label="Auto-push findings to SysReptor"
              description="Scanner findings forwarded to SysReptor project"
              enabled={sysReptorConfig.enabled}
              onChange={() => {
                const updated = { ...sysReptorConfig, enabled: !sysReptorConfig.enabled }
                setSysReptorConfig(updated)
                callWails('SetSysReptorConfig', updated).then(() => {
                  addEvent(updated.enabled ? 'SysReptor auto-push enabled' : 'SysReptor auto-push disabled', 'sysreptor', 'config')
                  refreshStatuses()
                }).catch(() => {})
              }}
            />
          </div>
          <div className="px-3 py-2 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted">
            Changes auto-saved to toolchain config
          </div>
        </div>
      </div>

      <ToolchainActionsCard />
    </div>
  )
}

function ToolchainActionsCard() {
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [output, setOutput] = useState('')

  const runAction = async (label: string, fn: () => Promise<unknown>) => {
    setBusy(true)
    setOutput('')
    try {
      const res = await fn()
      setOutput(typeof res === 'string' ? res : JSON.stringify(res, null, 2))
    } catch (e) {
      setOutput(`${label} failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="bg-burp-panel border border-burp-border rounded-lg p-3 space-y-2">
      <div className="text-xs font-semibold text-burp-text-bright">Toolchain Quick Actions</div>
      <div className="flex items-center gap-2 flex-wrap">
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="Target host / URL (for TLS Assess or Sidekick Push)..."
          className="burp-input text-xs font-mono flex-1 min-w-[220px]"
        />
        <button
          disabled={busy || !target.trim()}
          onClick={() => void runAction('TLS Assess', () => callWails('TLSAssess', target.trim()))}
          className="burp-btn text-xs py-1 disabled:opacity-40"
        >
          TLS Assess
        </button>
        <button
          disabled={busy}
          onClick={() => void runAction('Burrow Sessions', () => callWails('BurrowListSessions'))}
          className="burp-btn text-xs py-1 disabled:opacity-40"
        >
          Burrow Sessions
        </button>
        <button
          disabled={busy}
          onClick={() => void runAction('Wraith Probes', () => callWails('WraithListProbes'))}
          className="burp-btn text-xs py-1 disabled:opacity-40"
        >
          Wraith Probes
        </button>
        <button
          disabled={busy}
          onClick={() => void runAction('Athena Presets', () => callWails('AthenaLoadPresets'))}
          className="burp-btn text-xs py-1 disabled:opacity-40"
        >
          Athena Presets
        </button>
        <button
          disabled={busy || !target.trim()}
          onClick={() => {
            let host = target.trim()
            if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(host)) {
              try {
                host = new URL(host).hostname
              } catch {
                // fall back to raw input
              }
            }
            let bare = host
            const bracketed = host.match(/^\[([^\]]+)\](?::\d+)?$/)
            if (bracketed) {
              bare = bracketed[1]
            } else if ((host.match(/:/g)?.length ?? 0) === 1) {
              const hostPort = host.match(/^([^:]+):\d+$/)
              if (hostPort) bare = hostPort[1]
            }
            const isIPv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(bare) && bare.split('.').every((o) => Number(o) <= 255)
            let isIPv6 = false
            if (!isIPv4 && bare.includes(':')) {
              try {
                const parsed = new URL(`http://[${bare}]/`)
                isIPv6 = parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
              } catch {
                isIPv6 = false
              }
            }
            const isIP = isIPv4 || isIPv6
            void runAction('Sidekick Push Host', () =>
              callWails('SidekickPushHost', isIP ? bare : '', isIP ? '' : bare),
            )
          }}
          className="burp-btn text-xs py-1 disabled:opacity-40"
        >
          Push Host
        </button>
      </div>
      {output && (
        <pre className="max-h-40 overflow-auto bg-burp-bg border border-burp-border rounded p-2 text-[11px] font-mono text-burp-text whitespace-pre-wrap">
          {output}
        </pre>
      )}
    </div>
  )
}

// ─── SyncToggle ──────────────────────────────────────────────────────────────

function SyncToggle({ label, description, enabled, onChange }: {
  label: string; description: string; enabled: boolean; onChange?: () => void
}) {
  return (
    <div className="flex items-center gap-3 cursor-pointer" onClick={onChange}>
      <div className={clsx(
        'w-7 h-4 rounded-full relative transition-colors shrink-0',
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
