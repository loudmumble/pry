import { useMemo, useEffect, useState } from 'react'
import { Shield, Activity, ScanSearch, Puzzle, RotateCcw, Play, Search, AlertTriangle, Info, XCircle, Trash2, FolderOpen, FolderPlus, Save, X } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useScannerStore } from '../../store/scannerStore'
import { useExtensionStore } from '../../store/extensionStore'
import { useAlertStore } from '../../store/alertStore'
import { useProjectStore } from '../../store/projectStore'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { SeverityBadge } from '../Common/SeverityBadge'
import { format } from 'date-fns'
import clsx from 'clsx'

// ─── Stat Card ────────────────────────────────────────────────────────────────

function StatCard({
  icon,
  label,
  value,
  sub,
  color = 'text-burp-accent',
}: {
  icon: React.ReactNode
  label: string
  value: string | number
  sub?: string
  color?: string
}) {
  return (
    <div className="bg-burp-panel border border-burp-border rounded-lg p-4 flex items-start gap-3">
      <div className={clsx('mt-0.5', color)}>{icon}</div>
      <div>
        <div className="text-xs text-burp-text-muted mb-0.5">{label}</div>
        <div className="text-xl font-bold text-burp-text-bright font-mono">{value}</div>
        {sub && <div className="text-xs text-burp-text-muted mt-0.5">{sub}</div>}
      </div>
    </div>
  )
}

// ─── Request chart ────────────────────────────────────────────────────────────

function RequestChart({ history }: { history: Array<{ timestamp: string; count: number }> }) {
  const maxY = Math.max(...history.map((h) => h.count), 1)
  const width = 100
  const height = 40
  const points = history.map((h, i) => {
    const x = (i / Math.max(history.length - 1, 1)) * width
    const y = height - (h.count / maxY) * height
    return `${x},${y}`
  })

  if (history.length < 2) {
    return (
      <div className="h-10 flex items-center text-xs text-burp-text-muted">
        Not enough data for chart
      </div>
    )
  }

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-12" preserveAspectRatio="none">
      <defs>
        <linearGradient id="chartGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#e8612c" stopOpacity="0.4" />
          <stop offset="100%" stopColor="#e8612c" stopOpacity="0" />
        </linearGradient>
      </defs>
      <polyline
        points={points.join(' ')}
        fill="none"
        stroke="#e8612c"
        strokeWidth="1.5"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  )
}

// ─── Dashboard ────────────────────────────────────────────────────────────────

export function Dashboard() {
  const { history, status, startProxy } = useProxyStore()
  const { findings } = useScannerStore()
  const { extensions } = useExtensionStore()
  const { projectInfo: currentProject, createProject, openProject, closeProject } = useProjectStore()
  const [projectPath, setProjectPath] = useState('')
  const [projectName, setProjectName] = useState('')

  const { alerts, addAlert, clearAlerts } = useAlertStore()
  const proxyError = useProxyStore((s) => s.error)
  const scannerError = useScannerStore((s) => s.error)

  useEffect(() => {
    if (proxyError) {
      addAlert({ type: 'error', title: 'Proxy Error', detail: proxyError })
    }
  }, [proxyError, addAlert])

  useEffect(() => {
    if (scannerError) {
      addAlert({ type: 'error', title: 'Scanner Error', detail: scannerError })
    }
  }, [scannerError, addAlert])

  const recentHistory = (history || []).slice(0, 10)

  // Build request rate data (last 60 requests bucketed)
  const rateData = useMemo(() => {
    const last60 = (history || []).slice(0, 60).reverse()
    const buckets: Array<{ timestamp: string; count: number }> = []
    for (let i = 0; i < last60.length; i++) {
      buckets.push({ timestamp: String(last60[i].timestamp), count: i + 1 })
    }
    return buckets
  }, [history])

  const findingsBySeverity = useMemo(() => {
    const map: Record<string, number> = {}
    for (const f of (findings || [])) {
      const sev = f.severity.toLowerCase()
      map[sev] = (map[sev] || 0) + 1
    }
    return map
  }, [findings])

  const enabledExtensions = (extensions || []).filter((e) => e.enabled).length

  // Most recent 50 findings for live feed
  const liveFeed = useMemo(() => (findings || []).slice(0, 50), [findings])

  return (
    <div className="h-full overflow-y-auto p-4 space-y-5">
      {/* Stat cards */}
      <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
        <StatCard
          icon={<Activity size={20} />}
          label="Total Requests"
          value={status?.request_count?.toLocaleString() ?? '0'}
          sub={status?.running ? `Proxy on :${status?.port}` : 'Proxy stopped'}
          color="text-burp-accent"
        />
        <StatCard
          icon={<Shield size={20} />}
          label="Intercepted"
          value={history.filter((h) => h.is_intercepted).length}
          sub={status?.intercept_enabled ? 'Intercept ON' : 'Intercept OFF'}
          color="text-burp-method-get"
        />
        <StatCard
          icon={<ScanSearch size={20} />}
          label="Findings"
          value={findings.length}
          sub={`${findingsBySeverity['high'] || 0} High, ${findingsBySeverity['medium'] || 0} Med`}
          color="text-burp-method-delete"
        />
        <StatCard
          icon={<Puzzle size={20} />}
          label="Extensions"
          value={enabledExtensions}
          sub={`${extensions.length} total loaded`}
          color="text-burp-method-patch"
        />
      </div>

      <div className="bg-burp-panel border border-burp-border rounded-lg p-4">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-burp-text-bright flex items-center gap-2">
            <FolderOpen size={14} className="text-burp-accent" />
            Project
          </h3>
          {currentProject && (
            <div className="flex items-center gap-2">
              <span className="text-xs text-burp-text-muted font-mono">{currentProject.path}</span>
              <button onClick={() => closeProject()} className="text-burp-text-muted hover:text-burp-method-delete p-1" title="Close project">
                <X size={12} />
              </button>
            </div>
          )}
        </div>
        {currentProject ? (
          <div className="grid grid-cols-3 gap-4 text-xs">
            <div>
              <span className="text-burp-text-muted">Name</span>
              <div className="font-mono text-burp-text-bright">{currentProject.name}</div>
            </div>
            <div>
              <span className="text-burp-text-muted">Entries</span>
              <div className="font-mono text-burp-text-bright">{currentProject.entry_count.toLocaleString()}</div>
            </div>
            <div>
              <span className="text-burp-text-muted">Created</span>
              <div className="font-mono text-burp-text-bright">
                {currentProject.created_at ? (() => { try { return new Date(currentProject.created_at).toLocaleDateString() } catch { return '—' } })() : '—'}
              </div>
            </div>
          </div>
        ) : (
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[200px]">
              <label className="block text-xs text-burp-text-muted mb-1">Project path</label>
              <input
                value={projectPath}
                onChange={(e) => setProjectPath(e.target.value)}
                placeholder="~/.proteus/projects/my-project.proteus"
                className="burp-input w-full text-xs"
              />
            </div>
            <div className="min-w-[120px]">
              <label className="block text-xs text-burp-text-muted mb-1">Name</label>
              <input
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder="My Project"
                className="burp-input w-full text-xs"
              />
            </div>
            <button
              onClick={() => { if (projectPath && projectName) createProject(projectPath, projectName) }}
              disabled={!projectPath || !projectName}
              className="burp-btn-accent text-xs py-1.5 flex items-center gap-1.5"
            >
              <FolderPlus size={12} /> New
            </button>
            <button
              onClick={() => { if (projectPath) openProject(projectPath) }}
              disabled={!projectPath}
              className="burp-btn text-xs py-1.5 flex items-center gap-1.5"
            >
              <FolderOpen size={12} /> Open
            </button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 bg-burp-panel border border-burp-border rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-burp-text-bright">Request Activity</h3>
            <span className="text-xs text-burp-text-muted">Last {rateData.length} requests</span>
          </div>
          <RequestChart history={rateData} />
          <div className="mt-2 flex items-center gap-4 text-xs text-burp-text-muted">
            <span>2xx: <span className="text-burp-status-2xx">{history.filter(h => h.response_status >= 200 && h.response_status < 300).length}</span></span>
            <span>3xx: <span className="text-burp-status-3xx">{history.filter(h => h.response_status >= 300 && h.response_status < 400).length}</span></span>
            <span>4xx: <span className="text-burp-status-4xx">{history.filter(h => h.response_status >= 400 && h.response_status < 500).length}</span></span>
            <span>5xx: <span className="text-burp-status-5xx">{history.filter(h => h.response_status >= 500).length}</span></span>
          </div>
        </div>

        {/* Scanner findings summary */}
        <div className="bg-burp-panel border border-burp-border rounded-lg p-4">
          <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Scanner Findings</h3>
          {findings.length === 0 ? (
            <div className="text-xs text-burp-text-muted text-center py-4">No findings yet</div>
          ) : (
            <div className="space-y-2">
              {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
                const count = findingsBySeverity[sev] || 0
                const pct = findings.length > 0 ? (count / findings.length) * 100 : 0
                if (count === 0) return null
                return (
                  <div key={sev}>
                    <div className="flex items-center justify-between mb-1">
                      <SeverityBadge severity={sev} />
                      <span className="text-xs font-mono text-burp-text-muted">{count}</span>
                    </div>
                    <div className="h-1.5 bg-burp-bg border border-burp-border rounded-full overflow-hidden">
                      <div
                        className={clsx(
                          'h-full rounded-full transition-all',
                          sev === 'critical' ? 'bg-red-400' :
                          sev === 'high' ? 'bg-burp-severity-high' :
                          sev === 'medium' ? 'bg-burp-severity-medium' :
                          sev === 'low' ? 'bg-burp-severity-low' : 'bg-burp-text-muted'
                        )}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {/* Recent activity */}
        <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
          <div className="section-header">Recent Requests</div>
          <div className="overflow-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="bg-burp-sidebar">
                <tr>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Method</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Host</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Status</th>
                  <th className="text-right px-3 py-1.5 text-burp-text-muted font-medium">Time</th>
                </tr>
              </thead>
              <tbody>
                {recentHistory.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="text-center py-6 text-burp-text-muted">
                      No requests captured yet
                    </td>
                  </tr>
                ) : (
                  recentHistory.map((entry) => (
                    <tr key={entry.id} className="border-t border-burp-border/30 hover:bg-burp-selected/40 transition-colors">
                      <td className="px-3 py-1.5">
                        <MethodBadge method={entry.method} />
                      </td>
                      <td className="px-3 py-1.5 text-burp-text truncate max-w-[150px]">{entry.host}</td>
                      <td className="px-3 py-1.5">
                        <StatusBadge status={entry.response_status} />
                      </td>
                      <td className="px-3 py-1.5 text-right text-burp-text-muted font-mono">
                        {entry.timestamp ? (
                          (() => { try { return format(new Date(entry.timestamp as string), 'HH:mm:ss') } catch { return '—' } })()
                        ) : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Quick actions */}
        <div className="bg-burp-panel border border-burp-border rounded-lg p-4">
          <h3 className="text-sm font-semibold text-burp-text-bright mb-4">Quick Actions</h3>
          <div className="grid grid-cols-2 gap-3">
            <button
              onClick={() => !status?.running && startProxy(status?.addr || '127.0.0.1', status?.port || 8888)}
              className={clsx(
                'flex flex-col items-center gap-2 p-4 rounded-lg border text-xs font-medium transition-all',
                status?.running
                  ? 'bg-green-950/30 border-green-800 text-green-300 cursor-default'
                  : 'bg-burp-selected border-burp-border text-burp-text hover:border-burp-accent hover:text-burp-accent'
              )}
            >
              <Play size={20} />
              {status?.running ? 'Proxy Running' : 'Start Proxy'}
            </button>
            <button className="flex flex-col items-center gap-2 p-4 rounded-lg border border-burp-border bg-burp-selected text-burp-text hover:border-burp-accent hover:text-burp-accent transition-all text-xs font-medium">
              <RotateCcw size={20} />
              Open Repeater
            </button>
            <button className="flex flex-col items-center gap-2 p-4 rounded-lg border border-burp-border bg-burp-selected text-burp-text hover:border-burp-accent hover:text-burp-accent transition-all text-xs font-medium">
              <Search size={20} />
              Scan URL
            </button>
            <button className="flex flex-col items-center gap-2 p-4 rounded-lg border border-burp-border bg-burp-selected text-burp-text hover:border-burp-accent hover:text-burp-accent transition-all text-xs font-medium">
              <ScanSearch size={20} />
              View Findings
            </button>
          </div>
        </div>
      </div>

      {/* ── Live Findings Feed + Alerts Panel ── */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        {/* Live Findings Feed — 2/3 width */}
        <div className="xl:col-span-2 bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
          <div className="section-header flex items-center justify-between">
            <span>Live Findings Feed</span>
            <span className="text-burp-text-muted text-xs font-normal">
              {liveFeed.length} / {findings.length} findings
            </span>
          </div>
          <div className="flex-1 overflow-y-auto max-h-64">
            {liveFeed.length === 0 ? (
              <div className="flex items-center justify-center py-8 text-burp-text-muted text-xs">
                No scanner findings yet — start a scan to see results here
              </div>
            ) : (
              <table className="w-full text-xs border-collapse">
                <thead className="bg-burp-sidebar sticky top-0">
                  <tr>
                    <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-20">Severity</th>
                    <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Check</th>
                    <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">URL</th>
                  </tr>
                </thead>
                <tbody>
                  {liveFeed.map((finding, i) => (
                    <tr
                      key={i}
                      className="border-t border-burp-border/30 hover:bg-burp-selected/40 transition-colors cursor-pointer"
                      onClick={() => useScannerStore.getState().setSelectedFinding(finding)}
                    >
                      <td className="px-3 py-1.5">
                        <SeverityBadge severity={finding.severity} />
                      </td>
                      <td className="px-3 py-1.5 text-burp-text font-medium truncate max-w-[160px]">
                        {finding.check_name}
                      </td>
                      <td className="px-3 py-1.5 text-burp-text-muted font-mono truncate max-w-[220px]" title={finding.url}>
                        {finding.url}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Alerts Panel — 1/3 width */}
        <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
          <div className="section-header flex items-center justify-between">
            <span>System Alerts</span>
            {alerts.length > 0 && (
              <button
                onClick={() => clearAlerts()}
                className="flex items-center gap-1 text-xs text-burp-text-muted hover:text-burp-text transition-colors font-normal"
                title="Clear all alerts"
              >
                <Trash2 size={11} />
                Clear
              </button>
            )}
          </div>

          <div className="flex-1 overflow-y-auto max-h-64">
            {alerts.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-8 gap-2 text-burp-text-muted text-xs">
                <Info size={20} className="opacity-40" />
                <span>No alerts</span>
              </div>
            ) : (
              <div className="divide-y divide-burp-border/30">
                {alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className={clsx(
                      'flex items-start gap-2 px-3 py-2 text-xs',
                      alert.type === 'error' && 'bg-red-950/20',
                      alert.type === 'warning' && 'bg-yellow-950/20',
                      alert.type === 'info' && 'bg-blue-950/20'
                    )}
                  >
                    <div className="shrink-0 mt-0.5">
                      {alert.type === 'error' && <XCircle size={13} className="text-red-400" />}
                      {alert.type === 'warning' && <AlertTriangle size={13} className="text-yellow-400" />}
                      {alert.type === 'info' && <Info size={13} className="text-blue-400" />}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div
                        className={clsx(
                          'font-medium leading-tight',
                          alert.type === 'error' && 'text-red-300',
                          alert.type === 'warning' && 'text-yellow-300',
                          alert.type === 'info' && 'text-blue-300'
                        )}
                      >
                        {alert.title}{alert.detail ? `: ${alert.detail}` : ''}
                      </div>
                      <div className="text-burp-text-muted font-mono mt-0.5">
                        {format(alert.timestamp, 'HH:mm:ss')}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
