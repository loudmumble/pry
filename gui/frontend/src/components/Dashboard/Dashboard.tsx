import { useMemo, useEffect, useState } from 'react'
import { Shield, Activity, ScanSearch, Puzzle, RotateCcw, Play, Search, AlertTriangle, Info, XCircle, Trash2, FolderOpen, FolderPlus, Save, X, Bell, CheckCheck, ChevronDown, ChevronRight, ExternalLink, ShieldAlert, AlertCircle } from 'lucide-react'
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
  const [projectPath, setProjectPath] = useState('~/.proteus/projects/new-project.pro')
  const [projectName, setProjectName] = useState('New Project')
  const [recentLimit, setRecentLimit] = useState(25)
  const [expandedAlertId, setExpandedAlertId] = useState<string | null>(null)

  const { alerts, addAlert, clearAlerts, unreadCount, markRead, markAllRead, severityFilter, typeFilter, setSeverityFilter, setTypeFilter } = useAlertStore()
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

  const filteredAlerts = useMemo(() => alerts.filter((a) => {
    if (severityFilter !== 'all' && a.severity !== severityFilter) return false
    if (typeFilter !== 'all' && a.type !== typeFilter) return false
    return true
  }), [alerts, severityFilter, typeFilter])

  const recentHistory = useMemo(() => {
    const all = history || []
    return recentLimit === 0 ? all : all.slice(0, recentLimit)
  }, [history, recentLimit])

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
        <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
          <div className="section-header flex items-center justify-between">
            <span>Recent Requests</span>
            <div className="flex items-center gap-1 text-[10px] font-normal">
              <span className="text-burp-text-muted mr-1">Display:</span>
              {[25, 50, 75, 100, 0].map((n) => (
                <button
                  key={n}
                  onClick={() => setRecentLimit(n)}
                  className={clsx(
                    'px-1.5 py-0.5 rounded transition-colors',
                    recentLimit === n ? 'bg-burp-accent text-burp-bg font-bold' : 'text-burp-text-muted hover:text-burp-text'
                  )}
                >
                  {n === 0 ? 'All' : n}
                </button>
              ))}
            </div>
          </div>
          <div className="overflow-y-auto max-h-44">
            <table className="w-full text-xs border-collapse">
              <thead className="bg-burp-sidebar sticky top-0">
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
                    <td colSpan={4} className="text-center py-6 text-burp-text-muted">No requests captured yet</td>
                  </tr>
                ) : (
                  recentHistory.map((entry) => (
                    <tr key={entry.id} className="border-t border-burp-border/30 hover:bg-burp-selected/40 transition-colors">
                      <td className="px-3 py-1.5"><MethodBadge method={entry.method} /></td>
                      <td className="px-3 py-1.5 text-burp-text truncate max-w-[150px]">{entry.host}</td>
                      <td className="px-3 py-1.5"><StatusBadge status={entry.response_status} /></td>
                      <td className="px-3 py-1.5 text-right text-burp-text-muted font-mono">
                        {entry.timestamp ? (() => { try { return format(new Date(entry.timestamp as string), 'HH:mm:ss') } catch { return '—' } })() : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="bg-burp-panel border border-burp-border rounded-lg p-4">
          <h3 className="text-sm font-semibold text-burp-text-bright mb-4">Quick Actions</h3>
          <div className="grid grid-cols-2 gap-3">
            <button
              onClick={() => !status?.running && startProxy(status?.addr || '127.0.0.1', status?.port || 8888)}
              className={clsx(
                'flex flex-col items-center gap-2 p-4 rounded-lg border text-xs font-medium transition-all',
                status?.running ? 'bg-green-950/30 border-green-800 text-green-300 cursor-default' : 'bg-burp-selected border-burp-border text-burp-text hover:border-burp-accent hover:text-burp-accent'
              )}
            >
              <Play size={20} />
              {status?.running ? 'Proxy Running' : 'Start Proxy'}
            </button>
            <button className="flex flex-col items-center gap-2 p-4 rounded-lg border border-burp-border bg-burp-selected text-burp-text hover:border-burp-accent hover:text-burp-accent transition-all text-xs font-medium">
              <RotateCcw size={20} /> Open Repeater
            </button>
            <button className="flex flex-col items-center gap-2 p-4 rounded-lg border border-burp-border bg-burp-selected text-burp-text hover:border-burp-accent hover:text-burp-accent transition-all text-xs font-medium">
              <Search size={20} /> Scan URL
            </button>
            <button className="flex flex-col items-center gap-2 p-4 rounded-lg border border-burp-border bg-burp-selected text-burp-text hover:border-burp-accent hover:text-burp-accent transition-all text-xs font-medium">
              <ScanSearch size={20} /> View Findings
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

        <div className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden flex flex-col">
          <div className="section-header flex items-center gap-2 flex-wrap">
            <Bell size={12} className="text-burp-accent" />
            <span>System Alerts</span>
            {unreadCount > 0 && (
              <span className="text-[10px] bg-red-600 text-white rounded-full px-1.5 py-0.5 font-bold">{unreadCount}</span>
            )}
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="burp-input text-[10px] py-0.5 ml-auto"
            >
              <option value="all">All Sev</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="burp-input text-[10px] py-0.5"
            >
              <option value="all">All Types</option>
              <option value="finding">Finding</option>
              <option value="error">Error</option>
              <option value="warning">Warning</option>
            </select>
            <button onClick={markAllRead} disabled={unreadCount === 0} className="text-[10px] text-burp-text-muted hover:text-burp-text disabled:opacity-40 flex items-center gap-0.5" title="Mark all read">
              <CheckCheck size={10} />
            </button>
            <button onClick={() => clearAlerts()} disabled={alerts.length === 0} className="text-[10px] text-burp-text-muted hover:text-burp-method-delete disabled:opacity-40 flex items-center gap-0.5" title="Clear all">
              <Trash2 size={10} />
            </button>
          </div>
          <div className="flex-1 overflow-y-auto max-h-64">
            {filteredAlerts.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-6 gap-1 text-burp-text-muted text-xs">
                <Bell size={16} className="opacity-30" />
                <span>No alerts</span>
              </div>
            ) : (
              <div className="divide-y divide-burp-border/30">
                {filteredAlerts.map((alert) => {
                  const isExpanded = expandedAlertId === alert.id
                  const sevConfig: Record<string, { color: string; icon: React.ReactNode }> = {
                    critical: { color: 'text-red-400', icon: <ShieldAlert size={12} /> },
                    high: { color: 'text-orange-400', icon: <AlertTriangle size={12} /> },
                    medium: { color: 'text-yellow-400', icon: <AlertCircle size={12} /> },
                    low: { color: 'text-blue-400', icon: <Info size={12} /> },
                    info: { color: 'text-gray-400', icon: <Info size={12} /> },
                  }
                  const cfg = alert.severity ? sevConfig[alert.severity] || sevConfig.info : sevConfig.info
                  return (
                    <div key={alert.id} className={clsx(!alert.read && 'bg-burp-selected/30')}>
                      <button
                        onClick={() => {
                          setExpandedAlertId(isExpanded ? null : alert.id)
                          if (!alert.read) markRead(alert.id)
                        }}
                        className="w-full text-left px-3 py-1.5 flex items-start gap-2 hover:bg-burp-selected/40 transition-colors text-xs"
                      >
                        <span className={clsx('mt-0.5 shrink-0', cfg.color)}>{cfg.icon}</span>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className={clsx('font-medium', !alert.read ? 'text-burp-text-bright' : 'text-burp-text')}>{alert.title}</span>
                            {!alert.read && <span className="w-1.5 h-1.5 rounded-full bg-burp-accent shrink-0" />}
                          </div>
                          <div className="flex items-center gap-2 mt-0.5">
                            {alert.severity && <span className={clsx('text-[10px] font-bold uppercase', cfg.color)}>{alert.severity}</span>}
                            <span className="text-[10px] text-burp-text-muted font-mono ml-auto">{format(alert.timestamp, 'HH:mm:ss')}</span>
                          </div>
                          {alert.url && (
                            <div className="text-[10px] text-burp-text-muted font-mono truncate mt-0.5 flex items-center gap-1">
                              <ExternalLink size={8} className="shrink-0" />{alert.url}
                            </div>
                          )}
                        </div>
                        <span className="text-burp-text-muted shrink-0 mt-1">{isExpanded ? <ChevronDown size={10} /> : <ChevronRight size={10} />}</span>
                      </button>
                      {isExpanded && alert.detail && (
                        <div className="px-3 pb-2 pl-7">
                          <pre className="text-[10px] text-burp-text font-mono whitespace-pre-wrap break-all bg-burp-bg border border-burp-border rounded p-1.5 max-h-24 overflow-y-auto">{alert.detail}</pre>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
          <div className="flex items-center gap-3 px-3 py-1 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted shrink-0">
            <span>Total: <span className="text-burp-text">{alerts.length}</span></span>
            <span>Showing: <span className="text-burp-text">{filteredAlerts.length}</span></span>
            <span>Unread: <span className="text-burp-text">{unreadCount}</span></span>
          </div>
        </div>
      </div>
    </div>
  )
}
