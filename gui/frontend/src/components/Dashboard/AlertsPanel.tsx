import { useState } from 'react'
import {
  Bell,
  CheckCheck,
  Trash2,
  AlertTriangle,
  AlertCircle,
  Info,
  ShieldAlert,
  ChevronDown,
  ChevronRight,
  ExternalLink,
} from 'lucide-react'
import clsx from 'clsx'
import { useAlertStore, Alert } from '../../store/alertStore'
import { format } from 'date-fns'

const severityConfig: Record<string, { color: string; bg: string; icon: React.ReactNode }> = {
  critical: { color: 'text-red-400', bg: 'bg-red-950/30', icon: <ShieldAlert size={13} /> },
  high: { color: 'text-orange-400', bg: 'bg-orange-950/30', icon: <AlertTriangle size={13} /> },
  medium: { color: 'text-yellow-400', bg: 'bg-yellow-950/30', icon: <AlertCircle size={13} /> },
  low: { color: 'text-blue-400', bg: 'bg-blue-950/30', icon: <Info size={13} /> },
  info: { color: 'text-gray-400', bg: 'bg-gray-950/30', icon: <Info size={13} /> },
}

const typeIcons: Record<string, React.ReactNode> = {
  finding: <ShieldAlert size={13} />,
  info: <Info size={13} />,
  error: <AlertTriangle size={13} />,
  warning: <AlertCircle size={13} />,
}

function AlertRow({ alert, expanded, onToggle, onMarkRead }: {
  alert: Alert
  expanded: boolean
  onToggle: () => void
  onMarkRead: () => void
}) {
  const config = alert.severity
    ? severityConfig[alert.severity] || severityConfig.info
    : severityConfig.info

  return (
    <div
      className={clsx(
        'border-b border-burp-border/30 transition-colors',
        !alert.read && 'bg-burp-selected/30',
        expanded && config.bg
      )}
    >
      <button
        onClick={() => { onToggle(); if (!alert.read) onMarkRead() }}
        className="w-full text-left px-3 py-2 flex items-start gap-2 hover:bg-burp-selected/40 transition-colors"
      >
        <span className={clsx('mt-0.5 shrink-0', config.color)}>
          {alert.severity ? config.icon : typeIcons[alert.type]}
        </span>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <span className={clsx('text-xs font-medium', !alert.read ? 'text-burp-text-bright' : 'text-burp-text')}>
              {alert.title}
            </span>
            {!alert.read && (
              <span className="w-1.5 h-1.5 rounded-full bg-burp-accent shrink-0" />
            )}
          </div>
          <div className="flex items-center gap-2 mt-0.5">
            {alert.severity && (
              <span className={clsx('text-[10px] font-bold uppercase', config.color)}>
                {alert.severity}
              </span>
            )}
            {alert.confidence && (
              <span className="text-[10px] text-burp-text-muted">
                {alert.confidence}
              </span>
            )}
            <span className="text-[10px] text-burp-text-muted font-mono ml-auto">
              {format(alert.timestamp, 'HH:mm:ss')}
            </span>
          </div>
          {alert.url && (
            <div className="text-[10px] text-burp-text-muted font-mono truncate mt-0.5 flex items-center gap-1">
              <ExternalLink size={9} className="shrink-0" />
              {alert.url}
            </div>
          )}
        </div>
        <span className="text-burp-text-muted shrink-0 mt-1">
          {expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
        </span>
      </button>
      {expanded && alert.detail && (
        <div className="px-3 pb-3 pl-8">
          <pre className="text-xs text-burp-text font-mono whitespace-pre-wrap break-all bg-burp-bg border border-burp-border rounded p-2 max-h-40 overflow-y-auto">
            {alert.detail}
          </pre>
        </div>
      )}
    </div>
  )
}

export function AlertsPanel() {
  const {
    alerts,
    unreadCount,
    severityFilter,
    typeFilter,
    markRead,
    markAllRead,
    clearAlerts,
    setSeverityFilter,
    setTypeFilter,
  } = useAlertStore()
  const [expandedId, setExpandedId] = useState<string | null>(null)

  const filteredAlerts = alerts.filter((a) => {
    if (severityFilter !== 'all' && a.severity !== severityFilter) return false
    if (typeFilter !== 'all' && a.type !== typeFilter) return false
    return true
  })

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <Bell size={14} className="text-burp-accent" />
        <span className="text-xs font-semibold text-burp-text-bright">Alerts</span>
        {unreadCount > 0 && (
          <span className="text-[10px] bg-red-600 text-white rounded-full px-1.5 py-0.5 font-bold">
            {unreadCount}
          </span>
        )}

        <div className="w-px h-4 bg-burp-border mx-1" />

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="burp-input text-xs py-1"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>

        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="burp-input text-xs py-1"
        >
          <option value="all">All Types</option>
          <option value="finding">Finding</option>
          <option value="error">Error</option>
          <option value="warning">Warning</option>
          <option value="info">Info</option>
        </select>

        <div className="flex-1" />

        <button
          onClick={markAllRead}
          disabled={unreadCount === 0}
          className="burp-btn text-xs py-1 flex items-center gap-1 disabled:opacity-40"
        >
          <CheckCheck size={12} />
          Mark All Read
        </button>
        <button
          onClick={clearAlerts}
          disabled={alerts.length === 0}
          className="burp-btn text-xs py-1 flex items-center gap-1 text-burp-method-delete disabled:opacity-40"
        >
          <Trash2 size={12} />
          Clear
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto">
        {filteredAlerts.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full gap-2 text-burp-text-muted">
            <Bell size={32} className="opacity-20" />
            <span className="text-sm">No alerts</span>
            <span className="text-xs opacity-60">Scanner findings and system events appear here</span>
          </div>
        ) : (
          filteredAlerts.map((alert) => (
            <AlertRow
              key={alert.id}
              alert={alert}
              expanded={expandedId === alert.id}
              onToggle={() => setExpandedId(expandedId === alert.id ? null : alert.id)}
              onMarkRead={() => markRead(alert.id)}
            />
          ))
        )}
      </div>

      <div className="flex items-center gap-4 px-3 py-1.5 bg-burp-sidebar border-t border-burp-border text-[10px] text-burp-text-muted shrink-0">
        <span>Total: <span className="text-burp-text">{alerts.length}</span></span>
        <span>Showing: <span className="text-burp-text">{filteredAlerts.length}</span></span>
        <span>Unread: <span className="text-burp-text">{unreadCount}</span></span>
      </div>
    </div>
  )
}
