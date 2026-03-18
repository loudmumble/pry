import { useState, useCallback } from 'react'
import clsx from 'clsx'
import { ClipboardCheck, Database, Search, RefreshCw, AlertTriangle, ChevronDown, ChevronRight, Copy, Send, ScanSearch, ExternalLink, Terminal, Globe, FileCode, ArrowLeftRight } from 'lucide-react'
import { useTrackerStore, type Issue, type IssueStatus } from '../../store/trackerStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useScannerStore } from '../../store/scannerStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { SeverityBadge } from '../Common/SeverityBadge'
import { Modal } from '../Common/Modal'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { writeClipboard, copyAsCurl, copyAsFetch, copyAsWget, copyAsPowershell } from '../../utils/copyAs'

const STATUSES: IssueStatus[] = ['new', 'confirmed', 'false_positive', 'fixed', 'accepted', 'retest']
const SEVERITIES = ['', 'critical', 'high', 'medium', 'low', 'info']

const statusLabel: Record<IssueStatus, string> = {
  new: 'New',
  confirmed: 'Confirmed',
  false_positive: 'False Positive',
  fixed: 'Fixed',
  accepted: 'Accepted',
  retest: 'Retest',
}

const statusColor: Record<IssueStatus, string> = {
  new: 'text-burp-status-4xx',
  confirmed: 'text-burp-status-5xx',
  false_positive: 'text-burp-text-muted',
  fixed: 'text-burp-status-2xx',
  accepted: 'text-burp-status-3xx',
  retest: 'text-burp-method-put',
}

function IssueRow({ issue, selected, onClick, onContextMenu }: { issue: Issue; selected: boolean; onClick: () => void; onContextMenu?: (e: React.MouseEvent) => void }) {
  return (
    <tr
      onClick={onClick}
      onContextMenu={onContextMenu}
      className={clsx(
        'border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60',
        selected && 'bg-burp-selected border-l-2 border-l-burp-accent'
      )}
    >
      <td className="px-3 py-1.5">
        <SeverityBadge severity={issue.severity} />
      </td>
      <td className="px-3 py-1.5 text-xs text-burp-text max-w-[200px] truncate">{issue.check_name}</td>
      <td className="px-3 py-1.5 text-xs font-mono text-burp-text-muted max-w-[160px] truncate">{issue.url}</td>
      <td className="px-3 py-1.5">
        <span className={clsx('text-[10px] font-semibold uppercase', statusColor[issue.status])}>
          {statusLabel[issue.status]}
        </span>
      </td>
      <td className="px-3 py-1.5 text-[10px] text-burp-text-muted">
        {issue.created_at ? new Date(issue.created_at).toLocaleDateString() : '—'}
      </td>
    </tr>
  )
}

function IssueDetail({ issue }: { issue: Issue }) {
  const { updateStatus, markFP } = useTrackerStore()
  const [showUpdateModal, setShowUpdateModal] = useState(false)
  const [showFPModal, setShowFPModal] = useState(false)
  const [newStatus, setNewStatus] = useState<IssueStatus>(issue.status)
  const [notes, setNotes] = useState(issue.notes || '')
  const [fpReason, setFpReason] = useState(issue.notes || '')
  const [expanded, setExpanded] = useState<Record<string, boolean>>({
    description: true,
    evidence: false,
    remediation: false,
  })

  const toggleSection = (key: string) =>
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))

  return (
    <div className="h-full overflow-y-auto">
      <div className="p-4 space-y-4">
        {/* Header */}
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-burp-text-bright">{issue.check_name}</h2>
          <div className="flex items-center gap-3">
            <SeverityBadge severity={issue.severity} />
            <span className={clsx('text-[10px] font-semibold uppercase', statusColor[issue.status])}>
              {statusLabel[issue.status]}
            </span>
            {(issue.status === 'false_positive') && (
              <span className="text-[10px] bg-burp-text-muted/20 text-burp-text-muted px-1.5 py-0.5 rounded">FP</span>
            )}
          </div>
        </div>

        {/* URL */}
        <div>
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">URL</div>
          <p className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded px-2 py-1 break-all">
            {issue.url}
          </p>
        </div>

        {/* Actions */}
        <div className="flex gap-2">
          <button
            onClick={() => setShowUpdateModal(true)}
            className="burp-btn text-xs py-1 flex items-center gap-1.5"
          >
            <RefreshCw size={12} /> Update Status
          </button>
          {!(issue.status === 'false_positive') && (
            <button
              onClick={() => setShowFPModal(true)}
              className="burp-btn text-xs py-1 flex items-center gap-1.5"
            >
              <AlertTriangle size={12} /> Mark False Positive
            </button>
          )}
        </div>

        {/* Collapsible sections */}
        {[
          { key: 'description', label: 'Description', content: issue.description },
          { key: 'evidence', label: 'Evidence', content: issue.evidence, mono: true },
          { key: 'payload', label: 'Payload', content: issue.payload, mono: true },
        ].map(({ key, label, content, mono }) => (
          <div key={key}>
            <button
              onClick={() => toggleSection(key)}
              className="flex items-center gap-1.5 text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold w-full hover:text-burp-text"
            >
              {expanded[key] ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
              {label}
            </button>
            {expanded[key] && content && (
              <div className={clsx(
                'mt-1 text-xs leading-relaxed',
                mono
                  ? 'font-mono text-burp-text bg-burp-bg border border-burp-border rounded p-3 whitespace-pre-wrap break-all max-h-40 overflow-auto'
                  : 'text-burp-text'
              )}>
                {content}
              </div>
            )}
          </div>
        ))}

        {issue.notes && (
          <div>
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Notes</div>
            <p className="text-xs text-burp-text italic">{issue.notes}</p>
          </div>
        )}
      </div>

      {/* Update Status Modal */}
      <Modal isOpen={showUpdateModal} onClose={() => setShowUpdateModal(false)} title="Update Status">
        <div className="space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">New Status</label>
            <select
              value={newStatus}
              onChange={(e) => setNewStatus(e.target.value as IssueStatus)}
              className="burp-input w-full text-xs"
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>{statusLabel[s]}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Notes</label>
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              rows={3}
              className="burp-input w-full text-xs"
              placeholder="Add notes about this status change..."
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setShowUpdateModal(false)} className="burp-btn text-xs py-1">Cancel</button>
            <button
              onClick={async () => {
                await updateStatus(issue.id, newStatus, notes)
                setShowUpdateModal(false)
              }}
              className="burp-btn-accent text-xs py-1"
            >
              Update
            </button>
          </div>
        </div>
      </Modal>

      {/* False Positive Modal */}
      <Modal isOpen={showFPModal} onClose={() => setShowFPModal(false)} title="Mark as False Positive">
        <div className="space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Reason</label>
            <textarea
              value={fpReason}
              onChange={(e) => setFpReason(e.target.value)}
              rows={3}
              className="burp-input w-full text-xs"
              placeholder="Explain why this is a false positive..."
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setShowFPModal(false)} className="burp-btn text-xs py-1">Cancel</button>
            <button
              onClick={async () => {
                await markFP(issue.id, fpReason)
                setShowFPModal(false)
              }}
              className="burp-btn text-xs py-1 text-burp-status-3xx border border-burp-status-3xx/40 hover:bg-burp-status-3xx/10"
            >
              Confirm
            </button>
          </div>
        </div>
      </Modal>
    </div>
  )
}

export function TrackerTool() {
  const {
    issues,
    selectedIssue,
    setSelectedIssue,
    filter,
    setFilter,
    countByStatus,
    countBySeverity,
    dbOpen,
    dbPath,
    loading,
    error,
    openDB,
    closeDB,
    listIssues,
    search,
    setDbPath,
  } = useTrackerStore()

  const [searchQuery, setSearchQuery] = useState('')
  const [dbPathInput, setDbPathInput] = useState(dbPath)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; issue: Issue } | null>(null)

  const getIssueContextItems = useCallback((issue: Issue): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool
    const { addTab: addRepeaterTab } = useRepeaterStore.getState()
    const { setTemplate: setIntruderTemplate } = useIntruderStore.getState()
    const { scanURL } = useScannerStore.getState()
    let pathname = '/'
    let host = ''
    try {
      const parsed = new URL(issue.url)
      pathname = parsed.pathname
      host = parsed.host
    } catch { /* use defaults */ }
    const rawReq = `GET ${pathname} HTTP/1.1\r\nHost: ${host}\r\n\r\n`
    return [
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(issue.url); toast('URL copied', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          addRepeaterTab({ rawRequest: rawReq, url: issue.url, method: 'GET' })
          highlight('repeater')
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => { setIntruderTemplate(rawReq); highlight('intruder'); toast('Sent to Intruder', 'success') },
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => {
          void scanURL(issue.url)
          highlight('scanner')
          toast(`Scanning ${issue.url}`, 'info')
        },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(rawReq); highlight('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsCurl('GET', issue.url)); toast('Copied as curl', 'success') },
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => { writeClipboard(copyAsFetch('GET', issue.url)); toast('Copied as fetch', 'success') },
      },
      {
        label: 'Copy as wget',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsWget(issue.url)); toast('Copied as wget', 'success') },
      },
      {
        label: 'Copy as PowerShell',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsPowershell('GET', issue.url)); toast('Copied as PowerShell', 'success') },
      },
    ]
  }, [])

  const handleSearch = async () => {
    if (searchQuery.trim()) {
      await search(searchQuery.trim())
    } else {
      await listIssues()
    }
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <ClipboardCheck size={14} className="text-burp-accent shrink-0" />
        <span className="text-xs font-semibold text-burp-text-bright">Issue Tracker</span>

        <div className="flex items-center gap-1.5">
          <Database size={12} className="text-burp-text-muted" />
          <input
            value={dbPathInput}
            onChange={(e) => { setDbPathInput(e.target.value); setDbPath(e.target.value) }}
            className="burp-input text-xs py-1 w-48 font-mono"
            placeholder="/path/to/tracker.db"
          />
        </div>

        {!dbOpen ? (
          <button
            onClick={() => openDB(dbPathInput)}
            disabled={loading || !dbPathInput.trim()}
            className="burp-btn-accent text-xs py-1 flex items-center gap-1.5 disabled:opacity-60"
          >
            <Database size={12} /> Open DB
          </button>
        ) : (
          <button
            onClick={closeDB}
            className="burp-btn text-xs py-1 flex items-center gap-1.5"
          >
            Close DB
          </button>
        )}

        <div className="flex-1" />

        {dbOpen && (
          <>
            {/* Severity filter */}
            <select
              value={filter.severity}
              onChange={(e) => { setFilter({ severity: e.target.value }); listIssues() }}
              className="burp-input text-xs py-1 w-24"
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s || 'All Severity'}</option>
              ))}
            </select>

            {/* Status filter */}
            <select
              value={filter.status}
              onChange={(e) => { setFilter({ status: e.target.value as IssueStatus | '' }); listIssues() }}
              className="burp-input text-xs py-1 w-28"
            >
              <option value="">All Status</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>{statusLabel[s]}</option>
              ))}
            </select>

            {/* Search */}
            <div className="flex items-center gap-1">
              <input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                className="burp-input text-xs py-1 w-40"
                placeholder="Search issues..."
              />
              <button onClick={handleSearch} className="burp-btn text-xs py-1 px-2">
                <Search size={12} />
              </button>
            </div>

            <button
              onClick={listIssues}
              disabled={loading}
              className="burp-btn text-xs py-1 flex items-center gap-1.5"
            >
              <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
              Refresh
            </button>
          </>
        )}
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      {!dbOpen ? (
        <div className="flex flex-col items-center justify-center flex-1 text-burp-text-muted gap-3">
          <ClipboardCheck size={40} className="opacity-20" />
          <div className="text-sm">Open a tracker database to view issues</div>
        </div>
      ) : (
        <div className="flex flex-1 min-h-0">
          {/* Stats sidebar */}
          <div className="w-40 shrink-0 border-r border-burp-border overflow-y-auto p-3 space-y-4">
            <div>
              <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-2">By Status</div>
              <div className="space-y-1">
                {STATUSES.map((s) => (
                  <div key={s} className="flex items-center justify-between">
                    <span className={clsx('text-[10px]', statusColor[s])}>{statusLabel[s]}</span>
                    <span className="text-[10px] font-mono text-burp-text-muted">{countByStatus[s] ?? 0}</span>
                  </div>
                ))}
              </div>
            </div>
            <div>
              <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-2">By Severity</div>
              <div className="space-y-1">
                {['critical', 'high', 'medium', 'low', 'info'].map((sev) => (
                  <div key={sev} className="flex items-center justify-between">
                    <span className="text-[10px] capitalize text-burp-text">{sev}</span>
                    <span className="text-[10px] font-mono text-burp-text-muted">{countBySeverity[sev] ?? 0}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Issues table + detail split */}
          <div className="flex-1 min-w-0 flex flex-col">
            <div className="section-header shrink-0">Issues — {issues.length}</div>
            <div className="flex-1 min-h-0 flex">
              <div className="flex-1 overflow-y-auto">
                <table className="w-full text-xs border-collapse">
                  <thead className="sticky top-0 z-10 bg-burp-sidebar">
                    <tr>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-24">Severity</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Title</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-40">URL</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-28">Status</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-24">Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {issues.map((issue) => (
                      <IssueRow
                        key={issue.id}
                        issue={issue}
                        selected={selectedIssue?.id === issue.id}
                        onClick={() => setSelectedIssue(selectedIssue?.id === issue.id ? null : issue)}
                        onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, issue }) }}
                      />
                    ))}
                    {issues.length === 0 && (
                      <tr>
                        <td colSpan={5} className="text-center py-8 text-burp-text-muted">
                          {loading ? (
                            <div className="flex justify-center">
                              <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                            </div>
                          ) : (
                            'No issues found'
                          )}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              {selectedIssue && (
                <div className="w-80 shrink-0 border-l border-burp-border">
                  <IssueDetail issue={selectedIssue} />
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getIssueContextItems(contextMenu.issue)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
