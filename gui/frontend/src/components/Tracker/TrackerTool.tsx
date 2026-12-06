import { useState, useCallback, useMemo } from 'react'
import clsx from 'clsx'
import {
  ClipboardCheck, Database, Search, RefreshCw, AlertTriangle,
  ChevronDown, ChevronRight, Plus, Download, Trash2, Tag, MessageSquare,
} from 'lucide-react'
import { useTrackerStore, type Issue, type IssueStatus } from '../../store/trackerStore'
import { SeverityBadge } from '../Common/SeverityBadge'
import { Modal } from '../Common/Modal'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { requestMenu, rawRequestForUrl } from '../../utils/contextMenuItems'
import { TrackerExportDialog } from './TrackerExportDialog'
import { useToastStore } from '../../store/toastStore'
import { useScannerStore } from '../../store/scannerStore'
import { showConfirm } from '../../store/promptStore'
import { saveTextFile } from '../../utils/files'

const STATUSES: IssueStatus[] = ['new', 'confirmed', 'false_positive', 'fixed', 'accepted', 'retest']
const SEVERITIES = ['', 'critical', 'high', 'medium', 'low', 'info']
const CONFIDENCES = ['', 'certain', 'firm', 'tentative']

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

const confidenceColor: Record<string, string> = {
  certain: 'text-burp-status-5xx',
  firm: 'text-burp-status-3xx',
  tentative: 'text-burp-text-muted',
}

const TAG_COLORS = [
  'bg-blue-500/20 text-blue-400 border-blue-500/30',
  'bg-emerald-500/20 text-emerald-400 border-emerald-500/30',
  'bg-purple-500/20 text-purple-400 border-purple-500/30',
  'bg-amber-500/20 text-amber-400 border-amber-500/30',
  'bg-rose-500/20 text-rose-400 border-rose-500/30',
  'bg-cyan-500/20 text-cyan-400 border-cyan-500/30',
  'bg-pink-500/20 text-pink-400 border-pink-500/30',
]

function tagColor(tag: string): string {
  let hash = 0
  for (let i = 0; i < tag.length; i++) hash = ((hash << 5) - hash + tag.charCodeAt(i)) | 0
  return TAG_COLORS[Math.abs(hash) % TAG_COLORS.length]
}

interface CommentEntry {
  text: string
  timestamp: string
}

function parseComments(notes: string): CommentEntry[] {
  if (!notes) return []
  try {
    const parsed = JSON.parse(notes)
    if (Array.isArray(parsed)) return parsed as CommentEntry[]
  } catch { /* not JSON, treat as legacy single note */ }
  if (notes.trim()) return [{ text: notes, timestamp: '' }]
  return []
}

function serializeComments(comments: CommentEntry[]): string {
  return JSON.stringify(comments)
}

function IssueRow({
  issue,
  selected,
  checked,
  onClick,
  onCheck,
  onContextMenu,
}: {
  issue: Issue
  selected: boolean
  checked: boolean
  onClick: () => void
  onCheck: (checked: boolean) => void
  onContextMenu?: (e: React.MouseEvent) => void
}) {
  return (
    <tr
      onClick={onClick}
      onContextMenu={onContextMenu}
      className={clsx(
        'border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60',
        selected && 'bg-burp-selected border-l-2 border-l-burp-accent'
      )}
    >
      <td className="px-2 py-1.5 w-8">
        <input
          type="checkbox"
          checked={checked}
          onChange={(e) => { e.stopPropagation(); onCheck(e.target.checked) }}
          onClick={(e) => e.stopPropagation()}
          className="accent-burp-accent"
        />
      </td>
      <td className="px-3 py-1.5">
        <SeverityBadge severity={issue.severity} />
      </td>
      <td className="px-3 py-1.5">
        <span className={clsx('text-[10px] font-semibold uppercase', confidenceColor[issue.confidence] || 'text-burp-text-muted')}>
          {issue.confidence || '—'}
        </span>
      </td>
      <td className="px-3 py-1.5 text-xs text-burp-text max-w-[200px] truncate">{issue.check_name}</td>
      <td className="px-3 py-1.5 text-xs font-mono text-burp-text-muted max-w-[160px] truncate">{issue.url}</td>
      <td className="px-3 py-1.5">
        <span className={clsx('text-[10px] font-semibold uppercase', statusColor[issue.status])}>
          {statusLabel[issue.status]}
        </span>
      </td>
      <td className="px-3 py-1.5">
        <div className="flex gap-1 flex-wrap max-w-[120px]">
          {(issue.tags || []).slice(0, 3).map((t) => (
            <span key={t} className={clsx('text-[9px] px-1.5 py-0.5 rounded-full border', tagColor(t))}>{t}</span>
          ))}
          {(issue.tags || []).length > 3 && (
            <span className="text-[9px] text-burp-text-muted">+{issue.tags.length - 3}</span>
          )}
        </div>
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
  const [newComment, setNewComment] = useState('')
  const [expanded, setExpanded] = useState<Record<string, boolean>>({
    description: true,
    evidence: false,
    remediation: false,
  })

  const comments = useMemo(() => parseComments(issue.notes), [issue.notes])

  const toggleSection = (key: string) =>
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))

  const handleAddComment = async () => {
    if (!newComment.trim()) return
    const updated = [...comments, { text: newComment.trim(), timestamp: new Date().toISOString() }]
    await updateStatus(issue.id, issue.status, serializeComments(updated))
    setNewComment('')
  }

  return (
    <div className="h-full overflow-y-auto">
      <div className="p-4 space-y-4">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-burp-text-bright">{issue.check_name}</h2>
          <div className="flex items-center gap-3">
            <SeverityBadge severity={issue.severity} />
            {issue.confidence && (
              <span className={clsx('text-[10px] font-semibold uppercase', confidenceColor[issue.confidence] || 'text-burp-text-muted')}>
                {issue.confidence}
              </span>
            )}
            <span className={clsx('text-[10px] font-semibold uppercase', statusColor[issue.status])}>
              {statusLabel[issue.status]}
            </span>
            {issue.status === 'false_positive' && (
              <span className="text-[10px] bg-burp-text-muted/20 text-burp-text-muted px-1.5 py-0.5 rounded">FP</span>
            )}
          </div>
          {(issue.tags || []).length > 0 && (
            <div className="flex gap-1 flex-wrap mt-1">
              {issue.tags.map((t) => (
                <span key={t} className={clsx('text-[9px] px-1.5 py-0.5 rounded-full border', tagColor(t))}>{t}</span>
              ))}
            </div>
          )}
        </div>

        <div>
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">URL</div>
          <p className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded px-2 py-1 break-all">
            {issue.url}
          </p>
        </div>

        {issue.parameter && (
          <div>
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Parameter</div>
            <p className="text-xs font-mono text-burp-text">{issue.parameter}</p>
          </div>
        )}

        <div className="flex gap-2">
          <button
            onClick={() => setShowUpdateModal(true)}
            className="burp-btn text-xs py-1 flex items-center gap-1.5"
          >
            <RefreshCw size={12} /> Update Status
          </button>
          {issue.status !== 'false_positive' && (
            <button
              onClick={() => setShowFPModal(true)}
              className="burp-btn text-xs py-1 flex items-center gap-1.5"
            >
              <AlertTriangle size={12} /> Mark False Positive
            </button>
          )}
        </div>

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

        {/* Request / Response — always visible side-by-side framed panels */}
        <div className="border border-burp-border rounded overflow-hidden">
          <div className="px-3 py-1.5 bg-burp-sidebar text-[10px] font-semibold text-burp-text-bright uppercase tracking-wider border-b border-burp-border">
            Request / Response
          </div>
          <div className="grid grid-cols-2 gap-0 min-h-[120px]">
            <div className="border-r border-burp-border flex flex-col">
              <div className="px-2 py-1 text-[10px] font-semibold text-burp-text-muted uppercase tracking-wider bg-burp-bg border-b border-burp-border">
                Request
              </div>
              <pre className="text-xs font-mono text-burp-text p-2 whitespace-pre-wrap break-all flex-1 overflow-auto max-h-48">
                {(() => {
                  let pathname = '/'
                  let host = ''
                  try { const u = new URL(issue.url); pathname = u.pathname + u.search; host = u.host } catch { /* defaults */ }
                  let req = `GET ${pathname} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: pry/1.0\r\nAccept: */*\r\n`
                  if (issue.parameter && issue.payload) {
                    req += `\r\n${issue.parameter}=${issue.payload}`
                  } else {
                    req += '\r\n'
                  }
                  return req
                })()}
              </pre>
            </div>
            <div className="flex flex-col">
              <div className="px-2 py-1 text-[10px] font-semibold text-burp-text-muted uppercase tracking-wider bg-burp-bg border-b border-burp-border">
                Response
              </div>
              <pre className="text-xs font-mono text-burp-text p-2 whitespace-pre-wrap break-all flex-1 overflow-auto max-h-48">
                {issue.evidence || 'No response data captured for this issue.'}
              </pre>
            </div>
          </div>
        </div>

        <div>
          <div className="flex items-center gap-1.5 text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-2">
            <MessageSquare size={11} />
            Comments ({comments.length})
          </div>
          <div className="space-y-2 mb-2 max-h-40 overflow-y-auto">
            {comments.map((c, i) => (
              <div key={i} className="bg-burp-bg border border-burp-border rounded p-2">
                <p className="text-xs text-burp-text">{c.text}</p>
                {c.timestamp && (
                  <p className="text-[10px] text-burp-text-muted mt-1">
                    {new Date(c.timestamp).toLocaleString()}
                  </p>
                )}
              </div>
            ))}
            {comments.length === 0 && (
              <p className="text-xs text-burp-text-muted italic">No comments yet</p>
            )}
          </div>
          <div className="flex gap-1">
            <input
              value={newComment}
              onChange={(e) => setNewComment(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') void handleAddComment() }}
              placeholder="Add a comment..."
              className="burp-input text-xs py-1 flex-1"
            />
            <button onClick={() => void handleAddComment()} className="burp-btn text-xs py-1 px-2">
              <Plus size={12} />
            </button>
          </div>
        </div>
      </div>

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
                const existingComments = parseComments(issue.notes)
                if (notes.trim()) {
                  existingComments.push({ text: `Status → ${statusLabel[newStatus]}: ${notes}`, timestamp: new Date().toISOString() })
                }
                await updateStatus(issue.id, newStatus, serializeComments(existingComments))
                setShowUpdateModal(false)
              }}
              className="burp-btn-accent text-xs py-1"
            >
              Update
            </button>
          </div>
        </div>
      </Modal>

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

function AddIssueModal({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  const { updateStatus } = useTrackerStore()
  const [form, setForm] = useState({
    check_name: '',
    severity: 'medium',
    confidence: 'tentative',
    url: '',
    parameter: '',
    description: '',
    evidence: '',
    tags: '',
  })

  const handleSubmit = async () => {
    if (!form.check_name || !form.url) return
    const id = `manual-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
    await updateStatus(id, 'new', JSON.stringify([{
      text: `Manually added: ${form.check_name}\nSeverity: ${form.severity}\nConfidence: ${form.confidence}\nURL: ${form.url}\nParameter: ${form.parameter}\nDescription: ${form.description}\nEvidence: ${form.evidence}\nTags: ${form.tags}`,
      timestamp: new Date().toISOString(),
    }]))
    setForm({ check_name: '', severity: 'medium', confidence: 'tentative', url: '', parameter: '', description: '', evidence: '', tags: '' })
    onClose()
  }

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Add Issue" width="max-w-lg">
      <div className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Check Name *</label>
            <input value={form.check_name} onChange={(e) => setForm({ ...form, check_name: e.target.value })} className="burp-input w-full text-xs" />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">URL *</label>
            <input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} className="burp-input w-full text-xs font-mono" />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Severity</label>
            <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })} className="burp-input w-full text-xs">
              {['critical', 'high', 'medium', 'low', 'info'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Confidence</label>
            <select value={form.confidence} onChange={(e) => setForm({ ...form, confidence: e.target.value })} className="burp-input w-full text-xs">
              {['certain', 'firm', 'tentative'].map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
          </div>
        </div>
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Parameter</label>
          <input value={form.parameter} onChange={(e) => setForm({ ...form, parameter: e.target.value })} className="burp-input w-full text-xs font-mono" />
        </div>
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Description</label>
          <textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} rows={3} className="burp-input w-full text-xs" />
        </div>
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Evidence</label>
          <textarea value={form.evidence} onChange={(e) => setForm({ ...form, evidence: e.target.value })} rows={2} className="burp-input w-full text-xs font-mono" />
        </div>
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Tags (comma-separated)</label>
          <input value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} className="burp-input w-full text-xs" placeholder="xss, manual, verified" />
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button onClick={onClose} className="burp-btn text-xs py-1">Cancel</button>
          <button onClick={() => void handleSubmit()} disabled={!form.check_name || !form.url} className="burp-btn-accent text-xs py-1 disabled:opacity-60">Add Issue</button>
        </div>
      </div>
    </Modal>
  )
}

// Issue fields come from scanned targets, so exports treat them as untrusted:
// HTML is escaped (an issue URL like /<script> must not run when the report
// is opened) and CSV cells that a spreadsheet would read as a formula are
// prefixed with an apostrophe.
const escHtml = (v: unknown) => String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
const csvCell = (v: unknown) => {
  let t = String(v ?? '')
  if (/^[=+\-@\t\r]/.test(t)) t = `'${t}`
  return `"${t.replace(/"/g, '""')}"`
}

function handleExport(issues: Issue[], format: 'csv' | 'json' | 'html') {
  let content: string
  let mimeType: string

  if (format === 'csv') {
    const headers = ['ID', 'Severity', 'Confidence', 'Check Name', 'URL', 'Status', 'Parameter', 'Tags', 'Created']
    const rows = issues.map((i) => [
      i.id, i.severity, i.confidence, i.check_name, i.url, i.status, i.parameter, (i.tags || []).join(', '), i.created_at,
    ].map(csvCell).join(','))
    content = [headers.join(','), ...rows].join('\n')
    mimeType = 'text/csv'
  } else if (format === 'json') {
    content = JSON.stringify(issues, null, 2)
    mimeType = 'application/json'
  } else {
    const sevColor: Record<string, string> = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6', info: '#6b7280' }
    const rows = issues.map((i) =>
      `<tr><td style="color:${sevColor[i.severity] || '#6b7280'};font-weight:bold">${escHtml(i.severity)}</td>` +
      `<td>${escHtml(i.confidence)}</td><td>${escHtml(i.check_name)}</td>` +
      `<td style="font-family:monospace;font-size:0.85em">${escHtml(i.url)}</td>` +
      `<td>${escHtml(statusLabel[i.status] || i.status)}</td><td>${escHtml((i.tags || []).join(', '))}</td></tr>`
    ).join('\n')
    content = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>pry Tracker Report</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font-family:system-ui;background:#1a1a2e;color:#e0e0e0;padding:2rem}
table{width:100%;border-collapse:collapse}th,td{padding:8px 12px;border:1px solid #333;text-align:left;font-size:0.85rem}
th{background:#16213e;color:#ccc}tr:hover{background:#16213e55}h1{color:#0abde3;margin-bottom:1rem}</style></head>
<body><h1>pry Tracker Report</h1><p>${issues.length} issues exported on ${escHtml(new Date().toLocaleString())}</p>
<table><thead><tr><th>Severity</th><th>Confidence</th><th>Title</th><th>URL</th><th>Status</th><th>Tags</th></tr></thead>
<tbody>${rows}</tbody></table></body></html>`
    mimeType = 'text/html'
  }

  void saveTextFile(`pry-tracker.${format}`, content, mimeType)
    .then((path) => { if (path) useToastStore.getState().addToast(`Exported ${issues.length} issue(s) to ${path}`, 'success') })
    .catch((e) => useToastStore.getState().addToast(`Export failed: ${e}`, 'error'))
}

export function TrackerTool() {
  const {
    issues, selectedIssue, setSelectedIssue,
    filter, setFilter, countByStatus, countBySeverity,
    dbOpen, dbPath, loading, error, hasMore,
    openDB, closeDB, listIssues, loadMore, search, setDbPath,
    bulkUpdateStatus, bulkDelete, clearAll,
  } = useTrackerStore()

  const [searchQuery, setSearchQuery] = useState('')
  const [dbPathInput, setDbPathInput] = useState(dbPath)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; issue: Issue } | null>(null)
  const [showExport, setShowExport] = useState(false)
  const [checkedIds, setCheckedIds] = useState<Set<string>>(new Set())
  const [showAddModal, setShowAddModal] = useState(false)
  const [bulkStatus, setBulkStatus] = useState<IssueStatus>('confirmed')

  const allTags = useMemo(() => {
    const tags = new Set<string>()
    for (const issue of issues) {
      for (const t of issue.tags || []) tags.add(t)
    }
    return Array.from(tags).sort()
  }, [issues])

  const toggleCheck = useCallback((id: string, checked: boolean) => {
    setCheckedIds((prev) => {
      const next = new Set(prev)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  }, [])

  const toggleAll = useCallback((checked: boolean) => {
    if (checked) setCheckedIds(new Set(issues.map((i) => i.id)))
    else setCheckedIds(new Set())
  }, [issues])

  const getIssueContextItems = useCallback((issue: Issue): ContextMenuItem[] => {
    return requestMenu({ rawRequest: rawRequestForUrl(issue.url), url: issue.url, method: 'GET' })
  }, [])

  const handleSearch = async () => {
    if (searchQuery.trim()) {
      await search(searchQuery.trim())
    } else {
      await listIssues()
    }
  }

  const handleBulkStatusUpdate = async () => {
    if (checkedIds.size === 0) return
    await bulkUpdateStatus(Array.from(checkedIds), bulkStatus)
    setCheckedIds(new Set())
  }

  const handleBulkDelete = async () => {
    if (checkedIds.size === 0) return
    await bulkDelete(Array.from(checkedIds))
    setCheckedIds(new Set())
  }

  return (
    <div className="flex flex-col h-full">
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

        {dbOpen && (
          <button
            onClick={async () => {
              const addToast = useToastStore.getState().addToast
              const app = (window as unknown as {
                go?: { main?: { App?: { TrackerImportFromScanner?: (findings: unknown[]) => Promise<number> } } }
              }).go?.main?.App
              if (!app?.TrackerImportFromScanner) { addToast('Import from Scanner unavailable', 'warn'); return }
              const findings = useScannerStore.getState().findings || []
              if (findings.length === 0) { addToast('No Scanner findings to import', 'info'); return }
              try {
                const count = await app.TrackerImportFromScanner(findings)
                await listIssues()
                addToast(`Imported ${count ?? 0} finding(s) from Scanner`, 'success')
              } catch (e) {
                addToast(`Import failed: ${e}`, 'error')
              }
            }}
            className="burp-btn text-xs py-1 flex items-center gap-1.5"
            title="Import all current Scanner findings into Issue Tracker"
          >
            <Download size={12} /> Import Scanner
          </button>
        )}

        {dbOpen && issues.length > 0 && (
          <button
            onClick={async () => {
              const ok = await showConfirm(
                'Clear All Tracker Issues',
                'Clear all tracker issues? This cannot be undone.',
                { confirmLabel: 'Clear All', danger: true },
              )
              if (ok) clearAll()
            }}
            className="burp-btn text-xs py-1 flex items-center gap-1.5 text-red-400 hover:text-red-300"
          >
            <Trash2 size={12} /> Clear All
          </button>
        )}

        <div className="flex-1" />

        {dbOpen && (
          <>
            <select
              value={filter.severity}
              onChange={(e) => { setFilter({ severity: e.target.value }); listIssues() }}
              className="burp-input text-xs py-1 w-24"
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s || 'All Severity'}</option>
              ))}
            </select>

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

            <select
              value={filter.tag}
              onChange={(e) => { setFilter({ tag: e.target.value }); listIssues() }}
              className="burp-input text-xs py-1 w-28"
            >
              <option value="">All Tags</option>
              {allTags.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>

            <input
              value={filter.url_pattern}
              onChange={(e) => setFilter({ url_pattern: e.target.value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void listIssues() }}
              placeholder="URL pattern"
              className="burp-input text-xs py-1 w-32"
            />

            <input
              value={filter.check_name}
              onChange={(e) => setFilter({ check_name: e.target.value })}
              onKeyDown={(e) => { if (e.key === 'Enter') void listIssues() }}
              placeholder="Check name"
              className="burp-input text-xs py-1 w-32"
            />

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

            <button onClick={() => setShowAddModal(true)} className="burp-btn text-xs py-1 flex items-center gap-1.5">
              <Plus size={12} /> Add
            </button>

            <button
              onClick={listIssues}
              disabled={loading}
              className="burp-btn text-xs py-1 flex items-center gap-1.5"
            >
              <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
            </button>
          </>
        )}
      </div>

      {dbOpen && checkedIds.size > 0 && (
        <div className="flex items-center gap-3 px-3 py-1.5 bg-burp-accent/10 border-b border-burp-accent/30 shrink-0">
          <span className="text-xs text-burp-accent font-semibold">{checkedIds.size} selected</span>
          <select value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value as IssueStatus)} className="burp-input text-xs py-0.5 w-28">
            {STATUSES.map((s) => <option key={s} value={s}>{statusLabel[s]}</option>)}
          </select>
          <button onClick={() => void handleBulkStatusUpdate()} className="burp-btn text-xs py-0.5 flex items-center gap-1">
            <Tag size={10} /> Set Status
          </button>
          <button onClick={() => void handleBulkDelete()} className="burp-btn text-xs py-0.5 flex items-center gap-1 text-burp-severity-high">
            <Trash2 size={10} /> Delete Selected
          </button>
          <div className="flex-1" />
          <div className="flex items-center gap-1">
            <button onClick={() => handleExport(issues.filter((i) => checkedIds.has(i.id)), 'csv')} className="burp-btn text-xs py-0.5 flex items-center gap-1">
              <Download size={10} /> CSV
            </button>
            <button onClick={() => handleExport(issues.filter((i) => checkedIds.has(i.id)), 'json')} className="burp-btn text-xs py-0.5 flex items-center gap-1">
              <Download size={10} /> JSON
            </button>
            <button onClick={() => handleExport(issues.filter((i) => checkedIds.has(i.id)), 'html')} className="burp-btn text-xs py-0.5 flex items-center gap-1">
              <Download size={10} /> HTML
            </button>
          </div>
        </div>
      )}

      {dbOpen && checkedIds.size === 0 && (
        <div className="flex items-center gap-2 px-3 py-1 bg-burp-sidebar border-b border-burp-border shrink-0">
          <div className="flex-1" />
          <button onClick={() => handleExport(issues, 'csv')} className="burp-btn text-xs py-0.5 flex items-center gap-1">
            <Download size={10} /> CSV
          </button>
          <button onClick={() => handleExport(issues, 'json')} className="burp-btn text-xs py-0.5 flex items-center gap-1">
            <Download size={10} /> JSON
          </button>
          <button onClick={() => handleExport(issues, 'html')} className="burp-btn text-xs py-0.5 flex items-center gap-1">
            <Download size={10} /> HTML
          </button>
          <button onClick={() => setShowExport(true)} disabled={issues.length === 0} className="burp-btn text-xs py-0.5 flex items-center gap-1" title="Jira, GitLab, DefectDojo, Faraday, PlexTrac">
            <Download size={10} /> Export to…
          </button>
        </div>
      )}
      <TrackerExportDialog isOpen={showExport} onClose={() => setShowExport(false)} issueCount={issues.length} />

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
            <div>
              <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-2">By Confidence</div>
              <div className="space-y-1">
                {CONFIDENCES.filter(Boolean).map((c) => (
                  <div key={c} className="flex items-center justify-between">
                    <span className={clsx('text-[10px] capitalize', confidenceColor[c])}>{c}</span>
                    <span className="text-[10px] font-mono text-burp-text-muted">
                      {issues.filter((i) => i.confidence === c).length}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="flex-1 min-w-0 flex flex-col">
            <div className="section-header shrink-0">Issues — {issues.length}{hasMore ? '+' : ''}</div>
            <div className="flex-1 min-h-0 flex">
              <div className="flex-1 overflow-y-auto">
                <table className="w-full text-xs border-collapse">
                  <thead className="sticky top-0 z-10 bg-burp-sidebar">
                    <tr>
                      <th className="px-2 py-1.5 w-8">
                        <input
                          type="checkbox"
                          checked={issues.length > 0 && checkedIds.size === issues.length}
                          onChange={(e) => toggleAll(e.target.checked)}
                          className="accent-burp-accent"
                        />
                      </th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-24">Severity</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-20">Confidence</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Title</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-40">URL</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-28">Status</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-28">Tags</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-24">Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {issues.map((issue) => (
                      <IssueRow
                        key={issue.id}
                        issue={issue}
                        selected={selectedIssue?.id === issue.id}
                        checked={checkedIds.has(issue.id)}
                        onClick={() => setSelectedIssue(selectedIssue?.id === issue.id ? null : issue)}
                        onCheck={(checked) => toggleCheck(issue.id, checked)}
                        onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, issue }) }}
                      />
                    ))}
                    {issues.length === 0 && (
                      <tr>
                        <td colSpan={8} className="text-center py-8 text-burp-text-muted">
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
                {hasMore && (
                  <div className="flex justify-center py-3">
                    <button
                      onClick={() => void loadMore()}
                      disabled={loading}
                      className="burp-btn text-xs py-1.5 px-6 flex items-center gap-2"
                    >
                      {loading ? (
                        <div className="w-3 h-3 border border-burp-accent border-t-transparent rounded-full animate-spin" />
                      ) : (
                        <ChevronDown size={12} />
                      )}
                      Load More
                    </button>
                  </div>
                )}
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

      <AddIssueModal isOpen={showAddModal} onClose={() => setShowAddModal(false)} />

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
