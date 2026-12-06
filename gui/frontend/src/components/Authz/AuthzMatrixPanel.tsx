import { useState, useMemo } from 'react'
import clsx from 'clsx'
import { Play, Plus, Trash2, ShieldAlert, CheckCircle2 } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useToastStore } from '../../store/toastStore'
import { parseAuthzHeaders } from '../../utils/authz'

export interface AuthzRoleProfile {
  name: string
  headers: Array<{ name: string; value: string }>
  anonymous: boolean
}

export interface AuthzMatrixCell {
  role: string
  status: number
  length: number
  similarity: number
  verdict: string
  detail: string
}

export interface AuthzMatrixRow {
  run_id?: string
  entry_id: string
  method: string
  url: string
  orig_status: number
  orig_length: number
  cells: AuthzMatrixCell[]
}

interface RoleDraft {
  id: string
  name: string
  anonymous: boolean
  headerBlock: string
}

function getMatrixBackend() {
  const w = window as unknown as {
    go?: {
      main?: {
        App?: {
          RunAuthzMatrix?: (req: {
            run_id?: string
            entry_ids: string[]
            roles: AuthzRoleProfile[]
            strip_headers: string[]
            timeout_ms: number
            concurrency: number
          }) => Promise<AuthzMatrixRow[]>
        }
      }
    }
  }
  return w.go?.main?.App ?? {}
}

function verdictBadgeClass(verdict: string): string {
  switch (verdict) {
    case 'bypass': return 'bg-red-950/60 text-red-300 border-red-700/60'
    case 'enforced': return 'bg-green-950/40 text-green-300 border-green-800/50'
    case 'public': return 'bg-blue-950/40 text-blue-300 border-blue-800/50'
    case 'different': return 'bg-yellow-950/40 text-yellow-300 border-yellow-800/50'
    default: return 'bg-burp-sidebar text-burp-text-muted border-burp-border'
  }
}

export function AuthzMatrixPanel() {
  const history = useProxyStore((s) => s.history)
  const toast = useToastStore((s) => s.addToast)
  const [hostFilter, setHostFilter] = useState('')
  const [maxEntries, setMaxEntries] = useState(25)
  const [roles, setRoles] = useState<RoleDraft[]>([
    { id: 'r1', name: 'Low-Priv User', anonymous: false, headerBlock: 'Authorization: Bearer ' },
    { id: 'r2', name: 'Anonymous', anonymous: true, headerBlock: '' },
  ])
  const [rows, setRows] = useState<AuthzMatrixRow[]>([])
  const [running, setRunning] = useState(false)
  const [onlyBypasses, setOnlyBypasses] = useState(false)

  const candidates = useMemo(() => {
    const q = hostFilter.trim().toLowerCase()
    const filtered = history.filter((e) => !q || (e.host || '').toLowerCase().includes(q) || (e.url || '').toLowerCase().includes(q))
    return filtered.slice(0, Math.max(1, maxEntries))
  }, [history, hostFilter, maxEntries])

  const addRole = () => {
    setRoles((prev) => [
      ...prev,
      { id: `r-${Date.now()}`, name: `Role ${prev.length + 1}`, anonymous: false, headerBlock: '' },
    ])
  }

  const removeRole = (id: string) => {
    setRoles((prev) => prev.filter((r) => r.id !== id))
  }

  const updateRole = (id: string, patch: Partial<RoleDraft>) => {
    setRoles((prev) => prev.map((r) => (r.id === id ? { ...r, ...patch } : r)))
  }

  const [runRoleNames, setRunRoleNames] = useState<string[]>([])

  const handleRun = async () => {
    const app = getMatrixBackend()
    if (!app.RunAuthzMatrix) {
      toast('RunAuthzMatrix backend not available', 'warn')
      return
    }
    if (candidates.length === 0) {
      toast('No matching history entries to test', 'warn')
      return
    }
    if (roles.length === 0) {
      toast('Add at least one role profile', 'warn')
      return
    }
    const compiledRoles: AuthzRoleProfile[] = roles.map((r) => ({
      name: r.name.trim() || 'Unnamed Role',
      anonymous: r.anonymous,
      headers: r.anonymous ? [] : parseAuthzHeaders(r.headerBlock).headers,
    }))

    const runId = `authz-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
    setRunning(true)
    setRows([])
    setRunRoleNames(compiledRoles.map((r) => r.name))

    // Stream live authz:matrix-row updates only for this run_id.
    const rt = (window as unknown as { runtime?: { EventsOn?: (ev: string, cb: (d: unknown) => void) => () => void } }).runtime
    const offRow = rt?.EventsOn
      ? rt.EventsOn('authz:matrix-row', (data: unknown) => {
          const row = data as (AuthzMatrixRow & { run_id?: string }) | null
          if (!row?.entry_id || row.run_id !== runId) return
          setRows((prev) => {
            if (prev.some((r) => r.entry_id === row.entry_id)) return prev
            return [...prev, row]
          })
        })
      : undefined

    try {
      const result = await app.RunAuthzMatrix({
        run_id: runId,
        entry_ids: candidates.map((e) => e.id),
        roles: compiledRoles,
        strip_headers: ['Cookie', 'Authorization', 'X-API-Key'],
        timeout_ms: 15000,
        concurrency: 6,
      })
      const list = result || []
      setRows(list)
      const bypassCount = list.reduce((acc, row) => acc + row.cells.filter((c) => c.verdict === 'bypass').length, 0)
      toast(
        bypassCount > 0 ? `Matrix complete: ${bypassCount} potential bypass(es) flagged` : 'Matrix complete: no bypasses flagged',
        bypassCount > 0 ? 'warn' : 'success',
      )
    } catch (e) {
      toast(`Authz matrix failed: ${e}`, 'error')
    } finally {
      offRow?.()
      setRunning(false)
    }
  }

  const headerRoles = runRoleNames.length > 0 ? runRoleNames : roles.map((r) => r.name || 'Role')

  const visibleRows = onlyBypasses
    ? rows.filter((r) => r.cells.some((c) => c.verdict === 'bypass' || c.verdict === 'different'))
    : rows

  return (
    <div className="flex flex-col h-full">
      <div className="p-3 bg-burp-panel border-b border-burp-border space-y-2 shrink-0">
        <div className="flex items-center gap-2 flex-wrap">
          <input
            value={hostFilter}
            onChange={(e) => setHostFilter(e.target.value)}
            placeholder="Filter history by host or URL..."
            className="burp-input text-xs font-mono flex-1 min-w-[200px]"
          />
          <label className="text-[10px] text-burp-text-muted flex items-center gap-1">
            Max endpoints:
            <input
              type="number"
              value={maxEntries}
              onChange={(e) => setMaxEntries(Number(e.target.value))}
              min={1}
              max={200}
              className="burp-input text-xs w-16"
            />
          </label>
          <span className="text-[10px] text-burp-text-muted">({candidates.length} matched)</span>
          <label className="text-[10px] text-burp-text flex items-center gap-1 cursor-pointer">
            <input type="checkbox" checked={onlyBypasses} onChange={(e) => setOnlyBypasses(e.target.checked)} className="accent-burp-accent" />
            Flagged only
          </label>
          <button onClick={addRole} className="burp-btn text-xs py-1 flex items-center gap-1">
            <Plus size={11} /> Add Role
          </button>
          <button
            onClick={handleRun}
            disabled={running}
            className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1.5 disabled:opacity-50"
          >
            <Play size={11} /> {running ? 'Running Matrix…' : 'Run Matrix'}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
          {roles.map((r) => (
            <div key={r.id} className="border border-burp-border rounded p-2 bg-burp-bg space-y-1.5">
              <div className="flex items-center gap-1.5">
                <input
                  value={r.name}
                  onChange={(e) => updateRole(r.id, { name: e.target.value })}
                  className="burp-input text-xs py-0.5 flex-1 font-medium"
                  placeholder="Role name"
                />
                <label className="text-[10px] text-burp-text-muted flex items-center gap-1 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={r.anonymous}
                    onChange={(e) => updateRole(r.id, { anonymous: e.target.checked })}
                    className="accent-burp-accent"
                  />
                  Anon
                </label>
                {roles.length > 1 && (
                  <button onClick={() => removeRole(r.id)} className="text-burp-text-muted hover:text-red-400">
                    <Trash2 size={11} />
                  </button>
                )}
              </div>
              {!r.anonymous && (
                <textarea
                  value={r.headerBlock}
                  onChange={(e) => updateRole(r.id, { headerBlock: e.target.value })}
                  rows={2}
                  className="burp-input w-full text-[11px] font-mono resize-none"
                  placeholder="Authorization: Bearer ...&#10;Cookie: session=..."
                />
              )}
            </div>
          ))}
        </div>
      </div>

      <div className="flex-1 min-h-0 overflow-auto">
        {visibleRows.length === 0 ? (
          <div className="flex items-center justify-center h-full text-xs text-burp-text-muted">
            {rows.length > 0 ? 'No flagged bypasses in this matrix run.' : 'Configure 2+ roles above and click Run Matrix to test access control across roles.'}
          </div>
        ) : (
          <table className="w-full text-xs border-collapse">
            <thead className="sticky top-0 bg-burp-sidebar border-b border-burp-border">
              <tr>
                <th className="text-left px-3 py-1.5 font-medium text-burp-text-muted">Endpoint</th>
                <th className="text-left px-2 py-1.5 font-medium text-burp-text-muted w-24">Baseline</th>
                {headerRoles.map((name, idx) => (
                  <th key={`${name}-${idx}`} className="text-left px-2 py-1.5 font-medium text-burp-text-muted">{name}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-burp-border/30">
              {visibleRows.map((row) => (
                <tr key={row.entry_id} className="hover:bg-burp-selected/30">
                  <td className="px-3 py-1.5 font-mono max-w-[360px] truncate" title={row.url}>
                    <span className="text-burp-accent font-bold mr-1.5">{row.method}</span>
                    {row.url}
                  </td>
                  <td className="px-2 py-1.5 font-mono text-burp-text-muted">
                    {row.orig_status} ({row.orig_length}B)
                  </td>
                  {row.cells.map((cell, idx) => (
                    <td key={idx} className="px-2 py-1.5">
                      <span
                        title={cell.detail || `${cell.status} (${cell.length}B, ${Math.round(cell.similarity * 100)}% similar)`}
                        className={clsx('inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] font-mono', verdictBadgeClass(cell.verdict))}
                      >
                        {cell.verdict === 'bypass' ? <ShieldAlert size={10} /> : cell.verdict === 'enforced' ? <CheckCircle2 size={10} /> : null}
                        {cell.verdict.toUpperCase()} · {cell.status}
                      </span>
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
