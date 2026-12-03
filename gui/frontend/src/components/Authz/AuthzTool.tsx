import { useEffect, useMemo, useState } from 'react'
import clsx from 'clsx'
import { Play, Send, ShieldAlert } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useToastStore } from '../../store/toastStore'
import { isWailsReady } from '../../store/wailsEnv'
import { MethodBadge } from '../Common/MethodBadge'
import { parseAuthzHeaders, pickAuthzCandidates, AUTHZ_VERDICTS, AuthzRow } from '../../utils/authz'
import { buildMessage } from '../../utils/httpMessage'
import { decodeBody } from '../../utils/decodeBody'
import { AuthzMatrixPanel } from './AuthzMatrixPanel'

interface AuthzBackend {
  AuthzCompare?: (req: {
    entry_ids: string[]
    alt_headers: { name: string; value: string }[]
    session_headers: string[]
    test_anonymous: boolean
    timeout_ms: number
  }) => Promise<AuthzRow[] | null>
}

function backend(): AuthzBackend {
  return (window as unknown as { go?: { main?: { App?: AuthzBackend } } }).go?.main?.App ?? {}
}

/**
 * Authorization tester: replays requests from the proxy history as a second
 * user and anonymously, and shows which ones the second user can make with the
 * same result as the owner.
 */
export function AuthzTool() {
  const history = useProxyStore((s) => s.history)
  const toast = useToastStore((s) => s.addToast)
  const [hostFilter, setHostFilter] = useState('')
  const [headersText, setHeadersText] = useState('')
  const [testAnonymous, setTestAnonymous] = useState(true)
  const [skipStatic, setSkipStatic] = useState(true)
  const [limit, setLimit] = useState(100)
  const [running, setRunning] = useState(false)
  const [rows, setRows] = useState<AuthzRow[]>([])
  const [onlyFlagged, setOnlyFlagged] = useState(false)
  const [authzMode, setAuthzMode] = useState<'compare' | 'matrix'>('compare')

  const candidates = useMemo(
    () => pickAuthzCandidates(history, { host: hostFilter, skipStatic, limit }),
    [history, hostFilter, skipStatic, limit],
  )
  const parsed = useMemo(() => parseAuthzHeaders(headersText), [headersText])

  // Rows arrive one by one while a run is in progress.
  useEffect(() => {
    const rt = (window as unknown as { runtime?: { EventsOn?: (n: string, cb: (d: unknown) => void) => () => void } }).runtime
    if (!rt?.EventsOn) return
    return rt.EventsOn('authz:row', (data) => {
      const row = data as AuthzRow | null
      if (row) setRows((prev) => [...prev, row])
    })
  }, [])

  const run = async () => {
    if (!isWailsReady() || !backend().AuthzCompare) {
      toast('The authorization tester needs a rebuilt application (backend call missing)', 'error')
      return
    }
    if (parsed.headers.length === 0) {
      toast('Enter the second session as headers, one per line (for example "Cookie: session=…")', 'warn')
      return
    }
    if (candidates.length === 0) {
      toast('No requests in the history match — browse the target as the first user, then run this', 'warn')
      return
    }
    setRows([])
    setRunning(true)
    try {
      const result = await backend().AuthzCompare!({
        entry_ids: candidates.map((e) => e.id),
        alt_headers: parsed.headers,
        session_headers: [],
        test_anonymous: testAnonymous,
        timeout_ms: 15000,
      })
      setRows(result || [])
      const flagged = (result || []).filter((r) => r.verdict === 'bypass').length
      toast(flagged > 0 ? `${flagged} request(s) the second session can make like the owner` : 'No access control differences flagged', flagged > 0 ? 'warn' : 'success')
    } catch (e) {
      toast(`Authorization test failed: ${e}`, 'error')
    } finally {
      setRunning(false)
    }
  }

  const sendToRepeater = (row: AuthzRow) => {
    const entry = history.find((e) => e.id === row.entry_id)
    if (!entry) return
    const altNames = new Set(parsed.headers.map((h) => h.name.toLowerCase()))
    const headers = Object.entries(entry.request_headers || {})
      .filter(([name]) => !altNames.has(name.toLowerCase()))
      .flatMap(([name, values]) => (values || []).map((value) => ({ name, value })))
    const scheme = entry.url?.startsWith('http://') ? 'http' : 'https'
    useRepeaterStore.getState().addTab({
      // The request as the second session sends it, ready to confirm by hand.
      rawRequest: buildMessage({
        startLine: `${entry.method} ${entry.path} HTTP/1.1`,
        headers: [...headers, ...parsed.headers],
        body: decodeBody(entry.request_body, { sanitize: false }),
        eol: '\r\n',
      }),
      url: `${scheme}://${entry.host}${entry.path}`,
      method: entry.method,
    })
    useNavigationStore.getState().highlightTool('repeater')
    toast('Sent to Repeater with the second session', 'success')
  }

  const shown = onlyFlagged ? rows.filter((r) => r.verdict === 'bypass' || r.verdict === 'different') : rows

  if (authzMode === 'matrix') {
    return (
      <div className="flex flex-col h-full">
        <div className="flex items-center gap-1 px-3 bg-burp-panel border-b border-burp-border shrink-0">
          <button onClick={() => setAuthzMode('compare')} className="tool-tab">2-Session Compare</button>
          <button onClick={() => setAuthzMode('matrix')} className="tool-tab active">Multi-Role Matrix</button>
        </div>
        <div className="flex-1 min-h-0">
          <AuthzMatrixPanel />
        </div>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-1 px-3 bg-burp-panel border-b border-burp-border shrink-0">
        <button onClick={() => setAuthzMode('compare')} className="tool-tab active">2-Session Compare</button>
        <button onClick={() => setAuthzMode('matrix')} className="tool-tab">Multi-Role Matrix</button>
      </div>
      <div className="p-3 border-b border-burp-border bg-burp-panel space-y-2 shrink-0">
        <div className="flex items-center gap-2">
          <ShieldAlert size={14} className="text-burp-accent" />
          <span className="text-sm font-semibold text-burp-text-bright">Authorization tester</span>
          <span className="text-xs text-burp-text-muted">
            Browse the target as user A, then replay that traffic as user B and with no session.
          </span>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1" htmlFor="authz-headers">
              Second session (user B) — one header per line
            </label>
            <textarea
              id="authz-headers"
              value={headersText}
              onChange={(e) => setHeadersText(e.target.value)}
              rows={3}
              spellCheck={false}
              placeholder={'Cookie: session=…\nAuthorization: Bearer …'}
              className="burp-input w-full text-xs font-mono resize-y"
            />
            {parsed.invalid.length > 0 && (
              <p className="text-[10px] text-burp-method-delete mt-0.5">Not a header (needs "Name: value"): {parsed.invalid.join(' | ')}</p>
            )}
          </div>
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <label className="text-xs text-burp-text-muted" htmlFor="authz-host">Host contains</label>
              <input id="authz-host" value={hostFilter} onChange={(e) => setHostFilter(e.target.value)} placeholder="all hosts" className="burp-input text-xs flex-1 font-mono" spellCheck={false} />
              <label className="text-xs text-burp-text-muted" htmlFor="authz-limit">Max</label>
              <input id="authz-limit" type="number" min={1} max={500} value={limit} onChange={(e) => setLimit(Math.min(500, Math.max(1, parseInt(e.target.value, 10) || 1)))} className="burp-input text-xs w-20" />
            </div>
            <div className="flex items-center gap-4 text-xs text-burp-text">
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={testAnonymous} onChange={(e) => setTestAnonymous(e.target.checked)} className="accent-burp-accent" />
                Also test with no session
              </label>
              <label className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={skipStatic} onChange={(e) => setSkipStatic(e.target.checked)} className="accent-burp-accent" />
                Skip static files
              </label>
            </div>
            <div className="flex items-center gap-2">
              <button onClick={() => void run()} disabled={running} className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1.5 disabled:opacity-60">
                <Play size={11} /> {running ? `Testing… ${rows.length}/${candidates.length}` : `Test ${candidates.length} request${candidates.length === 1 ? '' : 's'}`}
              </button>
              <span className="text-[10px] text-burp-text-muted">
                Sends {testAnonymous ? 3 : 2} requests per row, including state-changing ones (POST, DELETE) exactly as recorded.
              </span>
            </div>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-3 px-3 py-1 border-b border-burp-border text-xs text-burp-text-muted shrink-0">
        {Object.entries(AUTHZ_VERDICTS).map(([key, v]) => {
          const n = rows.filter((r) => r.verdict === key).length
          return n > 0 ? <span key={key} className={v.color}>{v.label} {n}</span> : null
        })}
        <div className="flex-1" />
        <label className="flex items-center gap-1.5 cursor-pointer">
          <input type="checkbox" checked={onlyFlagged} onChange={(e) => setOnlyFlagged(e.target.checked)} className="accent-burp-accent" />
          Only flagged
        </label>
      </div>

      <div className="flex-1 overflow-auto">
        {rows.length === 0 ? (
          <div className="flex items-center justify-center h-full text-sm text-burp-text-muted">
            {running ? 'Waiting for the first result…' : 'No results yet.'}
          </div>
        ) : (
          <table className="w-full text-xs border-collapse">
            <thead className="sticky top-0 bg-burp-panel">
              <tr>
                {['Verdict', 'Method', 'URL', 'Owner', 'User B', 'Anonymous', 'Why', ''].map((h) => (
                  <th key={h} className="text-left px-2 py-1 font-medium text-burp-text-muted border-b border-burp-border">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {shown.map((row, i) => {
                const v = AUTHZ_VERDICTS[row.verdict] ?? AUTHZ_VERDICTS.error
                return (
                  <tr key={`${row.entry_id}-${i}`} className={clsx('border-b border-burp-border/30 hover:bg-burp-selected/40', row.verdict === 'bypass' && 'bg-red-950/20')}>
                    <td className={clsx('px-2 py-1 font-semibold whitespace-nowrap', v.color)}>{v.label}</td>
                    <td className="px-2 py-1"><MethodBadge method={row.method} /></td>
                    <td className="px-2 py-1 font-mono break-all text-burp-text">{row.url}</td>
                    <td className="px-2 py-1 font-mono whitespace-nowrap">{row.orig_status || '—'} · {row.orig_length}</td>
                    <td className="px-2 py-1 font-mono whitespace-nowrap">{row.alt_status || '—'} · {row.alt_length}</td>
                    <td className="px-2 py-1 font-mono whitespace-nowrap">{row.anon_status ? `${row.anon_status} · ${row.anon_length}` : '—'}</td>
                    <td className="px-2 py-1 text-burp-text-muted">{row.detail}</td>
                    <td className="px-2 py-1">
                      <button onClick={() => sendToRepeater(row)} className="text-burp-text-muted hover:text-burp-accent" title="Open in Repeater as user B">
                        <Send size={11} />
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
