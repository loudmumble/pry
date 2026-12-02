import { useMemo, useRef, useState } from 'react'
import clsx from 'clsx'
import { Copy, Plus, Trash2 } from 'lucide-react'
import { useToastStore } from '../../store/toastStore'
import { useSettingsStore } from '../../store/settingsStore'
import { parseJSONBody } from '../../utils/parseParams'
import { findJwts, decodeJwt, buildJwt, buildUnsignedJwt, signJwtHmac, describeExpiry, parseGraphqlBody, buildGraphqlBody } from '../../utils/jwt'
import {
  Pair, HeaderField, SetCookie,
  parseMessage, setHeaders, urlDecode,
  getQueryPairs, setQueryPairs, getCookiePairs, setCookiePairs,
  getFormPairs, setFormPairs, isFormBody, getHeader, getSetCookies,
} from '../../utils/httpMessage'
import { writeClipboard } from '../../utils/clipboard'

function copy(text: string) {
  void writeClipboard(text)
  useToastStore.getState().addToast('Copied to clipboard', 'success')
}

/**
 * Rows being edited in a table, kept in sync with the raw message.
 *
 * While the user types, the rows are the source of truth (so a half-typed row
 * — an empty name, say — is not lost by re-parsing the text it produced). As
 * soon as the raw message changes for any other reason (an edit in the Raw
 * tab, a different request being selected) the rows are derived from it again.
 */
function useRows<T>(raw: string, derive: (raw: string) => T[]): [T[], (rows: T[], emittedRaw: string) => void] {
  const emitted = useRef<string | null>(null)
  const [draft, setDraft] = useState<T[]>([])
  const derived = useMemo(() => derive(raw), [raw, derive])
  const rows = emitted.current === raw ? draft : derived
  const commit = (next: T[], emittedRaw: string) => {
    emitted.current = emittedRaw
    setDraft(next)
  }
  return [rows, commit]
}

const cellInput =
  'w-full bg-transparent border border-transparent hover:border-burp-border focus:border-burp-accent ' +
  'focus:bg-burp-bg rounded px-1.5 py-0.5 text-xs font-mono text-burp-text outline-none'

interface PairTableProps {
  title: string
  rows: Pair[]
  editable: boolean
  onRowsChange?: (rows: Pair[]) => void
  nameHeader?: string
  /** Show the URL-decoded form under values that are percent-encoded. */
  showDecoded?: boolean
  emptyText: string
  highlightNames?: Set<string>
}

/** A name/value table. Values are shown and edited exactly as they are on the
 *  wire — nothing is encoded or decoded behind the tester's back. */
export function PairTable({
  title, rows, editable, onRowsChange, nameHeader = 'Name', showDecoded, emptyText, highlightNames,
}: PairTableProps) {
  const update = (i: number, patch: Partial<Pair>) => {
    onRowsChange?.(rows.map((r, idx) => (idx === i ? { ...r, ...patch } : r)))
  }
  return (
    <div className="mb-4">
      <div className="flex items-center gap-2 mb-1 border-b border-burp-border pb-1">
        <span className="text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold flex-1">
          {title} ({rows.filter((r) => r.name !== '' || r.value !== '').length})
        </span>
        {editable && (
          <button
            onClick={() => onRowsChange?.([...rows, { name: '', value: '' }])}
            className="flex items-center gap-1 text-[10px] text-burp-text-muted hover:text-burp-accent transition-colors"
            title={`Add to ${title.toLowerCase()}`}
          >
            <Plus size={10} /> Add
          </button>
        )}
      </div>
      {rows.length === 0 ? (
        <div className="text-xs text-burp-text-muted py-1.5 px-1">{emptyText}</div>
      ) : (
        <table className="w-full text-xs border-collapse table-fixed">
          <thead>
            <tr>
              <th className="text-left px-1.5 py-1 text-burp-text-muted font-medium w-1/3">{nameHeader}</th>
              <th className="text-left px-1.5 py-1 text-burp-text-muted font-medium">Value</th>
              <th className="w-12" />
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => {
              const decoded = showDecoded ? urlDecode(row.value) : row.value
              const flagged = highlightNames?.has(row.name.toLowerCase())
              return (
                <tr key={i} className={clsx('group border-b border-burp-border/30 align-top', flagged && 'bg-burp-accent/10')}>
                  <td className="px-0.5 py-0.5">
                    {editable ? (
                      <input
                        value={row.name}
                        onChange={(e) => update(i, { name: e.target.value })}
                        className={clsx(cellInput, 'text-burp-accent')}
                        spellCheck={false}
                        placeholder="name"
                        aria-label={`${nameHeader} ${i + 1}`}
                      />
                    ) : (
                      <span className="block px-1.5 py-0.5 font-mono text-burp-accent break-all">{row.name}</span>
                    )}
                    {flagged && (
                      <span className="ml-1.5 px-1 rounded bg-burp-accent/20 text-burp-accent text-[9px] font-semibold uppercase" title="Configured session token">
                        session
                      </span>
                    )}
                  </td>
                  <td className="px-0.5 py-0.5">
                    {editable ? (
                      <input
                        value={row.value}
                        onChange={(e) => update(i, { value: e.target.value })}
                        className={cellInput}
                        spellCheck={false}
                        placeholder="value"
                        aria-label={`Value ${i + 1}`}
                      />
                    ) : (
                      <span className="block px-1.5 py-0.5 font-mono text-burp-text break-all">
                        {row.value || <span className="text-burp-text-muted italic">empty</span>}
                      </span>
                    )}
                    {decoded !== row.value && (
                      <span className="block px-1.5 pb-0.5 font-mono text-[10px] text-burp-text-muted break-all" title="URL-decoded">
                        {decoded}
                      </span>
                    )}
                  </td>
                  <td className="px-0.5 py-1 text-right whitespace-nowrap">
                    <button onClick={() => copy(row.value)} className="text-burp-text-muted hover:text-burp-text p-0.5 opacity-0 group-hover:opacity-100 focus:opacity-100" title="Copy value">
                      <Copy size={11} />
                    </button>
                    {editable && (
                      <button
                        onClick={() => onRowsChange?.(rows.filter((_, idx) => idx !== i))}
                        className="text-burp-text-muted hover:text-burp-method-delete p-0.5 opacity-0 group-hover:opacity-100 focus:opacity-100"
                        title="Remove"
                      >
                        <Trash2 size={11} />
                      </button>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
    </div>
  )
}

interface TabProps {
  raw: string
  editable: boolean
  onChange?: (raw: string) => void
}

const deriveHeaders = (raw: string): HeaderField[] => parseMessage(raw).headers

/** Headers as an ordered table. Order, casing and duplicates are preserved. */
export function HeadersTab({ raw, editable, onChange }: TabProps) {
  const [rows, commit] = useRows(raw, deriveHeaders)
  const startLine = useMemo(() => parseMessage(raw).startLine, [raw])
  const apply = (next: HeaderField[]) => {
    // A colon-less line stays verbatim until it is given a value.
    const fields = next
      .filter((r) => r.name.trim() !== '')
      .map((r) => ({ name: r.name, value: r.value, bare: r.bare && r.value === '' }))
    const out = setHeaders(raw, fields)
    commit(next, out)
    onChange?.(out)
  }
  return (
    <div className="h-full overflow-y-auto p-3 bg-burp-panel">
      <div className="mb-3 font-mono text-xs text-burp-text-bright break-all">{startLine}</div>
      <PairTable title="Headers" rows={rows} editable={editable} onRowsChange={apply} emptyText="No headers" />
    </div>
  )
}

/** Request parameters: query string, urlencoded body and cookies are editable
 *  in place; JSON bodies are listed (edit those in Pretty or Raw). */
export function ParamsTab({ raw, editable, onChange }: TabProps) {
  const sessionTokens = useSettingsStore((s) => s.settings.session_tokens)
  const tokenSet = useMemo(
    () => new Set((sessionTokens || []).map((t) => t.toLowerCase()).filter(Boolean)),
    [sessionTokens],
  )
  const [query, commitQuery] = useRows(raw, getQueryPairs)
  const [cookies, commitCookies] = useRows(raw, getCookiePairs)
  const [form, commitForm] = useRows(raw, getFormPairs)

  const msg = useMemo(() => parseMessage(raw), [raw])
  const formBody = isFormBody(msg.headers)
  const jsonParams = useMemo(() => {
    if (formBody || !msg.body.trim()) return []
    const ct = getHeader(msg.headers, 'content-type').toLowerCase()
    const looksJson = ct.includes('json') || /^[\s]*[{[]/.test(msg.body)
    return looksJson ? parseJSONBody(msg.body).map((p) => ({ name: p.name, value: p.value })) : []
  }, [msg, formBody])

  const emit = (out: string) => onChange?.(out)

  return (
    <div className="h-full overflow-y-auto p-3 bg-burp-panel">
      <PairTable
        title="Query parameters" rows={query} editable={editable} showDecoded highlightNames={tokenSet}
        emptyText="No query string"
        onRowsChange={(next) => { const out = setQueryPairs(raw, next); commitQuery(next, out); emit(out) }}
      />
      {(formBody || form.length > 0) && (
        <PairTable
          title="Body parameters" rows={form} editable={editable} showDecoded highlightNames={tokenSet}
          emptyText="Empty form body"
          onRowsChange={(next) => { const out = setFormPairs(raw, next); commitForm(next, out); emit(out) }}
        />
      )}
      {jsonParams.length > 0 && (
        <PairTable title="JSON body" nameHeader="Path" rows={jsonParams} editable={false} highlightNames={tokenSet} emptyText="" />
      )}
      <PairTable
        title="Cookies" rows={cookies} editable={editable} highlightNames={tokenSet}
        emptyText="No Cookie header"
        onRowsChange={(next) => { const out = setCookiePairs(raw, next); commitCookies(next, out); emit(out) }}
      />
      {!formBody && jsonParams.length === 0 && msg.body.trim() !== '' && (
        <div className="text-xs text-burp-text-muted">
          The body is not form-encoded or JSON — edit it in the Raw tab.
        </div>
      )}
    </div>
  )
}

function Flag({ on, label }: { on: boolean; label: string }) {
  return (
    <span
      className={clsx(
        'px-1 py-0.5 rounded text-[9px] font-semibold uppercase tracking-wider border',
        on ? 'text-green-400 border-green-800/50 bg-green-950/30' : 'text-burp-text-muted border-burp-border line-through opacity-60',
      )}
    >
      {label}
    </span>
  )
}

/** Cookies set by a response, with the attributes that matter in a review. */
export function SetCookiesTab({ raw }: { raw: string }) {
  const cookies: SetCookie[] = useMemo(() => getSetCookies(raw), [raw])
  if (cookies.length === 0) {
    return (
      <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
        This response sets no cookies.
      </div>
    )
  }
  return (
    <div className="h-full overflow-auto p-3 bg-burp-panel">
      <table className="w-full text-xs border-collapse">
        <thead>
          <tr>
            {['Name', 'Value', 'Domain', 'Path', 'Expires', 'Flags', 'Review'].map((h) => (
              <th key={h} className="text-left px-2 py-1 text-burp-text-muted font-medium border-b border-burp-border">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {cookies.map((c, i) => (
            <tr key={i} className="group border-b border-burp-border/30 align-top hover:bg-burp-selected/40">
              <td className="px-2 py-1.5 font-mono text-burp-accent break-all">{c.name}</td>
              <td className="px-2 py-1.5 font-mono text-burp-text break-all">
                {c.value.length > 80 ? `${c.value.slice(0, 80)}…` : c.value}
                <button onClick={() => copy(c.value)} className="ml-1 text-burp-text-muted hover:text-burp-text opacity-0 group-hover:opacity-100 focus:opacity-100" title="Copy value">
                  <Copy size={10} />
                </button>
              </td>
              <td className="px-2 py-1.5 font-mono text-burp-text">{c.domain || <span className="text-burp-text-muted">host-only</span>}</td>
              <td className="px-2 py-1.5 font-mono text-burp-text">{c.path || '/'}</td>
              <td className="px-2 py-1.5 font-mono text-burp-text whitespace-nowrap">
                {c.maxAge ? `Max-Age ${c.maxAge}` : c.expires || <span className="text-burp-text-muted">session</span>}
              </td>
              <td className="px-2 py-1.5 whitespace-nowrap space-x-1">
                <Flag on={c.secure} label="Secure" />
                <Flag on={c.httpOnly} label="HttpOnly" />
                <Flag on={!!c.sameSite} label={c.sameSite ? `SameSite=${c.sameSite}` : 'SameSite'} />
              </td>
              <td className="px-2 py-1.5 text-orange-400">{c.issues.join(', ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ─── JWT ─────────────────────────────────────────────────────────────────────

const areaClass = 'burp-input w-full text-xs font-mono resize-y'

/** Decode every JWT in the message; when editable, edit claims and write the
 *  token back unsigned-as-is, re-signed with a secret, or as alg:none. */
export function JwtTab({ raw, editable, onChange }: TabProps) {
  const tokens = useMemo(() => findJwts(raw), [raw])
  const [index, setIndex] = useState(0)
  const current = tokens[Math.min(index, tokens.length - 1)]
  const decoded = useMemo(() => (current ? decodeJwt(current.token) : null), [current])
  const [header, setHeader] = useState('')
  const [payload, setPayload] = useState('')
  const [secret, setSecret] = useState('')
  const [error, setError] = useState('')

  // Reload the editors when a different token is shown.
  const loadedFor = useRef('')
  if (decoded && current && loadedFor.current !== current.token) {
    loadedFor.current = current.token
    setHeader(decoded.header)
    setPayload(decoded.payload)
    setError('')
  }

  if (!current || !decoded) {
    return <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">No JSON Web Token in this message.</div>
  }

  const replace = (token: string) => {
    loadedFor.current = token
    onChange?.(raw.slice(0, current.start) + token + raw.slice(current.start + current.token.length))
  }
  const attempt = async (build: () => string | Promise<string>) => {
    try {
      setError('')
      replace(await build())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }
  const expiry = describeExpiry(payload)
  const hmac = ['HS256', 'HS384', 'HS512'].includes(decoded.alg) ? decoded.alg : 'HS256'

  return (
    <div className="h-full overflow-y-auto p-3 bg-burp-panel space-y-3">
      <div className="flex items-center gap-2 text-xs">
        {tokens.length > 1 && (
          <select value={Math.min(index, tokens.length - 1)} onChange={(e) => setIndex(Number(e.target.value))} className="burp-input text-xs" aria-label="Token">
            {tokens.map((t, i) => <option key={t.start} value={i}>Token {i + 1} (offset {t.start})</option>)}
          </select>
        )}
        <span className="text-burp-text-muted">alg</span>
        <span className={clsx('font-mono', decoded.alg.toLowerCase() === 'none' ? 'text-red-400' : 'text-burp-text')}>{decoded.alg || '(missing)'}</span>
        {expiry && <span className={clsx('font-mono', expiry.startsWith('expired') ? 'text-orange-400' : 'text-burp-text-muted')}>{expiry}</span>}
        <div className="flex-1" />
        <button onClick={() => copy(current.token)} className="burp-btn text-xs py-0.5 px-2">Copy token</button>
      </div>
      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-1" htmlFor="jwt-header">Header</label>
        <textarea id="jwt-header" value={header} onChange={(e) => setHeader(e.target.value)} readOnly={!editable} rows={4} spellCheck={false} className={areaClass} />
      </div>
      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-1" htmlFor="jwt-payload">Payload</label>
        <textarea id="jwt-payload" value={payload} onChange={(e) => setPayload(e.target.value)} readOnly={!editable} rows={10} spellCheck={false} className={areaClass} />
      </div>
      <div className="text-xs">
        <span className="text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold">Signature</span>
        <div className="font-mono text-burp-text-muted break-all mt-1">{decoded.signature || '(none)'}</div>
      </div>
      {editable && (
        <div className="space-y-2 border-t border-burp-border pt-3">
          <div className="flex items-center gap-2">
            <button onClick={() => void attempt(() => buildJwt(header, payload, decoded.signature))} className="burp-btn text-xs py-1 px-2" title="Write the edited header and payload back with the original signature. It no longer verifies — this tests whether the server checks the signature.">
              Apply, keep signature
            </button>
            <button onClick={() => void attempt(() => buildUnsignedJwt(header, payload))} className="burp-btn text-xs py-1 px-2" title='Set "alg" to none and drop the signature.'>
              Apply as alg: none
            </button>
          </div>
          <div className="flex items-center gap-2">
            <input value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="HMAC secret" className="burp-input text-xs font-mono flex-1" spellCheck={false} aria-label="HMAC secret" />
            <button onClick={() => void attempt(() => signJwtHmac(header, payload, secret, hmac))} disabled={!secret} className="burp-btn-accent text-xs py-1 px-2 disabled:opacity-50">
              Sign with {hmac}
            </button>
          </div>
          {error && <p className="text-xs text-burp-method-delete font-mono break-all">{error}</p>}
        </div>
      )}
    </div>
  )
}

// ─── GraphQL ─────────────────────────────────────────────────────────────────

/** The query and variables of a GraphQL request body. */
export function GraphqlTab({ raw, editable, onChange }: TabProps) {
  const body = useMemo(() => parseMessage(raw).body, [raw])
  const gql = useMemo(() => parseGraphqlBody(body), [body])
  const [query, setQuery] = useState('')
  const [variables, setVariables] = useState('')
  const [error, setError] = useState('')

  const loadedFor = useRef<string | null>(null)
  if (gql && loadedFor.current !== body) {
    loadedFor.current = body
    setQuery(gql.query)
    setVariables(gql.variables)
    setError('')
  }

  if (!gql) {
    return <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">This request body is not a GraphQL operation.</div>
  }

  const apply = () => {
    try {
      const next = buildGraphqlBody(body, query, variables)
      loadedFor.current = next
      setError('')
      onChange?.(raw.slice(0, raw.length - body.length) + next)
    } catch (e) {
      setError(`Variables must be valid JSON: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  return (
    <div className="h-full overflow-y-auto p-3 bg-burp-panel space-y-3">
      <div className="text-xs">
        <span className="text-burp-text-muted">Operation </span>
        <span className="font-mono text-burp-accent">{gql.operationName || '(anonymous)'}</span>
      </div>
      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-1" htmlFor="gql-query">Query</label>
        <textarea id="gql-query" value={query} onChange={(e) => setQuery(e.target.value)} readOnly={!editable} rows={14} spellCheck={false} className={areaClass} />
      </div>
      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-1" htmlFor="gql-vars">Variables</label>
        <textarea id="gql-vars" value={variables} onChange={(e) => setVariables(e.target.value)} readOnly={!editable} rows={6} spellCheck={false} placeholder="{}" className={areaClass} />
      </div>
      {editable && (
        <div className="flex items-center gap-2">
          <button onClick={apply} className="burp-btn-accent text-xs py-1 px-3">Apply to request</button>
          {error && <span className="text-xs text-burp-method-delete">{error}</span>}
        </div>
      )}
    </div>
  )
}
