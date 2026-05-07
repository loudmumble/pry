import { useState } from 'react'
import { Search, Copy, ChevronDown, ChevronRight, Eye, EyeOff, Filter, X as XIcon, ArrowRight } from 'lucide-react'
import clsx from 'clsx'
import { useToastStore } from '../../store/toastStore'
import {
  parseRequestParams, parseResponseParams,
  paramTypeLabel, paramTypeColor, HttpParam,
} from '../../utils/parseParams'

// ─── Non-printable rendering ─────────────────────────────────────────────────

function renderNonPrintable(text: string): string {
  return text
    .replace(/\r\n/g, '\\r\\n\n')
    .replace(/\r/g, '\\r\n')
    .replace(/\n/g, '\\n\n')
    .replace(/\t/g, '\\t')
    .replace(/\0/g, '\\0')
    .replace(/[\x01-\x08\x0B\x0C\x0E-\x1F\x7F]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`)
}

// ─── Auto-decode detection ────────────────────────────────────────────────────

interface DecodedValue { encoding: string; decoded: string }

function tryBase64Decode(input: string): string | null {
  if (input.length < 4) return null
  if (!/^[A-Za-z0-9+/=_-]+$/.test(input)) return null
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
    const decoded = atob(padded)
    const bytes = new Uint8Array(decoded.length)
    for (let i = 0; i < decoded.length; i++) bytes[i] = decoded.charCodeAt(i)
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
      if (text.length > 0 && !/[\x00-\x08\x0E-\x1F]/.test(text)) return text
    } catch { return null }
    return null
  } catch { return null }
}

function detectEncoding(value: string): DecodedValue | null {
  const trimmed = value.trim()
  if (!trimmed || trimmed.length < 4) return null

  // JWT
  if (trimmed.startsWith('eyJ') && trimmed.split('.').length === 3) {
    const parts = trimmed.split('.')
    const header = tryBase64Decode(parts[0])
    const payload = tryBase64Decode(parts[1])
    const sections: string[] = []
    if (header) { try { sections.push('Header: ' + JSON.stringify(JSON.parse(header), null, 2)) } catch { sections.push('Header: ' + header) } }
    if (payload) { try { sections.push('Payload: ' + JSON.stringify(JSON.parse(payload), null, 2)) } catch { sections.push('Payload: ' + payload) } }
    if (sections.length > 0) return { encoding: 'JWT', decoded: sections.join('\n\n') }
  }

  // URL-encoded
  if (/%[0-9A-Fa-f]{2}/.test(trimmed)) {
    try {
      const decoded = decodeURIComponent(trimmed)
      if (decoded !== trimmed) return { encoding: 'URL-encoded', decoded }
    } catch { void 0 }
  }

  // HTML entities
  if (/&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);/.test(trimmed)) {
    const el = document.createElement('textarea')
    el.innerHTML = trimmed
    if (el.value !== trimmed) return { encoding: 'HTML entities', decoded: el.value }
  }

  // Hex
  if (/^(?:0x)?[0-9a-fA-F]+$/.test(trimmed) && trimmed.length >= 8) {
    const hex = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed
    if (hex.length % 2 === 0) {
      try {
        const bytes = new Uint8Array(hex.length / 2)
        for (let i = 0; i < hex.length; i += 2) bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16)
        const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
        if (decoded.length > 0 && !/[\x00-\x08\x0E-\x1F]/.test(decoded)) return { encoding: 'Hex', decoded }
      } catch { void 0 }
    }
  }

  // Base64
  if (/^[A-Za-z0-9+/=]{20,}$/.test(trimmed)) {
    const decoded = tryBase64Decode(trimmed)
    if (decoded && decoded !== trimmed) return { encoding: 'Base64', decoded }
  }

  return null
}

// ─── Clipboard ───────────────────────────────────────────────────────────────

function copyToClipboard(text: string) {
  void navigator.clipboard.writeText(text)
  useToastStore.getState().addToast('Copied to clipboard', 'success')
}

// ─── Header value cell with auto-decode ─────────────────────────────────────

function HeaderValueCell({ value }: { value: string }) {
  const [expanded, setExpanded] = useState(false)
  const detected = detectEncoding(value)
  return (
    <td className="px-2 py-1.5 text-xs font-mono text-burp-text border-b border-burp-border/30 align-top">
      <div className="flex items-start gap-1">
        <span className="break-all flex-1">{value.length > 200 ? value.slice(0, 200) + '…' : value}</span>
        <div className="flex items-center gap-0.5 shrink-0">
          {detected && (
            <button onClick={() => setExpanded(!expanded)} className="text-burp-accent hover:text-burp-text-bright p-0.5 transition-colors" title={`Auto-decode (${detected.encoding})`}>
              <Search size={11} />
            </button>
          )}
          <button onClick={() => copyToClipboard(value)} className="text-burp-text-muted hover:text-burp-text p-0.5 transition-colors" title="Copy value">
            <Copy size={10} />
          </button>
        </div>
      </div>
      {expanded && detected && (
        <div className="mt-1.5 bg-burp-bg border border-burp-border rounded p-2">
          <div className="flex items-center justify-between mb-1">
            <span className="text-[10px] text-burp-accent font-semibold uppercase tracking-wider">{detected.encoding}</span>
            <button onClick={() => copyToClipboard(detected.decoded)} className="text-burp-text-muted hover:text-burp-text p-0.5 transition-colors" title="Copy decoded"><Copy size={10} /></button>
          </div>
          <pre className="text-xs font-mono text-burp-text-bright break-all whitespace-pre-wrap max-h-40 overflow-y-auto">{detected.decoded}</pre>
        </div>
      )}
    </td>
  )
}

// ─── Parameters table ────────────────────────────────────────────────────────

function ParamValueCell({ value }: { value: string }) {
  const [expanded, setExpanded] = useState(false)
  const detected = detectEncoding(value)
  const display = value.length > 120 ? value.slice(0, 120) + '…' : value
  return (
    <td className="px-2 py-1.5 text-xs font-mono text-burp-text border-b border-burp-border/30 align-top">
      <div className="flex items-start gap-1">
        <span className="break-all flex-1">{display || <span className="text-burp-text-muted italic">empty</span>}</span>
        <div className="flex items-center gap-0.5 shrink-0">
          {detected && (
            <button onClick={() => setExpanded(!expanded)} className="text-burp-accent hover:text-burp-text-bright p-0.5" title={`Decode (${detected.encoding})`}><Search size={11} /></button>
          )}
          <button onClick={() => copyToClipboard(value)} className="text-burp-text-muted hover:text-burp-text p-0.5" title="Copy"><Copy size={10} /></button>
        </div>
      </div>
      {expanded && detected && (
        <div className="mt-1.5 bg-burp-bg border border-burp-border rounded p-2">
          <div className="flex items-center justify-between mb-1">
            <span className="text-[10px] text-burp-accent font-semibold uppercase">{detected.encoding}</span>
            <button onClick={() => copyToClipboard(detected.decoded)} className="text-burp-text-muted hover:text-burp-text p-0.5"><Copy size={10} /></button>
          </div>
          <pre className="text-xs font-mono text-burp-text-bright break-all whitespace-pre-wrap max-h-32 overflow-y-auto">{detected.decoded}</pre>
        </div>
      )}
    </td>
  )
}

function ParamsTable({ params }: { params: HttpParam[] }) {
  if (params.length === 0) {
    return <div className="text-xs text-burp-text-muted py-2">No parameters</div>
  }
  return (
    <table className="w-full text-xs border-collapse">
      <thead>
        <tr>
          <th className="text-left px-2 py-1 text-burp-text-muted font-medium border-b border-burp-border w-36">Name</th>
          <th className="text-left px-2 py-1 text-burp-text-muted font-medium border-b border-burp-border">Value</th>
          <th className="text-left px-2 py-1 text-burp-text-muted font-medium border-b border-burp-border w-20">Type</th>
        </tr>
      </thead>
      <tbody>
        {params.map((p, i) => (
          <tr key={i} className="hover:bg-burp-selected/40 transition-colors">
            <td className="px-2 py-1.5 text-xs font-mono text-burp-accent font-medium border-b border-burp-border/30 align-top whitespace-nowrap">
              {p.name}
            </td>
            <ParamValueCell value={p.value} />
            <td className={clsx('px-2 py-1.5 text-[10px] border-b border-burp-border/30 align-top whitespace-nowrap font-semibold', paramTypeColor(p.type))}>
              {paramTypeLabel(p.type)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

// ─── Hidden header config ─────────────────────────────────────────────────────

const DEFAULT_HIDDEN_HEADERS = [
  'accept', 'accept-encoding', 'accept-language', 'connection', 'cache-control',
  'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'sec-fetch-dest',
  'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user', 'upgrade-insecure-requests',
]

// ─── Main component ───────────────────────────────────────────────────────────

export interface InspectorViewProps {
  method: string
  url: string
  protocol: string
  headers: Record<string, string[]>
  body: string
  isResponse?: boolean
  statusCode?: number
}

export function InspectorView({ method, url, protocol, headers, body, isResponse, statusCode }: InspectorViewProps) {
  const [showBody, setShowBody] = useState(false)
  const [showNonPrintable, setShowNonPrintable] = useState(false)
  const [hideHeaders, setHideHeaders] = useState(false)
  const [hiddenHeaders, setHiddenHeaders] = useState<Set<string>>(new Set(DEFAULT_HIDDEN_HEADERS))
  const [showHiddenConfig, setShowHiddenConfig] = useState(false)
  const [newHiddenHeader, setNewHiddenHeader] = useState('')

  // URL parsing
  let parsedHost = '', parsedPath = ''
  if (url) {
    try { const u = new URL(url); parsedHost = u.host; parsedPath = u.pathname + u.search }
    catch { parsedHost = url }
  }

  // Headers
  const allHeaderEntries: { name: string; value: string }[] = []
  for (const [name, values] of Object.entries(headers)) {
    for (const v of (values || [])) allHeaderEntries.push({ name, value: v })
  }
  const headerEntries = hideHeaders
    ? allHeaderEntries.filter(h => !hiddenHeaders.has(h.name.toLowerCase()))
    : allHeaderEntries
  const hiddenCount = allHeaderEntries.length - headerEntries.length

  // Parameters
  const allParams: HttpParam[] = isResponse
    ? parseResponseParams(body, headers)
    : parseRequestParams(parsedPath || url, body, headers)

  const queryParams = allParams.filter(p => p.type === 'query')
  const bodyParams = allParams.filter(p => p.type === 'body' || p.type === 'json' || p.type === 'multipart' || p.type === 'xml')
  const cookieParams = allParams.filter(p => p.type === 'cookie')

  // Response metadata derived from headers
  const contentTypeHeader = (headers['Content-Type']?.[0] || headers['content-type']?.[0] || '')
  const mimeType = contentTypeHeader.split(';')[0].trim()
  const charset = (() => { const m = /charset=([^\s;]+)/i.exec(contentTypeHeader); return m ? m[1] : '' })()
  const contentLength = headers['Content-Length']?.[0] || headers['content-length']?.[0] || ''
  const locationHeader = headers['Location']?.[0] || headers['location']?.[0] || ''
  const isRedirect = statusCode !== undefined && statusCode >= 300 && statusCode < 400

  // Status code parsed from protocol line (fallback)
  const statusLine = protocol // e.g. "HTTP/1.1 302 Found" or just "HTTP/1.1"
  const statusFromLine = (() => {
    const m = /^HTTP\/[\d.]+ (\d+)/.exec(statusLine)
    return m ? parseInt(m[1]) : statusCode
  })()

  return (
    <div className="h-full overflow-y-auto p-3 space-y-3">

      {/* ── Request attributes ── */}
      {!isResponse && method && (
        <div>
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-2 border-b border-burp-border pb-1">
            Request Attributes
          </div>
          <div className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <span className="text-burp-text-muted">Method</span>
            <span className="text-burp-text-bright font-mono font-semibold">{method}</span>
            <span className="text-burp-text-muted">URL</span>
            <span className="text-burp-text font-mono break-all">{url}</span>
            <span className="text-burp-text-muted">Protocol</span>
            <span className="text-burp-text font-mono">{protocol}</span>
            {parsedHost && (<><span className="text-burp-text-muted">Host</span><span className="text-burp-text font-mono">{parsedHost}</span></>)}
            {parsedPath && (<><span className="text-burp-text-muted">Path</span><span className="text-burp-text font-mono break-all">{parsedPath.split('?')[0]}</span></>)}
            {parsedPath.includes('?') && (<><span className="text-burp-text-muted">Query</span><span className="text-burp-text font-mono break-all">?{parsedPath.split('?')[1]}</span></>)}
          </div>
        </div>
      )}

      {/* ── Response attributes ── */}
      {isResponse && (
        <div>
          <div className="text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-2 border-b border-burp-border pb-1">
            Response Attributes
          </div>
          <div className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <span className="text-burp-text-muted">Status</span>
            <span className={clsx(
              'font-mono font-semibold',
              (statusFromLine ?? 0) >= 500 ? 'text-red-400' :
              (statusFromLine ?? 0) >= 400 ? 'text-orange-400' :
              (statusFromLine ?? 0) >= 300 ? 'text-yellow-400' :
              (statusFromLine ?? 0) >= 200 ? 'text-green-400' : 'text-burp-text-bright'
            )}>{statusLine}</span>
            {mimeType && (<><span className="text-burp-text-muted">MIME type</span><span className="text-burp-text font-mono">{mimeType}</span></>)}
            {charset && (<><span className="text-burp-text-muted">Charset</span><span className="text-burp-text font-mono">{charset}</span></>)}
            {contentLength && (<><span className="text-burp-text-muted">Content-Length</span><span className="text-burp-text font-mono">{contentLength} B</span></>)}
          </div>

          {/* ── Redirect banner ── */}
          {isRedirect && locationHeader && (
            <div className="mt-2 flex items-center gap-2 text-xs bg-yellow-400/10 border border-yellow-400/30 rounded px-2 py-1.5">
              <ArrowRight size={12} className="text-yellow-400 shrink-0" />
              <span className="text-burp-text-muted shrink-0">Redirects to</span>
              <span className="font-mono text-yellow-300 break-all">{locationHeader}</span>
              <button
                onClick={() => copyToClipboard(locationHeader)}
                className="text-burp-text-muted hover:text-burp-text ml-auto shrink-0"
                title="Copy redirect URL"
              >
                <Copy size={10} />
              </button>
            </div>
          )}
        </div>
      )}

      {/* ── Parameters ── */}
      {queryParams.length > 0 && (
        <Section title={`Query Parameters (${queryParams.length})`} defaultOpen={true}>
          <ParamsTable params={queryParams} />
        </Section>
      )}

      {bodyParams.length > 0 && (
        <Section title={`Body Parameters (${bodyParams.length})`} defaultOpen={true}>
          <ParamsTable params={bodyParams} />
        </Section>
      )}

      {cookieParams.length > 0 && (
        <Section title={isResponse ? `Set-Cookie Headers (${cookieParams.length})` : `Request Cookies (${cookieParams.length})`} defaultOpen={false}>
          <ParamsTable params={cookieParams} />
        </Section>
      )}

      {/* ── Headers ── */}
      <div>
        <div className="flex items-center gap-2 mb-2 border-b border-burp-border pb-1">
          <span className="text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold flex-1">
            Headers ({headerEntries.length}{hiddenCount > 0 ? `, ${hiddenCount} hidden` : ''})
          </span>
          <button
            onClick={() => setHideHeaders(!hideHeaders)}
            className={`flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded transition-colors ${hideHeaders ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted hover:text-burp-text'}`}
            title={hideHeaders ? 'Show all headers' : 'Hide specified headers'}
          >
            <Filter size={10} /><span>Hide</span>
          </button>
          {hideHeaders && (
            <button onClick={() => setShowHiddenConfig(!showHiddenConfig)} className="text-[10px] text-burp-text-muted hover:text-burp-text px-1 py-0.5 rounded transition-colors" title="Configure hidden headers">⚙</button>
          )}
        </div>

        {showHiddenConfig && hideHeaders && (
          <div className="mb-2 p-2 bg-burp-bg border border-burp-border rounded text-xs">
            <div className="flex items-center gap-1 mb-1.5">
              <input
                value={newHiddenHeader}
                onChange={(e) => setNewHiddenHeader(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && newHiddenHeader.trim()) {
                    setHiddenHeaders(new Set([...hiddenHeaders, newHiddenHeader.trim().toLowerCase()]))
                    setNewHiddenHeader('')
                  }
                }}
                placeholder="Header name to hide..."
                className="bg-burp-panel border border-burp-border rounded px-1.5 py-0.5 text-xs text-burp-text outline-none flex-1"
              />
              <button onClick={() => { if (newHiddenHeader.trim()) { setHiddenHeaders(new Set([...hiddenHeaders, newHiddenHeader.trim().toLowerCase()])); setNewHiddenHeader('') } }} className="text-burp-accent hover:text-burp-text-bright px-1">+</button>
            </div>
            <div className="flex flex-wrap gap-1">
              {[...hiddenHeaders].sort().map(h => (
                <span key={h} className="inline-flex items-center gap-0.5 bg-burp-panel border border-burp-border/50 rounded px-1.5 py-0.5 text-[10px] text-burp-text-muted">
                  {h}
                  <button onClick={() => { const next = new Set(hiddenHeaders); next.delete(h); setHiddenHeaders(next) }} className="text-burp-method-delete hover:text-red-400 ml-0.5"><XIcon size={8} /></button>
                </span>
              ))}
            </div>
          </div>
        )}

        {headerEntries.length === 0 ? (
          <div className="text-xs text-burp-text-muted py-2">No headers</div>
        ) : (
          <table className="w-full text-xs border-collapse">
            <thead>
              <tr>
                <th className="text-left px-2 py-1 text-burp-text-muted font-medium border-b border-burp-border w-1/3">Name</th>
                <th className="text-left px-2 py-1 text-burp-text-muted font-medium border-b border-burp-border">Value</th>
              </tr>
            </thead>
            <tbody>
              {headerEntries.map((h, i) => (
                <tr key={`${h.name}-${i}`} className="hover:bg-burp-selected/40 transition-colors">
                  <td className="px-2 py-1.5 text-xs font-mono text-burp-accent font-medium border-b border-burp-border/30 align-top whitespace-nowrap">{h.name}</td>
                  <HeaderValueCell value={h.value} />
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* ── Body ── */}
      {body && body.length > 0 && (
        <div>
          <div className="flex items-center gap-2 mb-2 border-b border-burp-border pb-1">
            <button
              onClick={() => setShowBody(!showBody)}
              className="flex items-center gap-1 text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold text-left hover:text-burp-text transition-colors flex-1"
            >
              {showBody ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
              Body ({body.length} bytes)
            </button>
            {showBody && (
              <button
                onClick={() => setShowNonPrintable(!showNonPrintable)}
                className={`flex items-center gap-1 text-[10px] px-1.5 py-0.5 rounded transition-colors ${showNonPrintable ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted hover:text-burp-text'}`}
                title={showNonPrintable ? 'Hide non-printable chars' : 'Show non-printable chars'}
              >
                {showNonPrintable ? <EyeOff size={10} /> : <Eye size={10} />}
                <span>{'\\'+'n'}</span>
              </button>
            )}
          </div>
          {showBody && (
            <pre className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded p-2 max-h-48 overflow-auto whitespace-pre-wrap break-all">
              {(() => {
                const display = body.length > 5000 ? body.slice(0, 5000) + '\n…(truncated)' : body
                return showNonPrintable ? renderNonPrintable(display) : display
              })()}
            </pre>
          )}
        </div>
      )}
    </div>
  )
}

function Section({ title, children, defaultOpen = true }: { title: string; children: React.ReactNode; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div className="mb-4">
      <button
        onClick={() => setOpen(!open)}
        className="w-full flex items-center gap-1 text-[10px] text-burp-text-muted uppercase tracking-wider font-semibold mb-2 border-b border-burp-border pb-1 hover:text-burp-text transition-colors"
      >
        {open ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
        {title}
      </button>
      {open && children}
    </div>
  )
}
