import { useMemo, useRef, useState } from 'react'
import clsx from 'clsx'
import { MonacoEditor } from './MonacoEditor'
import { HeadersTab, ParamsTab, SetCookiesTab, JwtTab, GraphqlTab } from './MessageTables'
import { findJwts, parseGraphqlBody } from '../../utils/jwt'
import { prettify, showNonPrintable, isHtmlResponse, formatJSON } from '../../utils/decodeBody'
import { HexEditor } from './HexEditor'
import { EventsTab, ProtobufTab } from './StreamTabs'
import { isSse, isGrpc, isProtobuf } from '../../utils/streams'
import {
  parseMessage, getHeader, fromPrettyText,
  getQueryPairs, getCookiePairs, getFormPairs, getSetCookies,
} from '../../utils/httpMessage'

export type RequestTab = 'pretty' | 'raw' | 'hex' | 'headers' | 'params' | 'jwt' | 'graphql' | 'protobuf'
export type ResponseTab = 'pretty' | 'raw' | 'hex' | 'render' | 'headers' | 'cookies' | 'jwt' | 'events' | 'protobuf'
export type MessageTab = RequestTab | ResponseTab

const REQUEST_TABS: readonly RequestTab[] = ['pretty', 'raw', 'hex', 'headers', 'params']
const RESPONSE_TABS: readonly ResponseTab[] = ['pretty', 'raw', 'hex', 'render', 'headers', 'cookies']

/** Hex dumps of very large bodies freeze the editor; show the first part. */
const HEX_LIMIT = 512 * 1024

export interface HttpMessageViewerProps {
  kind: 'request' | 'response'
  /** The whole message as text: start line, headers, blank line, body. */
  rawMessage: string
  /** The body's real bytes, when known. Used by Hex and Render so binary and
   *  non-UTF-8 bodies are shown as they were on the wire. */
  bodyBytes?: Uint8Array
  /** Without onChange the viewer is read-only. */
  onChange?: (raw: string) => void
  readOnly?: boolean
  onContextMenu?: (e: React.MouseEvent) => void
  /** Controlled tab. Leave both unset to let the viewer keep its own state. */
  activeTab?: MessageTab
  onTabChange?: (tab: MessageTab) => void
  defaultTab?: MessageTab
  wordWrap?: boolean
  onWordWrapChange?: (wrap: boolean) => void
  /** Shown instead of the views when there is no message yet. */
  placeholder?: React.ReactNode
  className?: string
}

/**
 * The one request/response viewer used by Proxy history, Intercept, Repeater,
 * Intruder results and the site map, so every tool has the same tabs and they
 * behave the same way:
 *
 *  Pretty   body re-indented by content type. Editable for requests.
 *  Raw      the message exactly as sent or received. Editable for requests.
 *  Hex      offset / hex / ASCII grid of the real bytes; editable byte by byte
 *           wherever the message itself is.
 *  Render   (response) sandboxed HTML preview — no scripts, no same-origin.
 *  Headers  ordered name/value table; add, edit and remove when editable.
 *  Params   (request) query string, form body and cookies as editable tables.
 *  Cookies  (response) Set-Cookie attributes and missing protections.
 *  Events   (response) shown for text/event-stream: one row per event.
 *  Protobuf shown for gRPC and protobuf bodies: schema-less field decode.
 *  JWT      shown when the message carries a token: decode, edit, re-sign.
 *  GraphQL  (request) shown for GraphQL bodies: query and variables.
 */
export function HttpMessageViewer({
  kind, rawMessage, bodyBytes, onChange, readOnly, onContextMenu,
  activeTab, onTabChange, defaultTab = 'raw',
  wordWrap, onWordWrapChange, placeholder, className,
}: HttpMessageViewerProps) {
  const [localTab, setLocalTab] = useState<MessageTab>(defaultTab)
  const [localWrap, setLocalWrap] = useState(true)
  const [showNonprint, setShowNonprint] = useState(false)

  const editable = !readOnly && !!onChange
  const msg = useMemo(() => parseMessage(rawMessage), [rawMessage])
  // JWT and GraphQL tabs appear only when the message contains one.
  const jwtCount = useMemo(() => (rawMessage.includes('eyJ') ? findJwts(rawMessage).length : 0), [rawMessage])
  const isGraphql = useMemo(() => kind === 'request' && msg.body.includes('query') && parseGraphqlBody(msg.body) !== null, [kind, msg])
  // Events and Protobuf tabs appear for the content types they decode.
  const streamKind = useMemo(() => {
    const ct = getHeader(msg.headers, 'content-type')
    if (isSse(ct)) return 'sse'
    if (msg.hasBody && (isGrpc(ct) || isProtobuf(ct))) return 'protobuf'
    return null
  }, [msg])
  const tabs: readonly MessageTab[] = useMemo(() => {
    const base: MessageTab[] = [...(kind === 'request' ? REQUEST_TABS : RESPONSE_TABS)]
    if (isGraphql) base.push('graphql')
    if (streamKind === 'sse' && kind === 'response') base.push('events')
    if (streamKind === 'protobuf') base.push('protobuf')
    if (jwtCount > 0) base.push('jwt')
    return base
  }, [kind, isGraphql, jwtCount, streamKind])
  const wanted = activeTab ?? localTab
  // A tab remembered from the other kind (or from an older version) falls back to Raw.
  const tab: MessageTab = tabs.includes(wanted) ? wanted : 'raw'
  const wrap = wordWrap ?? localWrap

  const selectTab = (t: MessageTab) => {
    setLocalTab(t)
    onTabChange?.(t)
  }
  const toggleWrap = () => {
    setLocalWrap(!wrap)
    onWordWrapChange?.(!wrap)
  }

  const contentType = getHeader(msg.headers, 'content-type')

  // ── Pretty ──
  // The editor keeps what the user typed (prettyDraft) for as long as the raw
  // message is the one that typing produced. Re-deriving the text on every
  // keystroke would re-indent JSON under the cursor.
  const prettyEmitted = useRef<string | null>(null)
  const [prettyDraft, setPrettyDraft] = useState('')
  const prettyDerived = useMemo(() => {
    if (tab !== 'pretty' || !rawMessage) return ''
    const head = [msg.startLine, ...msg.headers.map((h) => (h.bare ? h.name : `${h.name}: ${h.value}`))].join('\n')
    if (!msg.hasBody) return head
    // When the result can be edited and sent, only re-indent JSON: it is the one
    // transformation that cannot change what the server receives. Read-only
    // views also expand HTML, XML and form bodies.
    const ct = contentType.toLowerCase()
    const jsonLike = ct.includes('json') || (!ct && /^\s*[{[]/.test(msg.body))
    const body = editable ? (jsonLike ? formatJSON(msg.body) : msg.body) : prettify(msg.body, contentType)
    return `${head}\n\n${body}`
  }, [tab, rawMessage, msg, contentType, editable])
  const prettyText = prettyEmitted.current === rawMessage ? prettyDraft : prettyDerived

  const onPrettyEdit = (text: string) => {
    const next = fromPrettyText(text, msg.eol)
    prettyEmitted.current = next
    setPrettyDraft(text)
    onChange?.(next)
  }

  // ── Hex ──
  // Editable when the view shows exactly the text being edited: no separate
  // body bytes and nothing cut off.
  const hex = useMemo(() => {
    if (tab !== 'hex') return { bytes: new Uint8Array(0), editable: false, note: '' }
    const enc = new TextEncoder()
    let bytes: Uint8Array
    let exact = true
    if (bodyBytes && msg.hasBody) {
      const head = enc.encode(rawMessage.slice(0, rawMessage.length - msg.body.length))
      bytes = new Uint8Array(head.length + bodyBytes.length)
      bytes.set(head, 0)
      bytes.set(bodyBytes, head.length)
      exact = false
    } else {
      bytes = enc.encode(rawMessage)
    }
    if (bytes.length <= HEX_LIMIT) return { bytes, editable: exact, note: '' }
    return {
      bytes: bytes.subarray(0, HEX_LIMIT),
      editable: false,
      note: `first ${HEX_LIMIT} of ${bytes.length} bytes shown`,
    }
  }, [tab, rawMessage, bodyBytes, msg])

  // ── Render ──
  const renderBody = useMemo(() => {
    if (tab !== 'render') return ''
    return bodyBytes ? new TextDecoder('utf-8', { fatal: false }).decode(bodyBytes) : msg.body
  }, [tab, bodyBytes, msg])

  // ── Tab counts ──
  const counts: Partial<Record<MessageTab, number>> = useMemo(() => {
    if (!rawMessage) return {}
    if (kind === 'response') return { headers: msg.headers.length, cookies: getSetCookies(rawMessage).length, jwt: jwtCount }
    return {
      jwt: jwtCount,
      headers: msg.headers.length,
      params: getQueryPairs(rawMessage).length + getFormPairs(rawMessage).length + getCookiePairs(rawMessage).length,
    }
  }, [kind, rawMessage, msg, jwtCount])

  const textTab = tab === 'raw' || tab === 'pretty'

  return (
    <div className={clsx('flex-1 flex flex-col min-h-0 min-w-0', className)} onContextMenu={onContextMenu}>
      <div className="flex items-center section-header gap-1 overflow-x-auto shrink-0" role="tablist" aria-label={`${kind} views`}>
        {tabs.map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            onClick={() => selectTab(t)}
            className={clsx(
              'px-2.5 py-0.5 text-[10px] transition-colors border-b-2 whitespace-nowrap',
              t === 'jwt' ? 'uppercase' : t === 'graphql' ? '' : 'capitalize',
              tab === t
                ? 'text-burp-accent border-burp-accent'
                : 'text-burp-text-muted border-transparent hover:text-burp-text',
            )}
          >
            {t === 'graphql' ? 'GraphQL' : t}
            {counts[t] ? <span className="ml-1 opacity-70">{counts[t]}</span> : null}
          </button>
        ))}
        <div className="flex-1" />
        {textTab && (
          <>
            <button
              onClick={toggleWrap}
              className={clsx('px-2 py-1 text-[10px] transition-colors', wrap ? 'text-burp-accent' : 'text-burp-text-muted hover:text-burp-text')}
              title="Wrap long lines"
              aria-pressed={wrap}
            >
              Wrap
            </button>
            <button
              onClick={() => setShowNonprint(!showNonprint)}
              className={clsx('px-2 py-1 text-[10px] font-mono transition-colors', showNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted hover:text-burp-text')}
              title={editable ? 'Show line endings and control characters (read-only while shown)' : 'Show line endings and control characters'}
              aria-pressed={showNonprint}
            >
              \n
            </button>
          </>
        )}
        <span className="text-[10px] text-burp-text-muted uppercase font-semibold mr-2 ml-1">{kind}</span>
      </div>

      <div className="flex-1 min-h-0 relative">
        {!rawMessage && placeholder !== undefined ? (
          <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">{placeholder}</div>
        ) : (
          <>
            {tab === 'raw' && (
              <MonacoEditor
                value={showNonprint ? showNonPrintable(rawMessage) : rawMessage}
                onChange={editable && !showNonprint ? onChange : undefined}
                language="http"
                readOnly={!editable || showNonprint}
                height="100%"
                wordWrap={wrap}
              />
            )}
            {tab === 'pretty' && (
              <MonacoEditor
                value={showNonprint ? showNonPrintable(prettyText) : prettyText}
                onChange={editable && !showNonprint ? onPrettyEdit : undefined}
                language="http"
                readOnly={!editable || showNonprint}
                height="100%"
                wordWrap={wrap}
              />
            )}
            {tab === 'hex' && (
              <HexEditor bytes={hex.bytes} onChange={editable && hex.editable ? onChange : undefined} note={hex.note} />
            )}
            {tab === 'headers' && <HeadersTab raw={rawMessage} editable={editable} onChange={onChange} />}
            {tab === 'params' && kind === 'request' && <ParamsTab raw={rawMessage} editable={editable} onChange={onChange} />}
            {tab === 'cookies' && kind === 'response' && <SetCookiesTab raw={rawMessage} />}
            {tab === 'jwt' && <JwtTab raw={rawMessage} editable={editable} onChange={onChange} />}
            {tab === 'graphql' && kind === 'request' && <GraphqlTab raw={rawMessage} editable={editable} onChange={onChange} />}
            {tab === 'events' && kind === 'response' && (
              <EventsTab body={bodyBytes ? new TextDecoder('utf-8', { fatal: false }).decode(bodyBytes) : msg.body} />
            )}
            {tab === 'protobuf' && <ProtobufTab bodyText={msg.body} bodyBytes={bodyBytes} contentType={contentType} />}
            {tab === 'render' && kind === 'response' && (
              isHtmlResponse(renderBody, contentType) ? (
                <div className="h-full overflow-auto bg-white">
                  {/* Empty sandbox + strict CSP: no scripts, no forms, no network, no same-origin access. */}
                  <iframe
                    srcDoc={`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:;">${renderBody}`}
                    sandbox=""
                    className="w-full h-full border-0"
                    title="Response render"
                  />
                </div>
              ) : (
                <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                  Only HTML responses can be rendered{contentType ? ` — this one is ${contentType.split(';')[0]}` : ''}.
                </div>
              )
            )}
          </>
        )}
      </div>
    </div>
  )
}
