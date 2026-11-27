import { useEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import { Plug, Send, X, Unplug, RotateCcw } from 'lucide-react'
import { useWebSocketStore, type WSFrame } from '../../store/websocketStore'
import { useToastStore } from '../../store/toastStore'

const toast = (message: string, level: 'error' | 'success' | 'info') => useToastStore.getState().addToast(message, level)
import { DirectionBadge, FramePayload } from './WebSocketHistory'
import { bytesToHex, formatFrameTime, framePreview, type PayloadMode } from '../../utils/wsFrames'

export interface WSRepeaterSeed {
  url: string
  payload: string
  mode: PayloadMode
  /** Changes whenever a new frame is sent here, so the same frame can be sent twice. */
  nonce: number
}

const OPCODES = [
  { value: 1, label: 'Text' },
  { value: 2, label: 'Binary' },
  { value: 9, label: 'Ping' },
  { value: 10, label: 'Pong' },
  { value: 8, label: 'Close' },
]

/**
 * Open a WebSocket connection by hand, then write, edit and re-send frames on
 * it. Every frame in both directions is listed; click one you sent to load it
 * back into the editor.
 */
export function WebSocketRepeater({ seed }: { seed: WSRepeaterSeed | null }) {
  const {
    sessions, activeSessionId, connecting,
    openSession, sendFrame, closeSession, removeSession, setActiveSession, subscribe,
  } = useWebSocketStore()
  const [url, setUrl] = useState('')
  const [headers, setHeaders] = useState('')
  const [draft, setDraft] = useState('')
  const [mode, setMode] = useState<PayloadMode>('text')
  const [opcode, setOpcode] = useState(1)
  const [selected, setSelected] = useState<WSFrame | null>(null)
  const listEnd = useRef<HTMLDivElement>(null)

  const session = sessions.find((s) => s.id === activeSessionId) ?? null
  const frameCount = session?.frames.length ?? 0

  useEffect(() => { subscribe() }, [subscribe])

  useEffect(() => {
    if (!seed) return
    if (seed.url) setUrl(seed.url)
    setDraft(seed.payload)
    setMode(seed.mode)
    setOpcode(seed.mode === 'hex' ? 2 : 1)
  }, [seed])

  useEffect(() => {
    listEnd.current?.scrollIntoView({ block: 'nearest' })
  }, [frameCount])

  const connect = async () => {
    const err = await openSession(url, headers)
    if (err) toast(err, 'error')
    else setSelected(null)
  }

  const send = async () => {
    if (!session?.open) return
    const err = await sendFrame(session.id, opcode, draft, mode)
    if (err) toast(err, 'error')
  }

  const load = (frame: WSFrame) => {
    setSelected(frame)
    if (frame.direction !== 'client' || frame.opcode > 2) return
    if (frame.text !== null) {
      setMode('text')
      setDraft(frame.text)
      setOpcode(frame.opcode === 2 ? 2 : 1)
    } else {
      setMode('hex')
      setDraft(bytesToHex(frame.payload))
      setOpcode(2)
    }
  }

  const switchMode = (next: PayloadMode) => {
    if (next === mode) return
    // Keep the bytes the same when the conversion is possible.
    if (next === 'hex') {
      setDraft(bytesToHex(new TextEncoder().encode(draft)))
    } else {
      const clean = draft.replace(/0x/gi, '').replace(/[\s,:]/g, '')
      if (clean.length % 2 === 0 && !/[^0-9a-f]/i.test(clean)) {
        const bytes = Uint8Array.from(clean.match(/../g) ?? [], (h) => parseInt(h, 16))
        try {
          setDraft(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
        } catch {
          toast('These bytes are not text; staying in hex', 'error')
          return
        }
      }
    }
    setMode(next)
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-start gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <div className="flex-1 min-w-0 space-y-1.5">
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && !connecting) void connect() }}
            placeholder="wss://target.example/socket"
            className="burp-input text-xs w-full font-mono"
            spellCheck={false}
            aria-label="WebSocket URL"
          />
          <textarea
            value={headers}
            onChange={(e) => setHeaders(e.target.value)}
            placeholder={'Upgrade request headers, one per line (optional)\nOrigin: https://target.example\nCookie: session=…'}
            className="burp-input text-xs w-full font-mono h-14 resize-y"
            spellCheck={false}
            aria-label="Upgrade request headers"
          />
        </div>
        <button onClick={() => { void connect() }} disabled={connecting || !url.trim()} className="burp-btn text-xs py-1 flex items-center gap-1.5">
          <Plug size={12} /> {connecting ? 'Connecting…' : 'Connect'}
        </button>
      </div>

      {sessions.length > 0 && (
        <div className="flex items-center border-b border-burp-border bg-burp-sidebar shrink-0 overflow-x-auto">
          {sessions.map((s, i) => (
            <div
              key={s.id}
              onClick={() => { setActiveSession(s.id); setSelected(null) }}
              className={clsx('flex items-center gap-1.5 px-3 py-1 text-xs cursor-pointer border-r border-burp-border whitespace-nowrap', s.id === activeSessionId ? 'bg-burp-bg text-burp-text-bright' : 'text-burp-text-muted hover:text-burp-text')}
              title={s.url}
            >
              <span className={clsx('w-1.5 h-1.5 rounded-full', s.open ? 'bg-burp-status-2xx' : 'bg-burp-text-muted')} />
              {i + 1}. {s.url.replace(/^wss?:\/\//, '').slice(0, 40) || 'session'}
              <button onClick={(e) => { e.stopPropagation(); removeSession(s.id) }} className="hover:text-burp-method-delete" title="Close and remove">
                <X size={11} />
              </button>
            </div>
          ))}
        </div>
      )}

      {!session ? (
        <div className="flex-1 flex items-center justify-center text-burp-text-muted text-sm px-6 text-center">
          Enter a WebSocket URL and connect, or right-click a frame in WebSockets History and choose “Send to WebSocket Repeater”.
        </div>
      ) : (
        <div className="flex flex-1 min-h-0">
          <div className="w-1/2 flex flex-col border-r border-burp-border min-h-0">
            <div className="flex items-center gap-2 px-3 py-1 border-b border-burp-border bg-burp-panel shrink-0 text-xs">
              <span className={session.open ? 'text-burp-status-2xx' : 'text-burp-text-muted'}>
                {session.open ? 'Connected' : `Closed — ${session.reason}`}
              </span>
              <span className="text-burp-text-muted ml-auto">{frameCount} frames</span>
              {session.open ? (
                <button onClick={() => { void closeSession(session.id) }} className="burp-btn text-xs py-0.5 flex items-center gap-1">
                  <Unplug size={11} /> Disconnect
                </button>
              ) : (
                <button onClick={() => { setUrl(session.url); void openSession(session.url, headers).then((err) => { if (err) toast(err, 'error') }) }} className="burp-btn text-xs py-0.5 flex items-center gap-1">
                  <RotateCcw size={11} /> Reconnect
                </button>
              )}
            </div>
            <div className="flex-1 overflow-y-auto">
              {session.frames.map((frame) => (
                <div
                  key={frame.id}
                  onClick={() => load(frame)}
                  className={clsx('flex items-center gap-2 px-3 py-1 border-b border-burp-border/30 cursor-pointer text-xs hover:bg-burp-selected/60', selected?.id === frame.id && 'bg-burp-selected')}
                >
                  <span className="w-20 shrink-0"><DirectionBadge direction={frame.direction} /></span>
                  <span className="w-14 shrink-0 text-burp-text-muted font-mono">{frame.opcodeName}</span>
                  <span className="flex-1 font-mono text-burp-text truncate">{framePreview(frame)}</span>
                  <span className="shrink-0 text-burp-text-muted font-mono">{formatFrameTime(frame.timestamp)}</span>
                </div>
              ))}
              {frameCount === 0 && <div className="p-4 text-xs text-burp-text-muted">No frames yet. Write one on the right and send it.</div>}
              <div ref={listEnd} />
            </div>
          </div>

          <div className="w-1/2 flex flex-col min-h-0">
            <div className="flex items-center gap-2 px-3 py-1 border-b border-burp-border bg-burp-panel shrink-0">
              <select value={opcode} onChange={(e) => setOpcode(Number(e.target.value))} className="burp-input text-xs w-24" aria-label="Frame type">
                {OPCODES.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
              </select>
              {(['text', 'hex'] as const).map((m) => (
                <button key={m} onClick={() => switchMode(m)} className={clsx('px-2 py-0.5 text-[11px] rounded', mode === m ? 'bg-burp-selected text-burp-text-bright' : 'text-burp-text-muted hover:text-burp-text')}>
                  {m === 'text' ? 'Text' : 'Hex'}
                </button>
              ))}
              <span className="text-[10px] text-burp-text-muted ml-auto">Ctrl+Enter sends</span>
              <button onClick={() => { void send() }} disabled={!session.open} className="burp-btn text-xs py-0.5 flex items-center gap-1">
                <Send size={11} /> Send
              </button>
            </div>
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void send() } }}
              placeholder={mode === 'text' ? 'Frame payload' : 'Bytes as hex, e.g. 0a 1b ff'}
              spellCheck={false}
              aria-label="Frame payload"
              className="h-1/2 px-3 py-2 bg-burp-bg text-burp-text text-xs font-mono outline-none resize-none border-b border-burp-border"
            />
            <div className="flex-1 min-h-0">
              {selected ? <FramePayload frame={selected} /> : <div className="p-4 text-xs text-burp-text-muted">Select a frame to inspect it. Selecting one you sent also loads it into the editor.</div>}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
