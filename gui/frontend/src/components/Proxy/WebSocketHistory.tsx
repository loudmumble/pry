import { useEffect, useState } from 'react'
import clsx from 'clsx'
import { ArrowUpRight, ArrowDownLeft, Trash2, RefreshCw, Radio, Send, Ban, Copy, ArrowLeftRight } from 'lucide-react'
import { useWebSocketStore, type WSFrame } from '../../store/websocketStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { HexEditor } from '../Common/HexEditor'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useDecoderStore } from '../../store/decoderStore'
import { useComparerStore } from '../../store/comparerStore'
import { sendToAiItem } from '../../utils/contextMenuItems'
import { writeClipboard } from '../../utils/copyAs'

const toast = (message: string, level: 'error' | 'success' | 'info') => useToastStore.getState().addToast(message, level)
import { bytesToHex, formatFrameTime, framePreview, type PayloadMode } from '../../utils/wsFrames'

export function DirectionBadge({ direction }: { direction: WSFrame['direction'] }) {
  const out = direction === 'client'
  return (
    <span className={clsx('inline-flex items-center gap-1 text-[10px] font-semibold', out ? 'text-burp-status-4xx' : 'text-burp-status-2xx')}>
      {out ? <ArrowUpRight size={11} /> : <ArrowDownLeft size={11} />}
      {out ? 'To server' : 'To client'}
    </span>
  )
}

/** Payload of one frame: text when it is text, a byte grid when it is not. */
export function FramePayload({ frame }: { frame: WSFrame }) {
  const [view, setView] = useState<'text' | 'hex'>('text')
  const showHex = view === 'hex' || frame.text === null
  let pretty = frame.text ?? ''
  if (!showHex && /^\s*[{[]/.test(pretty)) {
    try {
      pretty = JSON.stringify(JSON.parse(pretty), null, 2)
    } catch {
      // Not JSON after all; shown as received.
    }
  }
  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="flex items-center gap-1 px-2 py-1 border-b border-burp-border bg-burp-panel shrink-0">
        {(['text', 'hex'] as const).map((v) => (
          <button
            key={v}
            onClick={() => setView(v)}
            disabled={v === 'text' && frame.text === null}
            className={clsx('px-2 py-0.5 text-[11px] rounded', (v === 'hex') === showHex ? 'bg-burp-selected text-burp-text-bright' : 'text-burp-text-muted hover:text-burp-text disabled:opacity-40')}
          >
            {v === 'text' ? 'Text' : 'Hex'}
          </button>
        ))}
        <span className="ml-auto text-[10px] text-burp-text-muted">{frame.payload.length} bytes</span>
      </div>
      <div className="flex-1 min-h-0">
        {showHex ? (
          <HexEditor bytes={frame.payload} />
        ) : (
          <pre className="h-full overflow-auto p-3 text-xs font-mono text-burp-text whitespace-pre-wrap break-all select-text">{pretty || '<empty>'}</pre>
        )}
      </div>
    </div>
  )
}

function FrameDetail({ frame }: { frame: WSFrame }) {
  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="grid grid-cols-4 gap-2 p-2 shrink-0">
        {[
          { label: 'Direction', value: <DirectionBadge direction={frame.direction} /> },
          { label: 'Opcode', value: `${frame.opcode} (${frame.opcodeName})` },
          { label: 'Time', value: formatFrameTime(frame.timestamp) },
          { label: 'Status', value: frame.dropped ? 'Dropped' : 'Forwarded' },
        ].map(({ label, value }) => (
          <div key={label} className="bg-burp-sidebar border border-burp-border rounded p-2">
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">{label}</div>
            <div className="text-xs font-mono text-burp-text-bright truncate">{value}</div>
          </div>
        ))}
      </div>
      {frame.url && <div className="px-2 pb-2 text-[11px] font-mono text-burp-text-muted truncate shrink-0" title={frame.url}>{frame.url}</div>}
      <div className="flex-1 min-h-0 border-t border-burp-border">
        <FramePayload frame={frame} />
      </div>
    </div>
  )
}

/** The frame the proxy is holding: edit it, then forward or drop. */
function HeldFrame({ frame, queued }: { frame: WSFrame; queued: number }) {
  const decide = useWebSocketStore((s) => s.decide)
  const mode: PayloadMode = frame.text === null ? 'hex' : 'text'
  const original = mode === 'text' ? frame.text ?? '' : bytesToHex(frame.payload)
  const [draft, setDraft] = useState(original)
  const [busy, setBusy] = useState(false)

  const act = async (action: 'forward' | 'drop') => {
    setBusy(true)
    const edited = action === 'forward' && draft !== original ? { input: draft, mode } : undefined
    const err = await decide(frame.id, action, edited)
    setBusy(false)
    if (err) toast(err, 'error')
  }

  return (
    <div className="border-b border-burp-border bg-burp-panel shrink-0">
      <div className="flex items-center gap-2 px-3 py-1.5">
        <span className="text-xs font-semibold text-burp-status-5xx">Held frame</span>
        <DirectionBadge direction={frame.direction} />
        <span className="text-[11px] text-burp-text-muted font-mono">{frame.opcodeName}{mode === 'hex' ? ' · editing as hex' : ''}</span>
        <span className="text-[11px] text-burp-text-muted font-mono truncate flex-1" title={frame.url}>{frame.url}</span>
        {queued > 0 && <span className="text-[10px] text-burp-text-muted">{queued} more waiting</span>}
        <button onClick={() => act('forward')} disabled={busy} className="burp-btn text-xs py-0.5 flex items-center gap-1">
          <Send size={11} /> Forward{draft !== original ? ' edited' : ''}
        </button>
        <button onClick={() => act('drop')} disabled={busy} className="burp-btn text-xs py-0.5 flex items-center gap-1">
          <Ban size={11} /> Drop
        </button>
      </div>
      <textarea
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        spellCheck={false}
        aria-label="Held frame payload"
        className="w-full h-28 px-3 py-2 bg-burp-bg text-burp-text text-xs font-mono border-t border-burp-border outline-none resize-y"
      />
    </div>
  )
}

export function WebSocketHistory({ onSendToRepeater }: { onSendToRepeater?: (frame: WSFrame) => void }) {
  const {
    frames, held, interceptEnabled, selectedFrame, loading, error,
    setSelectedFrame, toggleIntercept, fetchFrames, clearFrames, subscribe,
  } = useWebSocketStore()
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; frame: WSFrame } | null>(null)

  // Frames are recorded by the proxy as they pass; poll while the tab is open.
  useEffect(() => {
    subscribe()
    void fetchFrames()
    const timer = setInterval(() => { void fetchFrames() }, 2000)
    return () => clearInterval(timer)
  }, [fetchFrames, subscribe])

  const contextItems = (frame: WSFrame): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const payload = frame.text ?? bytesToHex(frame.payload)
    const highlight = useNavigationStore.getState().highlightTool
    return [
      {
        label: 'Copy Payload',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(payload); toast('Payload copied', 'success') },
      },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        disabled: !frame.url,
        action: () => { writeClipboard(frame.url); toast('URL copied', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Send to WebSocket Repeater',
        icon: <Send size={12} />,
        disabled: !onSendToRepeater,
        action: () => onSendToRepeater?.(frame),
      },
      {
        label: 'Send Payload to Decoder',
        icon: <RefreshCw size={12} />,
        action: () => { useDecoderStore.getState().setText(payload); highlight('decoder'); toast('Payload sent to Decoder', 'success') },
      },
      {
        label: 'Send Payload to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().send(payload); highlight('comparer'); toast('Payload sent to Comparer', 'success') },
      },
      sendToAiItem(`WebSocket ${frame.direction} frame on ${frame.url}`, payload),
    ]
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <Radio size={13} className={clsx(interceptEnabled ? 'text-burp-status-5xx' : 'text-burp-text-muted')} />
        <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer" title="Hold each text and binary frame until you forward or drop it. Pings, pongs and close frames always pass.">
          <input type="checkbox" checked={interceptEnabled} onChange={(e) => { void toggleIntercept(e.target.checked) }} className="accent-burp-accent" />
          Intercept frames
        </label>
        <div className="flex-1" />
        <span className="text-[10px] text-burp-text-muted">{frames.length} frames{frames.length >= 1000 ? ' (latest 1000)' : ''}</span>
        <button onClick={() => { void fetchFrames() }} disabled={loading} className="burp-btn text-xs py-1 flex items-center gap-1.5">
          <RefreshCw size={12} className={loading ? 'animate-spin' : ''} /> Refresh
        </button>
        <button onClick={() => { void clearFrames() }} className="burp-btn text-xs py-1 flex items-center gap-1.5">
          <Trash2 size={12} /> Clear
        </button>
      </div>

      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">{error}</div>
      )}

      {held.length > 0 && <HeldFrame key={held[0].id} frame={held[0]} queued={held.length - 1} />}

      <div className="flex flex-1 min-h-0">
        <div className={clsx('flex flex-col overflow-hidden', selectedFrame ? 'w-1/2 border-r border-burp-border' : 'w-full')}>
          <div className="flex border-b border-burp-border bg-burp-sidebar shrink-0 text-xs text-burp-text-muted font-medium">
            <div className="px-3 py-1.5 w-12">#</div>
            <div className="px-3 py-1.5 w-24">Direction</div>
            <div className="px-3 py-1.5 w-20">Opcode</div>
            <div className="px-3 py-1.5 flex-1">Payload</div>
            <div className="px-3 py-1.5 w-16 text-right">Size</div>
            <div className="px-3 py-1.5 w-28">Time</div>
          </div>
          <div className="flex-1 overflow-y-auto">
            {frames.map((frame, i) => {
              const isSelected = selectedFrame?.id === frame.id
              return (
                <div
                  key={frame.id}
                  onClick={() => setSelectedFrame(isSelected ? null : frame)}
                  onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, frame }) }}
                  className={clsx(
                    'flex items-center border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60 text-xs',
                    isSelected && 'bg-burp-selected border-l-2 border-l-burp-accent',
                    frame.dropped && 'opacity-50 line-through',
                  )}
                >
                  <div className="px-3 py-1.5 w-12 text-burp-text-muted font-mono">{i + 1}</div>
                  <div className="px-3 py-1.5 w-24"><DirectionBadge direction={frame.direction} /></div>
                  <div className="px-3 py-1.5 w-20 text-burp-text-muted font-mono">{frame.opcodeName}</div>
                  <div className="px-3 py-1.5 flex-1 font-mono text-burp-text truncate">{framePreview(frame)}</div>
                  <div className="px-3 py-1.5 w-16 text-burp-text-muted font-mono text-right">{frame.payload.length}</div>
                  <div className="px-3 py-1.5 w-28 text-burp-text-muted font-mono">{formatFrameTime(frame.timestamp)}</div>
                </div>
              )
            })}
            {frames.length === 0 && (
              <div className="flex flex-col items-center justify-center h-full py-16 text-burp-text-muted text-sm gap-2">
                <Radio size={32} className="opacity-20" />
                No WebSocket frames captured yet
              </div>
            )}
          </div>
        </div>

        {selectedFrame && (
          <div className="w-1/2 flex flex-col min-h-0">
            <div className="section-header shrink-0">Frame</div>
            <div className="flex-1 min-h-0"><FrameDetail frame={selectedFrame} /></div>
          </div>
        )}
      </div>

      {contextMenu && (
        <ContextMenu x={contextMenu.x} y={contextMenu.y} items={contextItems(contextMenu.frame)} onClose={() => setContextMenu(null)} />
      )}
    </div>
  )
}
