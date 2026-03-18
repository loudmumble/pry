import { useEffect, useState, useCallback } from 'react'
import clsx from 'clsx'
import { ArrowUpRight, ArrowDownLeft, Trash2, RefreshCw, Radio, Copy, FileJson, Send, ExternalLink, Shield, ShieldOff, ArrowLeftRight } from 'lucide-react'
import { useWebSocketStore, type WSFrame } from '../../store/websocketStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { writeClipboard } from '../../utils/copyAs'

const OPCODE_NAMES: Record<number, string> = {
  0: 'Continuation',
  1: 'Text',
  2: 'Binary',
  8: 'Close',
  9: 'Ping',
  10: 'Pong',
}

function decodePayload(payload: number[]): string {
  if (!payload || payload.length === 0) return ''
  try {
    const bytes = new Uint8Array(payload)
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return `<binary: ${payload.length} bytes>`
  }
}

function formatTime(ts: string): string {
  if (!ts) return '—'
  try {
    const d = new Date(ts)
    return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch {
    return ts
  }
}

function DirectionBadge({ direction }: { direction: string }) {
  const isOut = direction === 'client->server'
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 text-[10px] font-semibold',
        isOut ? 'text-burp-status-4xx' : 'text-burp-status-2xx'
      )}
    >
      {isOut ? <ArrowUpRight size={11} /> : <ArrowDownLeft size={11} />}
      {isOut ? '→ Server' : '← Client'}
    </span>
  )
}

function FrameDetail({ frame }: { frame: WSFrame }) {
  const payload = decodePayload(frame.Payload)
  const opName = OPCODE_NAMES[frame.Opcode] ?? `0x${frame.Opcode.toString(16)}`

  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      <div className="grid grid-cols-2 gap-2">
        {[
          { label: 'Direction', value: <DirectionBadge direction={frame.Direction} /> },
          { label: 'Opcode', value: `${frame.Opcode} (${opName})` },
          { label: 'Size', value: `${frame.Payload?.length ?? 0} bytes` },
          { label: 'Masked', value: frame.Masked ? 'Yes' : 'No' },
        ].map(({ label, value }) => (
          <div key={label} className="bg-burp-sidebar border border-burp-border rounded p-2">
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">{label}</div>
            <div className="text-xs font-mono text-burp-text-bright">{value}</div>
          </div>
        ))}
      </div>

      <div>
        <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Timestamp</div>
        <span className="text-xs font-mono text-burp-text">{frame.Timestamp || '—'}</span>
      </div>

      <div>
        <div className="text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">
          Payload ({frame.Payload?.length ?? 0} bytes)
        </div>
        <pre className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded p-3 whitespace-pre-wrap break-all max-h-64 overflow-auto">
          {payload || '<empty>'}
        </pre>
      </div>
    </div>
  )
}

export function WebSocketHistory() {
  const {
    frames,
    interceptEnabled,
    selectedFrame,
    loading,
    error,
    setSelectedFrame,
    toggleIntercept,
    fetchFrames,
    clearFrames,
  } = useWebSocketStore()

  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; frame: WSFrame } | null>(null)

  useEffect(() => {
    fetchFrames()
  }, [fetchFrames])

  const handleFrameContextMenu = useCallback((e: React.MouseEvent, frame: WSFrame) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, frame })
  }, [])

  const getFrameContextItems = useCallback((frame: WSFrame): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool
    const { addTab: addRepeaterTab } = useRepeaterStore.getState()
    const { setTemplate: setIntruderTemplate } = useIntruderStore.getState()
    const payload = decodePayload(frame.Payload)
    const opName = OPCODE_NAMES[frame.Opcode] ?? `0x${frame.Opcode.toString(16)}`

    const rawReq = payload ? `GET / HTTP/1.1\r\nHost: websocket\r\nUpgrade: websocket\r\n\r\n${payload}` : ''

    return [
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          addRepeaterTab({ rawRequest: rawReq, url: 'ws://websocket/', method: 'GET' })
          highlight('repeater')
          toast('Sent to Repeater', 'success')
        },
        disabled: !payload,
      },
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => {
          setIntruderTemplate(rawReq)
          highlight('intruder')
          toast('Sent to Intruder', 'success')
        },
        disabled: !payload,
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy frame data',
        icon: <Copy size={12} />,
        action: () => {
          writeClipboard(payload)
          toast('Frame data copied', 'success')
        },
      },
      {
        label: 'Copy as JSON',
        icon: <FileJson size={12} />,
        action: () => {
          const json = JSON.stringify({
            direction: frame.Direction,
            opcode: frame.Opcode,
            opcodeName: opName,
            masked: frame.Masked,
            payload,
            size: frame.Payload?.length ?? 0,
            timestamp: frame.Timestamp,
          }, null, 2)
          writeClipboard(json)
          toast('Copied as JSON', 'success')
        },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(payload); highlight('comparer'); toast('Sent to Comparer', 'success') },
        disabled: !payload,
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy payload (hex)',
        icon: <Copy size={12} />,
        action: () => {
          const hex = frame.Payload
            ? Array.from(new Uint8Array(frame.Payload)).map((b) => b.toString(16).padStart(2, '0')).join(' ')
            : ''
          writeClipboard(hex)
          toast('Hex payload copied', 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope('ws://websocket/')
          toast('Added to scope', 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope('ws://websocket/')
          toast('Excluded from scope', 'success')
        },
      },
    ]
  }, [])

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <Radio size={13} className={clsx(interceptEnabled ? 'text-burp-status-5xx' : 'text-burp-text-muted')} />

        <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
          <input
            type="checkbox"
            checked={interceptEnabled}
            onChange={(e) => toggleIntercept(e.target.checked)}
            className="accent-burp-accent"
          />
          WS Intercept
        </label>

        <div className="flex-1" />

        <span className="text-[10px] text-burp-text-muted">{frames.length} frames</span>

        <button
          onClick={() => fetchFrames()}
          disabled={loading}
          className="burp-btn text-xs py-1 flex items-center gap-1.5"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>

        <button
          onClick={clearFrames}
          className="burp-btn text-xs py-1 flex items-center gap-1.5"
        >
          <Trash2 size={12} />
          Clear
        </button>
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      {/* Content split */}
      <div className="flex flex-1 min-h-0">
        {/* Frames table */}
        <div className={clsx('flex flex-col overflow-hidden', selectedFrame ? 'w-1/2 border-r border-burp-border' : 'w-full')}>
          <div className="flex border-b border-burp-border bg-burp-sidebar shrink-0">
            <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-10">#</div>
            <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-28">Direction</div>
            <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-24">Opcode</div>
            <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium flex-1">Payload Preview</div>
            <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-20">Size</div>
            <div className="px-3 py-1.5 text-xs text-burp-text-muted font-medium w-24">Time</div>
          </div>
          <div className="flex-1 overflow-y-auto">
            {frames.map((frame, i) => {
              const payload = decodePayload(frame.Payload)
              const opName = OPCODE_NAMES[frame.Opcode] ?? `0x${frame.Opcode.toString(16)}`
              const isSelected = selectedFrame?.ID === frame.ID
              return (
                <div
                  key={frame.ID}
                  onClick={() => setSelectedFrame(isSelected ? null : frame)}
                  onContextMenu={(e) => handleFrameContextMenu(e, frame)}
                  className={clsx(
                    'flex items-center border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60 text-xs',
                    isSelected && 'bg-burp-selected border-l-2 border-l-burp-accent'
                  )}
                >
                  <div className="px-3 py-1.5 w-10 text-burp-text-muted font-mono">{i + 1}</div>
                  <div className="px-3 py-1.5 w-28">
                    <DirectionBadge direction={frame.Direction} />
                  </div>
                  <div className="px-3 py-1.5 w-24 text-burp-text-muted font-mono">{opName}</div>
                  <div className="px-3 py-1.5 flex-1 font-mono text-burp-text truncate">
                    {payload.slice(0, 100)}
                  </div>
                  <div className="px-3 py-1.5 w-20 text-burp-text-muted font-mono text-right">
                    {frame.Payload?.length ?? 0}B
                  </div>
                  <div className="px-3 py-1.5 w-24 text-burp-text-muted font-mono">
                    {formatTime(frame.Timestamp)}
                  </div>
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

        {/* Frame detail */}
        {selectedFrame && (
          <div className="w-1/2 flex flex-col">
            <div className="section-header shrink-0">Frame Detail</div>
            <FrameDetail frame={selectedFrame} />
          </div>
        )}
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getFrameContextItems(contextMenu.frame)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
