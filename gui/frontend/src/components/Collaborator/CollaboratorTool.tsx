import { useState, useEffect } from 'react'
import clsx from 'clsx'
import {
  Radio,
  Copy,
  Play,
  Square,
  RefreshCw,
  Trash2,
  Wifi,
  WifiOff,
  Globe,
  Mail,
  Shield,
  Server,
} from 'lucide-react'
import { useCollaboratorStore } from '../../store/collaboratorStore'
import { useDecoderStore } from '../../store/decoderStore'
import { useComparerStore } from '../../store/comparerStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useToastStore } from '../../store/toastStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu } from '../Common/ContextMenu'
import { clipboardSection, sep } from '../../utils/contextMenuItems'
import { writeClipboard } from '../../utils/copyAs'
import { getActiveSelection } from '../../utils/editorBridge'

const PROTOCOL_ICONS: Record<string, React.ReactNode> = {
  http: <Globe size={12} />,
  https: <Shield size={12} />,
  dns: <Server size={12} />,
  smtp: <Mail size={12} />,
  ldap: <Server size={12} />,
}

const PROTOCOL_COLORS: Record<string, string> = {
  http: 'text-burp-status-2xx',
  https: 'text-burp-accent',
  dns: 'text-burp-status-3xx',
  smtp: 'text-burp-status-4xx',
  ldap: 'text-burp-text-muted',
}

function ProtocolBadge({ protocol }: { protocol: string }) {
  const lower = protocol.toLowerCase()
  return (
    <span className={clsx('inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider bg-burp-bg border border-burp-border', PROTOCOL_COLORS[lower] || 'text-burp-text')}>
      {PROTOCOL_ICONS[lower] || <Radio size={10} />}
      {protocol}
    </span>
  )
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)

  const handleCopy = () => {
    writeClipboard(text)
    setCopied(true)
    setTimeout(() => setCopied(false), 1500)
  }

  return (
    <button
      onClick={handleCopy}
      className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1 shrink-0"
      title={`Copy ${label}`}
    >
      <Copy size={10} />
      {copied ? 'Copied' : label}
    </button>
  )
}

export function CollaboratorTool() {
  const {
    status,
    interactions,
    payloads,
    polling,
    error,
    loading,
    selectedInteraction,
    setSelectedInteraction,
    register,
    deregister,
    fetchStatus,
    generatePayloads,
    startPolling,
    stopPolling,
  } = useCollaboratorStore()

  const [serverURL, setServerURL] = useState('oast.pro')
  const [activeDetailTab, setActiveDetailTab] = useState<'request' | 'response'>('request')
  const [detailMenu, setDetailMenu] = useState<{ x: number; y: number } | null>(null)

  useEffect(() => {
    fetchStatus()
  }, [fetchStatus])

  const handleRegister = async () => {
    await register(serverURL)
  }

  const handleTogglePolling = () => {
    if (polling) {
      stopPolling()
    } else {
      startPolling(5000)
    }
  }

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="flex items-center gap-2 px-4 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <Radio size={16} className="text-burp-accent" />
        <span className="text-sm font-semibold text-burp-text">Collaborator</span>
        <div className="flex-1" />
        {status.registered && (
          <div className="flex items-center gap-1.5">
            <div className={clsx('w-2 h-2 rounded-full', polling ? 'bg-green-400 animate-pulse' : 'bg-burp-text-muted')} />
            <span className="text-xs text-burp-text-muted">
              {polling ? 'Polling' : 'Idle'} · {interactions.length} interaction{interactions.length !== 1 ? 's' : ''}
            </span>
          </div>
        )}
      </div>

      {error && (
        <div className="px-4 py-1.5 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-burp-status-5xx text-xs">
          {error}
        </div>
      )}

      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[35, 65]}>
          {/* Top: Connection + Payloads */}
          <div className="h-full overflow-y-auto p-4 space-y-4">
            {/* Connection */}
            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-burp-text uppercase tracking-wider">Connection</h3>
              <div className="flex items-center gap-2">
                <input
                  value={serverURL}
                  onChange={(e) => setServerURL(e.target.value)}
                  placeholder="Interactsh server (e.g. oast.pro)"
                  className="burp-input text-xs py-1.5 flex-1"
                  disabled={status.registered}
                />
                {!status.registered ? (
                  <button
                    onClick={handleRegister}
                    disabled={loading || !serverURL.trim()}
                    className="burp-btn text-xs py-1.5 px-3 flex items-center gap-1"
                  >
                    <Wifi size={12} />
                    {loading ? 'Connecting...' : 'Register'}
                  </button>
                ) : (
                  <>
                    <button
                      onClick={handleTogglePolling}
                      className={clsx('burp-btn text-xs py-1.5 px-3 flex items-center gap-1', polling && 'bg-burp-accent/20 text-burp-accent')}
                    >
                      {polling ? <Square size={12} /> : <Play size={12} />}
                      {polling ? 'Stop' : 'Poll'}
                    </button>
                    <button
                      onClick={() => { stopPolling(); deregister() }}
                      className="burp-btn text-xs py-1.5 px-3 flex items-center gap-1 text-burp-method-delete"
                    >
                      <WifiOff size={12} />
                      Disconnect
                    </button>
                  </>
                )}
              </div>
              {status.registered && (
                <div className="flex items-center gap-4 text-xs text-burp-text-muted">
                  <span>Server: <span className="text-burp-text font-mono">{status.server_url}</span></span>
                  <span>Correlation: <span className="text-burp-text font-mono">{status.correlation_id}</span></span>
                </div>
              )}
            </div>

            {/* Payloads */}
            {status.registered && Object.keys(payloads).length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-burp-text uppercase tracking-wider">Payloads</h3>
                  <button onClick={generatePayloads} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
                    <RefreshCw size={10} />
                    Regenerate
                  </button>
                </div>
                <div className="space-y-1">
                  {Object.entries(payloads).map(([proto, payload]) => (
                    <div key={proto} className="flex items-center gap-2 bg-burp-bg border border-burp-border rounded px-2 py-1.5">
                      <ProtocolBadge protocol={proto} />
                      <span className="text-xs font-mono text-burp-text truncate flex-1 select-all">{payload}</span>
                      <CopyButton text={payload} label="Copy" />
                    </div>
                  ))}
                </div>
              </div>
            )}

            {!status.registered && (
              <div className="flex flex-col items-center justify-center py-8 text-burp-text-muted space-y-2">
                <Radio size={32} className="opacity-30" />
                <p className="text-sm">Connect to an Interactsh server to generate OOB payloads</p>
                <p className="text-xs">Use payloads in injection points to detect blind vulnerabilities (SSRF, XXE, RCE, etc.)</p>
              </div>
            )}
          </div>

          {/* Bottom: Interactions table + Detail */}
          <div className="h-full flex flex-col">
            {/* Interactions toolbar */}
            <div className="flex items-center gap-2 px-3 py-1.5 bg-burp-panel border-b border-burp-border shrink-0">
              <span className="text-xs font-semibold text-burp-text">Interactions</span>
              <span className="text-xs text-burp-text-muted">({interactions.length})</span>
              <div className="flex-1" />
              {interactions.length > 0 && (
                <button
                  onClick={() => useCollaboratorStore.setState({ interactions: [], selectedInteraction: null })}
                  className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1 text-burp-method-delete"
                >
                  <Trash2 size={10} />
                  Clear
                </button>
              )}
            </div>

            <div className="flex-1 min-h-0">
              <SplitPane vertical defaultSizes={[50, 50]}>
                {/* Interactions list */}
                <div className="h-full overflow-auto">
                  <table className="w-full text-xs border-collapse">
                    <thead className="sticky top-0 z-10 bg-burp-sidebar">
                      <tr>
                        <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-10">#</th>
                        <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-20">Protocol</th>
                        <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-36">Remote Address</th>
                        <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">ID</th>
                        <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium border-b border-burp-border w-28">Time</th>
                      </tr>
                    </thead>
                    <tbody>
                      {interactions.map((ix, idx) => (
                        <tr
                          key={`${ix.unique_id}-${idx}`}
                          onClick={() => setSelectedInteraction(ix)}
                          className={clsx(
                            'border-b border-burp-border/30 cursor-pointer transition-colors',
                            selectedInteraction === ix
                              ? 'bg-burp-selected border-l-2 border-l-burp-accent'
                              : 'hover:bg-burp-selected/60'
                          )}
                        >
                          <td className="px-2 py-1 text-burp-text-muted font-mono">{idx + 1}</td>
                          <td className="px-2 py-1"><ProtocolBadge protocol={ix.protocol} /></td>
                          <td className="px-2 py-1 text-burp-text font-mono">{ix.remote_address}</td>
                          <td className="px-2 py-1 text-burp-text-muted font-mono truncate max-w-0">{ix.full_id}</td>
                          <td className="px-2 py-1 text-burp-text-muted font-mono">
                            {ix.timestamp ? new Date(ix.timestamp).toLocaleTimeString() : '—'}
                          </td>
                        </tr>
                      ))}
                      {interactions.length === 0 && (
                        <tr>
                          <td colSpan={5} className="text-center py-8 text-burp-text-muted text-xs">
                            {status.registered
                              ? 'No interactions received yet. Use the payloads above in your injection tests.'
                              : 'Connect to a server and start polling to see interactions.'}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>

                {/* Interaction detail */}
                <div className="h-full flex flex-col">
                  {selectedInteraction ? (
                    <>
                      <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
                        {(['request', 'response'] as const).map((tab) => (
                          <button
                            key={tab}
                            onClick={() => setActiveDetailTab(tab)}
                            className={clsx('tool-tab capitalize', activeDetailTab === tab && 'active')}
                          >
                            {tab}
                          </button>
                        ))}
                        <div className="flex-1" />
                        <div className="flex items-center gap-1 pr-2">
                          <ProtocolBadge protocol={selectedInteraction.protocol} />
                          <span className="text-xs text-burp-text-muted font-mono">{selectedInteraction.remote_address}</span>
                        </div>
                      </div>
                      <div
                        className="flex-1 min-h-0 relative"
                        onContextMenu={(e) => {
                          e.preventDefault()
                          setDetailMenu({ x: e.clientX, y: e.clientY })
                        }}
                      >
                        <MonacoEditor
                          value={activeDetailTab === 'request'
                            ? (selectedInteraction.raw_request || 'No request data')
                            : (selectedInteraction.raw_response || 'No response data')}
                          readOnly
                          height="100%"
                        />
                      </div>
                    </>
                  ) : (
                    <div className="flex-1 flex items-center justify-center text-burp-text-muted text-sm">
                      Select an interaction to view details
                    </div>
                  )}
                </div>
              </SplitPane>
            </div>
          </div>
        </SplitPane>
      </div>
      {detailMenu && selectedInteraction && (
        <ContextMenu
          x={detailMenu.x}
          y={detailMenu.y}
          onClose={() => setDetailMenu(null)}
          items={[
            ...clipboardSection(),
            sep(),
            {
              label: 'Copy All',
              icon: <Copy size={12} />,
              action: () => {
                const text = activeDetailTab === 'request'
                  ? (selectedInteraction.raw_request || '')
                  : (selectedInteraction.raw_response || '')
                if (text) {
                  writeClipboard(text)
                  useToastStore.getState().addToast('Copied', 'success')
                }
              },
            },
            sep(),
            {
              label: 'Send to Decoder',
              action: () => {
                const full = activeDetailTab === 'request'
                  ? (selectedInteraction.raw_request || '')
                  : (selectedInteraction.raw_response || '')
                const sel = getActiveSelection()
                useDecoderStore.getState().setText(sel || full)
                useNavigationStore.getState().highlightTool('decoder')
                useToastStore.getState().addToast(sel ? 'Selection sent to Decoder' : 'Sent to Decoder', 'success')
              },
            },
            {
              label: 'Send to Comparer',
              action: () => {
                const full = activeDetailTab === 'request'
                  ? (selectedInteraction.raw_request || '')
                  : (selectedInteraction.raw_response || '')
                if (!full) return
                useComparerStore.getState().send(full)
                useNavigationStore.getState().highlightTool('comparer')
                useToastStore.getState().addToast('Sent to Comparer', 'success')
              },
            },
          ]}
        />
      )}
    </div>
  )
}
