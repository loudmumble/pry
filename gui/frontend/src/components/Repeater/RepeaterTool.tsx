import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import { Plus, X, Send, ChevronLeft, ChevronRight, Clock, Terminal, FileCode, ExternalLink, Globe, Copy, ListOrdered, Trash2, ScanSearch, ArrowLeftRight, Shield, ShieldOff } from 'lucide-react'
import { useRepeaterStore, SequenceStep, VariableExtraction } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { detectBodyLanguage, extractContentTypeFromMap, detectRawRequestLanguage, detectRawResponseLanguage } from '../../utils/detectLanguage'
import {
  parseRawRequest,
  copyAsCurl,
  copyAsFetch,
  copyAsWget,
  copyAsPowershell,
  copyAsPython,
  copyAsFfuf,
  copyAsGobuster,
  copyAsSqlmap,
  writeClipboard,
  changeMethodInRaw,
  extractUrlFromRaw,
} from '../../utils/copyAs'

interface RepeaterContextState {
  x: number
  y: number
  pane: 'request' | 'response'
}

function SequenceStepEditor({
  step,
  index,
  onUpdate,
  onRemove,
  variables,
}: {
  step: SequenceStep
  index: number
  onUpdate: (updates: Partial<SequenceStep>) => void
  onRemove: () => void
  variables: Record<string, string>
}) {
  const [showExtractions, setShowExtractions] = useState(false)

  const addExtraction = () => {
    onUpdate({
      extractions: [...step.extractions, { name: '', type: 'regex', pattern: '' }],
    })
  }

  const updateExtraction = (idx: number, updates: Partial<VariableExtraction>) => {
    const exts = [...step.extractions]
    exts[idx] = { ...exts[idx], ...updates }
    onUpdate({ extractions: exts })
  }

  const removeExtraction = (idx: number) => {
    onUpdate({ extractions: step.extractions.filter((_, i) => i !== idx) })
  }

  return (
    <div className="border border-burp-border rounded bg-burp-bg">
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border">
        <span className="text-xs font-semibold text-burp-accent">{index + 1}</span>
        <input
          value={step.name}
          onChange={(e) => onUpdate({ name: e.target.value })}
          className="burp-input text-xs py-0.5 flex-1"
        />
        <label className="flex items-center gap-1 text-xs text-burp-text-muted">
          Delay:
          <input
            type="number"
            value={step.delayMs}
            onChange={(e) => onUpdate({ delayMs: Number(e.target.value) })}
            className="burp-input text-xs py-0.5 w-16"
            min={0}
            step={100}
          />
          ms
        </label>
        <button onClick={() => setShowExtractions(!showExtractions)} className="burp-btn text-xs py-0.5">
          {showExtractions ? 'Hide' : 'Extract'}
        </button>
        <button onClick={onRemove} className="text-burp-text-muted hover:text-burp-method-delete p-0.5">
          <Trash2 size={12} />
        </button>
        {step.response && <StatusBadge status={step.response.status} />}
        {step.error && <span className="text-xs text-burp-method-delete">{step.error}</span>}
      </div>

      <div className="h-32">
        <MonacoEditor
          value={step.rawRequest}
          onChange={(v) => onUpdate({ rawRequest: v })}
          height="100%"
        />
      </div>

      {showExtractions && (
        <div className="p-2 border-t border-burp-border space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs text-burp-text-muted">
              Extract values from response (use <code className="text-burp-accent">{'{{name}}'}</code> in later steps)
            </span>
            <button onClick={addExtraction} className="burp-btn text-xs py-0.5">+ Add</button>
          </div>
          {step.extractions.map((ext, i) => (
            <div key={i} className="flex items-center gap-2">
              <input
                value={ext.name}
                onChange={(e) => updateExtraction(i, { name: e.target.value })}
                placeholder="var name"
                className="burp-input text-xs py-0.5 w-24"
              />
              <select
                value={ext.type}
                onChange={(e) => updateExtraction(i, { type: e.target.value as 'regex' | 'jsonpath' })}
                className="burp-input text-xs py-0.5 w-24"
              >
                <option value="regex">Regex</option>
                <option value="jsonpath">JSON Path</option>
              </select>
              <input
                value={ext.pattern}
                onChange={(e) => updateExtraction(i, { pattern: e.target.value })}
                placeholder={ext.type === 'regex' ? '"token":"([^"]+)"' : '$.data.token'}
                className="burp-input text-xs py-0.5 flex-1 font-mono"
              />
              <button onClick={() => removeExtraction(i)} className="text-burp-text-muted hover:text-burp-method-delete p-0.5">
                <X size={10} />
              </button>
            </div>
          ))}
          {Object.keys(variables).length > 0 && (
            <div className="text-xs text-burp-text-muted mt-1">
              Variables: {Object.entries(variables).map(([k, v]) => (
                <span key={k} className="inline-block mr-2 px-1 bg-burp-selected rounded">
                  <span className="text-burp-accent">{k}</span>=<span className="text-burp-text">{v.substring(0, 30)}{v.length > 30 ? '...' : ''}</span>
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function RepeaterTool() {
  const {
    tabs, activeTabId, addTab, closeTab, setActiveTab, updateTab, sendRequest,
    toggleSequenceMode, addSequenceStep, removeSequenceStep, updateSequenceStep, runSequence,
  } = useRepeaterStore()
  const { setTemplate: setIntruderTemplate } = useIntruderStore()
  const [showHeaders, setShowHeaders] = useState(true)
  const [contextMenu, setContextMenu] = useState<RepeaterContextState | null>(null)

  const handleEditorContextMenu = useCallback((e: React.MouseEvent, pane: 'request' | 'response') => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, pane })
  }, [])

  const getRepeaterContextItems = useCallback((): ContextMenuItem[] => {
    const tab = tabs.find((t) => t.id === activeTabId)
    if (!tab) return []
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool
    const { scanURL: scan } = useScannerStore.getState()

    const parsed = parseRawRequest(tab.rawRequest, tab.url)
    const url = parsed.url || extractUrlFromRaw(tab.rawRequest)

    return [
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => { setIntruderTemplate(tab.rawRequest); highlight('intruder'); toast('Sent to Intruder', 'success') },
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => { void scan(parsed.url); highlight('scanner'); toast('Sent to Scanner', 'success') },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(tab.rawRequest); highlight('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsCurl(parsed.method, parsed.url, parsed.headers, parsed.body))
          toast('Copied as curl', 'success')
        },
      },
      {
        label: 'Copy as Python',
        icon: <FileCode size={12} />,
        action: () => {
          writeClipboard(copyAsPython(parsed.method, parsed.url, parsed.headers, parsed.body))
          toast('Copied as Python', 'success')
        },
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => {
          writeClipboard(copyAsFetch(parsed.method, parsed.url, parsed.headers, parsed.body))
          toast('Copied as fetch', 'success')
        },
      },
      {
        label: 'Copy as wget',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsWget(parsed.url, parsed.headers))
          toast('Copied as wget', 'success')
        },
      },
      {
        label: 'Copy as PowerShell',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsPowershell(parsed.method, parsed.url, parsed.headers, parsed.body))
          toast('Copied as PowerShell', 'success')
        },
      },
      {
        label: 'Copy as ffuf',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsFfuf(parsed.url))
          toast('Copied as ffuf', 'success')
        },
      },
      {
        label: 'Copy as gobuster',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsGobuster(parsed.url))
          toast('Copied as gobuster', 'success')
        },
      },
      {
        label: 'Copy as sqlmap',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsSqlmap(parsed.url))
          toast('Copied as sqlmap', 'success')
        },
      },
      {
        label: 'Copy as dirsearch',
        icon: <Terminal size={12} />,
        action: () => {
          const isHttps = url.toLowerCase().startsWith('https')
          const host = parsed.headers?.Host || new URL(url).host
          let cmd = `dirsearch -u '${isHttps ? 'https' : 'http'}://${host}/'`
          const cookie = parsed.headers?.Cookie
          if (cookie) cmd += ` --cookie='${cookie}'`
          const ua = parsed.headers?.['User-Agent']
          if (ua) cmd += ` --user-agent='${ua}'`
          void navigator.clipboard.writeText(cmd)
          toast('Copied as dirsearch', 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy request',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(tab.rawRequest); toast('Request copied', 'success') },
      },
      {
        label: 'Copy response',
        icon: <Copy size={12} />,
        disabled: !tab.response,
        action: () => {
          if (tab.response) {
            const respText = `HTTP/1.1 ${tab.response.status}\n${Object.entries(tab.response.headers || {}).flatMap(([k, vs]) => (vs || []).map((v) => `${k}: ${v}`)).join('\n')}\n\n${tab.response.body}`
            writeClipboard(respText)
            toast('Response copied', 'success')
          }
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'].map((m) => ({
          label: m,
          action: () => {
            const updated = changeMethodInRaw(tab.rawRequest, m)
            updateTab(tab.id, { rawRequest: updated, method: m })
            toast(`Method changed to ${m}`, 'success')
          },
        })),
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(url)
          toast(`Added to scope`, 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(url)
          toast(`Excluded from scope`, 'success')
        },
      },
    ]
  }, [tabs, activeTabId, setIntruderTemplate, updateTab])

  // Set default active tab
  useEffect(() => {
    if (tabs.length > 0 && !activeTabId) {
      setActiveTab(tabs[0].id)
    }
  }, [tabs, activeTabId, setActiveTab])

  const activeTab = tabs.find((t) => t.id === activeTabId) ?? tabs[0]

  const handleHistoryNav = (direction: 'back' | 'forward') => {
    if (!activeTab) return
    const newIdx =
      direction === 'back'
        ? Math.max(0, activeTab.historyIndex - 1)
        : Math.min((activeTab.history || []).length - 1, activeTab.historyIndex + 1)

    if (newIdx === activeTab.historyIndex) return
    const histEntry = activeTab.history[newIdx]
    if (histEntry) {
      updateTab(activeTab.id, {
        rawRequest: histEntry.request,
        response: histEntry.response,
        historyIndex: newIdx,
      })
    }
  }

  const formatResponseHeaders = (headers: Record<string, string[]> | undefined): string => {
    if (!headers) return ''
    return Object.entries(headers)
      .flatMap(([k, vs]) => (vs || []).map((v) => `${k}: ${v}`))
      .join('\n')
  }

  if (tabs.length === 0) {
    return (
      <div className="flex items-center justify-center h-full">
        <button onClick={() => addTab()} className="burp-btn-accent">New Repeater Tab</button>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-full">
      {/* Tab bar */}
      <div className="flex items-center bg-burp-panel border-b border-burp-border overflow-x-auto shrink-0">
        {tabs.map((tab) => (
          <div
            key={tab.id}
            className={clsx(
              'flex items-center gap-1 px-3 py-1.5 border-r border-burp-border cursor-pointer group transition-colors shrink-0',
              activeTabId === tab.id
                ? 'bg-burp-bg text-burp-text-bright border-t-2 border-t-burp-accent -mt-0.5'
                : 'text-burp-text-muted hover:bg-burp-selected hover:text-burp-text'
            )}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.sequenceMode && <ListOrdered size={10} className="text-burp-accent" />}
            <span className="text-xs">{tab.name}</span>
            {(tab.loading || tab.sequenceRunning) && (
              <div className="w-2 h-2 border border-burp-accent border-t-transparent rounded-full animate-spin" />
            )}
            <button
              onClick={(e) => { e.stopPropagation(); closeTab(tab.id) }}
              className="opacity-0 group-hover:opacity-60 hover:!opacity-100 p-0.5 hover:text-burp-method-delete transition-all"
            >
              <X size={10} />
            </button>
          </div>
        ))}
        <button
          onClick={() => addTab()}
          className="px-2 py-1.5 text-burp-text-muted hover:text-burp-text hover:bg-burp-selected transition-colors shrink-0"
          title="New Tab"
        >
          <Plus size={14} />
        </button>
      </div>

      {/* Content */}
      {activeTab && (
        <div className="flex-1 min-h-0 flex flex-col">
          {/* URL bar */}
          <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
            {!activeTab.sequenceMode && (
              <>
                <select
                  value={activeTab.method}
                  onChange={(e) => updateTab(activeTab.id, { method: e.target.value })}
                  className="burp-input text-xs py-1 w-24"
                >
                  {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
                <input
                  value={activeTab.url}
                  onChange={(e) => updateTab(activeTab.id, { url: e.target.value })}
                  placeholder="https://example.com/api"
                  className="burp-input flex-1 text-xs py-1 font-mono"
                />
                <button
                  onClick={() => sendRequest(activeTab.id)}
                  disabled={activeTab.loading}
                  className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 disabled:opacity-60 disabled:cursor-not-allowed min-w-[4rem]"
                >
                  {activeTab.loading ? (
                    <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
                  ) : (
                    <>
                      <Send size={12} />
                      Send
                    </>
                  )}
                </button>

                <div className="flex items-center gap-1 ml-2">
                  <button
                    onClick={() => handleHistoryNav('back')}
                    disabled={activeTab.historyIndex <= 0}
                    className="burp-btn text-xs py-0.5 px-2 disabled:opacity-40"
                    title="Previous"
                  >
                    <ChevronLeft size={12} />
                  </button>
                  <button
                    onClick={() => handleHistoryNav('forward')}
                    disabled={activeTab.historyIndex >= (activeTab.history || []).length - 1}
                    className="burp-btn text-xs py-0.5 px-2 disabled:opacity-40"
                    title="Next"
                  >
                    <ChevronRight size={12} />
                  </button>
                  <span className="text-xs text-burp-text-muted ml-1">
                    {(activeTab.history || []).length > 0
                      ? `${activeTab.historyIndex + 1}/${(activeTab.history || []).length}`
                      : 'No history'}
                  </span>
                </div>
              </>
            )}
            {activeTab.sequenceMode && (
              <span className="text-xs font-semibold text-burp-accent flex items-center gap-1.5">
                <ListOrdered size={14} />
                Sequence Mode
              </span>
            )}

            <div className="flex items-center gap-1 ml-2 border-l border-burp-border pl-2">
              <button
                onClick={() => toggleSequenceMode(activeTab.id)}
                className={clsx(
                  'burp-btn text-xs py-0.5 px-2 flex items-center gap-1',
                  activeTab.sequenceMode && 'bg-burp-accent text-white'
                )}
                title={activeTab.sequenceMode ? 'Switch to single request' : 'Switch to sequence mode'}
              >
                <ListOrdered size={12} />
                Sequence
              </button>
            </div>

            {!activeTab.sequenceMode && activeTab.response && (
              <div className="flex items-center gap-2 ml-2 text-xs">
                <StatusBadge status={activeTab.response.status} />
                <span className="text-burp-text-muted flex items-center gap-1">
                  <Clock size={10} />
                  {activeTab.response.duration_ms}ms
                </span>
                <span className="text-burp-text-muted">
                  {activeTab.response.size}B
                </span>
              </div>
            )}

            {!activeTab.sequenceMode && activeTab.error && (
              <span className="text-xs text-burp-method-delete ml-2">{activeTab.error}</span>
            )}
          </div>

          {/* Content: sequence mode or single mode */}
          <div className="flex-1 min-h-0">
            {activeTab.sequenceMode ? (
              /* Sequence mode */
              <div className="h-full flex flex-col">
                <div className="flex items-center gap-2 px-3 py-1.5 bg-burp-panel border-b border-burp-border shrink-0">
                  <ListOrdered size={14} className="text-burp-accent" />
                  <span className="text-xs font-semibold text-burp-text-bright">
                    Sequence ({activeTab.sequenceSteps.length} step{activeTab.sequenceSteps.length !== 1 ? 's' : ''})
                  </span>
                  <span className="text-xs text-burp-text-muted">
                    Use <code className="text-burp-accent">{'{{variable}}'}</code> to reference extracted values
                  </span>
                  <div className="ml-auto flex items-center gap-2">
                    <button
                      onClick={() => addSequenceStep(activeTab.id)}
                      className="burp-btn text-xs py-0.5 flex items-center gap-1"
                    >
                      <Plus size={10} /> Add Step
                    </button>
                    <button
                      onClick={() => runSequence(activeTab.id)}
                      disabled={activeTab.sequenceRunning || activeTab.sequenceSteps.length === 0}
                      className="burp-btn-accent text-xs py-0.5 px-3 flex items-center gap-1 disabled:opacity-60 disabled:cursor-not-allowed"
                    >
                      {activeTab.sequenceRunning ? (
                        <>
                          <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
                          Running...
                        </>
                      ) : (
                        <>
                          <Send size={10} /> Run All
                        </>
                      )}
                    </button>
                  </div>
                </div>
                <div className="flex-1 min-h-0 overflow-y-auto p-3 space-y-3">
                  {activeTab.sequenceSteps.length === 0 ? (
                    <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                      Add a step to start building your sequence
                    </div>
                  ) : (
                    activeTab.sequenceSteps.map((step, idx) => (
                      <SequenceStepEditor
                        key={step.id}
                        step={step}
                        index={idx}
                        onUpdate={(updates) => updateSequenceStep(activeTab.id, step.id, updates)}
                        onRemove={() => removeSequenceStep(activeTab.id, step.id)}
                        variables={activeTab.extractedVariables}
                      />
                    ))
                  )}
                </div>
              </div>
            ) : (
              /* Single request mode */
              <SplitPane defaultSizes={[50, 50]}>
                {/* Request */}
                <div className="h-full flex flex-col" onContextMenu={(e) => handleEditorContextMenu(e, 'request')}>
                  <div className="section-header">Request</div>
                  <div className="flex-1 min-h-0">
                    <MonacoEditor
                      value={activeTab.rawRequest}
                      onChange={(v) => updateTab(activeTab.id, { rawRequest: v })}
                      language={detectRawRequestLanguage(activeTab.rawRequest)}
                      height="100%"
                    />
                  </div>
                </div>

                {/* Response */}
                <div className="h-full flex flex-col" onContextMenu={(e) => handleEditorContextMenu(e, 'response')}>
                  <div className="flex items-center section-header gap-3">
                    <span>Response</span>
                    {activeTab.response && (
                      <>
                        <StatusBadge status={activeTab.response.status} />
                        <span className="text-burp-text-muted text-xs font-normal">
                          {activeTab.response.duration_ms}ms · {activeTab.response.size}B
                        </span>
                      </>
                    )}
                    <button
                      onClick={() => setShowHeaders(!showHeaders)}
                      className="ml-auto burp-btn text-xs py-0.5"
                    >
                      {showHeaders ? 'Body' : 'Headers'}
                    </button>
                  </div>
                  <div className="flex-1 min-h-0">
                    {activeTab.loading ? (
                      <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                        <div className="flex flex-col items-center gap-2">
                          <div className="w-6 h-6 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                          Sending request...
                        </div>
                      </div>
                    ) : activeTab.response ? (
                      <MonacoEditor
                        value={
                          showHeaders
                            ? `HTTP/1.1 ${activeTab.response.status}\n${formatResponseHeaders(activeTab.response.headers)}\n\n${activeTab.response.body}`
                            : activeTab.response.body
                        }
                        language={
                          showHeaders
                            ? detectRawResponseLanguage(`HTTP/1.1 ${activeTab.response.status}\n${formatResponseHeaders(activeTab.response.headers)}\n\n${activeTab.response.body}`)
                            : detectBodyLanguage(
                                extractContentTypeFromMap(activeTab.response.headers),
                                activeTab.response.body
                              )
                        }
                        readOnly
                        height="100%"
                      />
                    ) : (
                      <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                        Send a request to see the response
                      </div>
                    )}
                  </div>
                </div>
              </SplitPane>
            )}
          </div>
        </div>
      )}

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getRepeaterContextItems()}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
