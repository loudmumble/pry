import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import { Plus, X, Send, ChevronLeft, ChevronRight, Clock, ListOrdered, Trash2, Zap, ArrowLeftRight } from 'lucide-react'
import { useRepeaterStore, SequenceStep, VariableExtraction, FollowRedirectsMode } from '../../store/repeaterStore'
import { useToastStore } from '../../store/toastStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { InspectorView } from '../Common/InspectorView'
import { detectBodyLanguage, extractContentTypeFromMap, detectRawRequestLanguage, detectRawResponseLanguage } from '../../utils/detectLanguage'
import { parseRawRequest, extractUrlFromRaw, changeMethodInRaw, updateUrlInRaw } from '../../utils/copyAs'
import { prettifyHttpMessage, showNonPrintable, toHex, decodeBody, isHtmlResponse, getHeaderValue, buildRawHttpResponse } from '../../utils/decodeBody'
import { clipboardSection, sep, copyAsSubmenu, sendToSection, scanSection, openInBrowserItem, launchProxyBrowserItem, domInvaderItem, openInDomEditorItem, extensionsSubmenu, convertSelectionSubmenu, engagementToolsSubmenu, scopeSection } from '../../utils/contextMenuItems'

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
    setTabFollowRedirects, setTabTimeout, setTabForceHttp2, setTabRawMode, setTabTargetUrl,
  } = useRepeaterStore()
  const addToast = useToastStore((s) => s.addToast)
  const updateActiveReqTab = (tab: 'pretty' | 'raw' | 'headers' | 'hex' | 'inspector') => {
    if (activeTabId) updateTab(activeTabId, { activeReqTab: tab })
  }
  const updateActiveRespTab = (tab: 'pretty' | 'raw' | 'headers' | 'hex' | 'render' | 'inspector') => {
    if (activeTabId) updateTab(activeTabId, { activeRespTab: tab })
  }
  // Per-pane non-printable toggles — request and response are independent so
  // flipping one does not silently change the other (they share a single
  // useState previously, which coupled the two panes).
  const [reqShowNonprint, setReqShowNonprint] = useState(false)
  const [respShowNonprint, setRespShowNonprint] = useState(false)
  const [wordWrap, setWordWrap] = useState(true)
  const [contextMenu, setContextMenu] = useState<RepeaterContextState | null>(null)

  const handleEditorContextMenu = useCallback((e: React.MouseEvent, pane: 'request' | 'response') => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, pane })
  }, [])

  const getRepeaterContextItems = useCallback((): ContextMenuItem[] => {
    const tab = tabs.find((t) => t.id === activeTabId)
    if (!tab) return []

    const parsed = parseRawRequest(tab.rawRequest, tab.url)
    const url = parsed.url || extractUrlFromRaw(tab.rawRequest)

    const methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD']
    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(parsed.method, url, parsed.headers, parsed.body),
      sep(),
      ...sendToSection(tab.rawRequest, url, parsed.method),
      sep(),
      ...scanSection(url),
      extensionsSubmenu(url, tab.rawRequest),
      openInBrowserItem(url),
      launchProxyBrowserItem(url),
      domInvaderItem(url),
      openInDomEditorItem(url),
      sep(),
      convertSelectionSubmenu(),
      engagementToolsSubmenu(url),
      sep(),
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: methods.map((m) => ({
          label: m,
          action: () => {
            const updated = changeMethodInRaw(tab.rawRequest, m)
            updateTab(tab.id, { rawRequest: updated, method: m })
            addToast(`Method changed to ${m}`, 'success')
          },
        })),
      },
      sep(),
      ...scopeSection(url),
    ]
  }, [tabs, activeTabId])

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

  const handleSendParallel = async () => {
    addToast('Sending group in parallel...', 'info')
    const promises = tabs.filter((t) => t.rawRequest.trim()).map((t) => sendRequest(t.id))
    await Promise.all(promises)
    addToast('Parallel send complete', 'success')
  }

  const isResponseHtml = (body: string | undefined): boolean => {
    if (!body) return false
    const trimmed = body.trimStart().toLowerCase()
    return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html')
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
                  onChange={(e) => {
                    const m = e.target.value
                    updateTab(activeTab.id, {
                      method: m,
                      rawRequest: changeMethodInRaw(activeTab.rawRequest, m),
                    })
                  }}
                  className="burp-input text-xs py-1 w-24"
                >
                  {['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
                <input
                  value={activeTab.url}
                  onChange={(e) => {
                    const newUrl = e.target.value
                    updateTab(activeTab.id, {
                      url: newUrl,
                      rawRequest: updateUrlInRaw(activeTab.rawRequest, newUrl),
                    })
                  }}
                  placeholder="https://example.com/api"
                  className="burp-input flex-1 text-xs py-1 font-mono"
                />
                <input
                  value={activeTab.targetUrl}
                  onChange={(e) => setTabTargetUrl(activeTab.id, e.target.value)}
                  placeholder="Target (optional)"
                  title="Connection target override — where the TCP connection goes (host or scheme://host:port), independent of the Host header. Empty = use the request URL. For vhost testing (Burp/ZAP/Caido parity)."
                  className="burp-input w-40 text-xs py-1 font-mono"
                  spellCheck={false}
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

          <div className="flex items-center gap-3 px-3 py-1.5 bg-burp-sidebar border-b border-burp-border text-xs shrink-0">
            <label className="flex items-center gap-1 text-burp-text-muted">
              Redirects:
              <select
                value={activeTab.followRedirects}
                onChange={(e) => setTabFollowRedirects(activeTab.id, e.target.value as FollowRedirectsMode)}
                className="burp-input text-xs py-0.5"
              >
                <option value="never">Never</option>
                <option value="on_site">On-site only</option>
                <option value="always">Always</option>
              </select>
            </label>
            <label className="flex items-center gap-1 text-burp-text-muted">
              Timeout:
              <input
                type="number"
                value={activeTab.timeout}
                onChange={(e) => setTabTimeout(activeTab.id, Number(e.target.value))}
                className="burp-input text-xs py-0.5 w-14"
                min={1}
                max={120}
              />
              <span>s</span>
            </label>
            <label className="flex items-center gap-1.5 text-burp-text-muted cursor-pointer">
              <input
                type="checkbox"
                checked={activeTab.forceHttp2}
                onChange={(e) => setTabForceHttp2(activeTab.id, e.target.checked)}
                className="accent-burp-accent"
              />
              HTTP/2
            </label>
            <label className="flex items-center gap-1.5 text-burp-text-muted cursor-pointer" title="Send byte-exact over a raw socket (preserves header order/casing/duplicates and a deliberate Content-Length). Off = normalize + follow redirects.">
              <input
                type="checkbox"
                checked={activeTab.rawMode}
                onChange={(e) => setTabRawMode(activeTab.id, e.target.checked)}
                className="accent-burp-accent"
              />
              Raw/exact
            </label>
            <div className="ml-auto flex items-center gap-2">
              <button
                onClick={handleSendParallel}
                className="burp-btn text-xs py-0.5 flex items-center gap-1"
                title="Send all group tabs in parallel (race condition test)"
              >
                <Zap size={11} /> Parallel
              </button>
            </div>
          </div>

          {/* Content: sequence mode or single mode */}
          <div className="flex-1 min-h-0 flex flex-col">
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
                <div className="flex-1 flex flex-col min-h-0" onContextMenu={(e) => handleEditorContextMenu(e, 'request')}>
                  <div className="flex items-center section-header gap-2 overflow-x-auto">
                    {(['pretty', 'raw', 'headers', 'hex', 'inspector'] as const).map((tab) => (
                      <button
                        key={tab}
                        onClick={() => updateActiveReqTab(tab)}
                        className={clsx(
                          'px-3 py-0.5 text-[10px] capitalize transition-colors border-b-2',
                          activeTab.activeReqTab === tab
                            ? 'text-burp-accent border-burp-accent'
                            : 'text-burp-text-muted border-transparent hover:text-burp-text'
                        )}
                      >
                        {tab}
                      </button>
                    ))}
                    <div className="flex-1" />
                    <button
                      onClick={() => setWordWrap(!wordWrap)}
                      className={`px-2 py-1 text-[10px] transition-colors ${wordWrap ? 'text-burp-accent' : 'text-burp-text-muted'}`}
                      title="Toggle Word Wrap"
                    >
                      Wrap
                    </button>
                    <button
                      onClick={() => setReqShowNonprint(!reqShowNonprint)}
                      className={`px-2 py-1 text-[10px] transition-colors ${reqShowNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted'}`}
                      title="Show non-printable"
                    >
                      \n
                    </button>
                    <span className="text-[10px] text-burp-text-muted uppercase font-semibold mr-2">Request</span>
                  </div>
                  <div className="flex-1 min-h-0 relative">
                    {activeTab.activeReqTab === 'raw' && (
                      <MonacoEditor
                        value={reqShowNonprint ? showNonPrintable(activeTab.rawRequest) : activeTab.rawRequest}
                        onChange={(v) => {
                          // Preserve the current scheme so editing the raw request
                          // never silently downgrades an https:// tab to http://.
                          const scheme = activeTab.url.toLowerCase().startsWith('https') ? 'https' : 'http'
                          const parsed = parseRawRequest(v, undefined, scheme)
                          updateTab(activeTab.id, { rawRequest: v, url: parsed.url, method: parsed.method })
                        }}
                        language={detectRawRequestLanguage(reqShowNonprint ? showNonPrintable(activeTab.rawRequest) : activeTab.rawRequest)}
                        height="100%"
                        wordWrap={wordWrap}
                      />
                    )}
                    {activeTab.activeReqTab === 'headers' && (() => {
                      const parsed = parseRawRequest(activeTab.rawRequest, activeTab.url);
                      return (
                        <MonacoEditor
                          value={Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')}
                          language="http"
                          readOnly
                          height="100%"
                          wordWrap={wordWrap}
                        />
                      );
                    })()}
                    {activeTab.activeReqTab === 'pretty' && (
                      <MonacoEditor
                        value={prettifyHttpMessage(activeTab.rawRequest, { showNonPrintable: reqShowNonprint }).value}
                        language="http"
                        readOnly
                        height="100%"
                        wordWrap={wordWrap}
                      />
                    )}
                    {activeTab.activeReqTab === 'hex' && (
                      <MonacoEditor
                        value={toHex(activeTab.rawRequest)}
                        readOnly
                        language="text"
                        height="100%"
                        wordWrap={false}
                      />
                    )}
                    {activeTab.activeReqTab === 'inspector' && (
                      <div className="h-full overflow-auto bg-burp-panel">
                        {(() => {
                          const parsed = parseRawRequest(activeTab.rawRequest, activeTab.url)
                          return (
                            <InspectorView
                              method={parsed.method}
                              url={parsed.url}
                              protocol="HTTP/1.1"
                              headers={parsed.headers || {}}
                              body={parsed.body || ''}
                            />
                          )
                        })()}
                      </div>
                    )}
                  </div>
                </div>

                <div className="flex-1 flex flex-col min-h-0" onContextMenu={(e) => handleEditorContextMenu(e, 'response')}>
                  <div className="flex items-center section-header gap-2 overflow-x-auto">
                    {(['pretty', 'raw', 'headers', 'hex', 'render', 'inspector'] as const).map((tab) => (
                      <button
                        key={tab}
                        onClick={() => updateActiveRespTab(tab)}
                        className={clsx(
                          'px-3 py-0.5 text-[10px] capitalize transition-colors border-b-2',
                          activeTab.activeRespTab === tab
                            ? 'text-burp-accent border-burp-accent'
                            : 'text-burp-text-muted border-transparent hover:text-burp-text'
                        )}
                      >
                        {tab}
                      </button>
                    ))}
                    <div className="flex-1" />
                    <button
                      onClick={() => setWordWrap(!wordWrap)}
                      className={`px-2 py-1 text-[10px] transition-colors ${wordWrap ? 'text-burp-accent' : 'text-burp-text-muted'}`}
                      title="Toggle Word Wrap"
                    >
                      Wrap
                    </button>
                    <button
                      onClick={() => setRespShowNonprint(!respShowNonprint)}
                      className={`px-2 py-1 text-[10px] transition-colors ${respShowNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted'}`}
                      title="Show non-printable"
                    >
                      \n
                    </button>
                    <span className="text-[10px] text-burp-text-muted uppercase font-semibold mr-2">Response</span>
                  </div>
                  <div className="flex-1 min-h-0 relative">
                    {activeTab.loading ? (
                      <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                        <div className="flex flex-col items-center gap-2">
                          <div className="w-6 h-6 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                          Sending request...
                        </div>
                      </div>
                    ) : activeTab.response ? (
                      <div className="h-full relative">
                        {activeTab.activeRespTab === 'raw' && (() => {
                          const rawResponse = buildRawHttpResponse(activeTab.response, decodeBody(activeTab.response.body))
                          return (
                            <MonacoEditor
                              value={respShowNonprint ? showNonPrintable(rawResponse) : rawResponse}
                              language={detectRawResponseLanguage(rawResponse)}
                              readOnly
                              height="100%"
                              wordWrap={wordWrap}
                            />
                          )
                        })()}
                        {activeTab.activeRespTab === 'headers' && (() => {
                          return (
                            <MonacoEditor
                              value={Object.entries(activeTab.response.headers || {}).flatMap(([k, vs]) => (vs as string[] || []).map(v => `${k}: ${v}`)).join('\n')}
                              language="http"
                              readOnly
                              height="100%"
                              wordWrap={wordWrap}
                            />
                          );
                        })()}
                        {activeTab.activeRespTab === 'render' && (() => {
                          const headers = activeTab.response.headers as Record<string, string[]> | undefined
                          const body = decodeBody(activeTab.response.body, { sanitize: false });
                          if (isHtmlResponse(body, getHeaderValue(headers, 'content-type'))) {
                            return (
                              <div className="h-full overflow-auto bg-white">
                                <iframe srcDoc={body} sandbox="allow-same-origin" className="w-full h-full border-0" title="Response render" />
                              </div>
                            );
                          }
                          return (
                            <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                              Response is not HTML — render not available.
                            </div>
                          );
                        })()}
{activeTab.activeRespTab === 'pretty' && (() => {
                           const decodedBody = decodeBody(activeTab.response.body, { sanitize: false })
                           const rawHttp = buildRawHttpResponse(activeTab.response, decodedBody)
                           return (
                             <MonacoEditor
                               value={prettifyHttpMessage(rawHttp, { showNonPrintable: respShowNonprint }).value}
                               language="http"
                               readOnly
                               height="100%"
                               wordWrap={wordWrap}
                             />
                           )
                         })()}
                        {activeTab.activeRespTab === 'hex' && (
                          <MonacoEditor
                            value={toHex(decodeBody(activeTab.response.body))}
                            readOnly
                            language="text"
                            height="100%"
                            wordWrap={false}
                          />
                        )}
                        {activeTab.activeRespTab === 'inspector' && (
                          <div className="h-full overflow-auto bg-burp-panel">
                            <InspectorView
                              method=""
                              url=""
                              protocol={`HTTP/1.1 ${activeTab.response.status}`}
                              headers={activeTab.response.headers || {}}
                              body={decodeBody(activeTab.response.body)}
                              isResponse
                            />
                          </div>
                        )}
                      </div>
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
