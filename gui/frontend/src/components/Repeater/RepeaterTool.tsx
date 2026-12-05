import { useState, useEffect, useCallback, useMemo } from 'react'
import clsx from 'clsx'
import { Plus, X, Send, ChevronLeft, ChevronRight, Clock, ListOrdered, Trash2, Zap } from 'lucide-react'
import { useRepeaterStore, SequenceStep, VariableExtraction, FollowRedirectsMode } from '../../store/repeaterStore'
import { useToastStore } from '../../store/toastStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { HttpMessageViewer, RequestTab, ResponseTab } from '../Common/HttpMessageViewer'
import { useShortcut } from '../../utils/shortcuts'
import { openTextFile } from '../../utils/files'
import { parseImport, importedToRaw } from '../../utils/interchange'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { parseRawRequest, extractUrlFromRaw, changeMethodInRaw, updateUrlInRaw } from '../../utils/copyAs'
import { decodeBody, buildRawHttpResponse } from '../../utils/decodeBody'
import { requestMenu, clipboardSection, convertSelectionSubmenu, sep } from '../../utils/contextMenuItems'
import { useDecoderStore } from '../../store/decoderStore'
import { useComparerStore } from '../../store/comparerStore'
import { useNavigationStore } from '../../store/navigationStore'
import { getActiveSelection } from '../../utils/editorBridge'
import { ApiSpecImportModal } from './ApiSpecImportModal'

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
  const [stepMenu, setStepMenu] = useState<{ x: number; y: number } | null>(null)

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

      <div
        className="h-32"
        onContextMenu={(e) => {
          e.preventDefault()
          setStepMenu({ x: e.clientX, y: e.clientY })
        }}
      >
        <MonacoEditor
          value={step.rawRequest}
          onChange={(v) => onUpdate({ rawRequest: v })}
          language="http"
          height="100%"
        />
      </div>
      {stepMenu && (
        <ContextMenu
          x={stepMenu.x}
          y={stepMenu.y}
          onClose={() => setStepMenu(null)}
          items={[
            ...clipboardSection(),
            sep(),
            convertSelectionSubmenu(),
            sep(),
            {
              label: 'Send to Decoder',
              action: () => {
                const sel = getActiveSelection()
                useDecoderStore.getState().setText(sel || step.rawRequest)
                useNavigationStore.getState().highlightTool('decoder')
                useToastStore.getState().addToast(sel ? 'Selection sent to Decoder' : 'Request sent to Decoder', 'success')
              },
            },
            {
              label: 'Send to Comparer',
              action: () => {
                useComparerStore.getState().send(step.rawRequest)
                useNavigationStore.getState().highlightTool('comparer')
                useToastStore.getState().addToast('Request sent to Comparer', 'success')
              },
            },
          ]}
        />
      )}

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
  const [wordWrap, setWordWrap] = useState(true)
  const [contextMenu, setContextMenu] = useState<RepeaterContextState | null>(null)
  const [showSpecImport, setShowSpecImport] = useState(false)

  const handleEditorContextMenu = useCallback((e: React.MouseEvent, pane: 'request' | 'response') => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, pane })
  }, [])

  const getRepeaterContextItems = useCallback((): ContextMenuItem[] => {
    const tab = tabs.find((t) => t.id === activeTabId)
    if (!tab) return []

    const parsed = parseRawRequest(tab.rawRequest, tab.url)
    const url = parsed.url || extractUrlFromRaw(tab.rawRequest)
    // The body is a Go string here, so it is text already — never base64.
    const rawResponse = tab.response ? buildRawHttpResponse(tab.response, decodeBody(tab.response.body, { encoding: 'text' })) : undefined
    return requestMenu({
      rawRequest: tab.rawRequest,
      url,
      method: parsed.method,
      headers: parsed.headers,
      body: parsed.body,
      rawResponse,
      inEditor: true,
      onChangeMethod: (m) => updateTab(tab.id, { rawRequest: changeMethodInRaw(tab.rawRequest, m), method: m }),
    })
  }, [tabs, activeTabId])

  // Set default active tab
  useEffect(() => {
    if (tabs.length > 0 && !activeTabId) {
      setActiveTab(tabs[0].id)
    }
  }, [tabs, activeTabId, setActiveTab])

  const activeTab = tabs.find((t) => t.id === activeTabId) ?? tabs[0]
  const activeResponse = activeTab?.response ?? null
  useShortcut('repeater-send', () => {
    if (activeTab && !activeTab.loading && activeTab.rawRequest.trim()) void sendRequest(activeTab.id)
  })
  // The body is a Go string here, so it is text already — never base64.
  const rawResponse = useMemo(
    () => (activeResponse ? buildRawHttpResponse(activeResponse, decodeBody(activeResponse.body, { encoding: 'text' })) : ''),
    [activeResponse],
  )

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

  // Each imported request becomes a tab. Large files are capped so one import
  // cannot create thousands of tabs.
  const handleImport = async () => {
    try {
      const file = await openTextFile('Import requests')
      if (!file) return
      let base: string | undefined
      try { base = activeTab?.url ? new URL(activeTab.url).origin : undefined } catch { base = undefined }
      const result = parseImport(file.content, base)
      if (result.requests.length === 0) {
        addToast(`${file.name} contains no requests`, 'warn')
        return
      }
      const MAX_IMPORT_TABS = 50
      for (const req of result.requests.slice(0, MAX_IMPORT_TABS)) {
        addTab({ rawRequest: importedToRaw(req), url: req.url, method: req.method })
      }
      const skipped = result.requests.length - MAX_IMPORT_TABS
      addToast(
        `Imported ${Math.min(result.requests.length, MAX_IMPORT_TABS)} request(s) from ${file.name}` +
          (skipped > 0 ? ` — ${skipped} more were skipped (limit ${MAX_IMPORT_TABS} per import)` : ''),
        skipped > 0 ? 'warn' : 'success',
      )
    } catch (e) {
      addToast(`Import failed: ${e instanceof Error ? e.message : String(e)}`, 'error')
    }
  }

  const handleSendParallel = async () => {
    addToast('Sending group in parallel...', 'info')
    const promises = tabs.filter((t) => t.rawRequest.trim()).map((t) => sendRequest(t.id))
    await Promise.all(promises)
    addToast('Parallel send complete', 'success')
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
        <button
          onClick={() => void handleImport()}
          className="px-2 py-1.5 text-[10px] text-burp-text-muted hover:text-burp-text hover:bg-burp-selected transition-colors shrink-0"
          title="Import requests from a HAR file, a Postman collection or an OpenAPI / Swagger JSON document"
        >
          Import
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
                onClick={() => setShowSpecImport(true)}
                className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1"
                title="Import OpenAPI/Swagger or GraphQL Introspection JSON into Repeater tabs"
              >
                Import Spec
              </button>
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
                {activeTab.lastSendMode && (
                  <span
                    className={`px-1.5 py-0.5 rounded border text-[10px] ${activeTab.lastSendMode === 'exact' || activeTab.lastSendMode === 'h2-exact' ? 'border-burp-status-2xx/40 text-burp-status-2xx' : 'border-burp-border text-burp-text-muted'}`}
                    title={{
                      exact: 'The request went out byte for byte as shown in the editor.',
                      'h2-exact': 'HTTP/2: the header list went out in the order and casing shown.',
                      h2: 'HTTP/2: header names were lower-cased as the protocol requires.',
                      normalized: 'Sent through the HTTP client: header order and casing may differ from the editor, and Content-Length was recomputed. Turn on Raw/exact to send it as shown.',
                    }[activeTab.lastSendMode]}
                  >
                    {activeTab.lastSendMode === 'exact' || activeTab.lastSendMode === 'h2-exact' ? 'sent exactly as shown' : activeTab.lastSendMode === 'h2' ? 'HTTP/2' : 'normalized'}
                  </span>
                )}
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
            <label className="flex items-center gap-1.5 text-burp-text-muted cursor-pointer" title="Send over HTTP/2. With Raw/exact on, Pry writes the frames itself and the headers go out in the order shown.">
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
            {activeTab.rawMode && activeTab.forceHttp2 && (
              <label className="flex items-center gap-1.5 text-burp-text-muted cursor-pointer" title="Off: header names are lower-cased and Connection, Transfer-Encoding and similar HTTP/1-only headers are left out, as a normal HTTP/2 client would. On: every line is sent as typed, and a line such as ':path: /x' sets a pseudo-header directly. Servers may reject the result; that is what HTTP/2 downgrade tests look for.">
                <input
                  type="checkbox"
                  checked={activeTab.h2Exact === true}
                  onChange={(e) => updateTab(activeTab.id, { h2Exact: e.target.checked })}
                  className="accent-burp-accent"
                />
                Unmodified HTTP/2 headers
              </label>
            )}
            {activeTab.rawMode && (
              <label className="flex items-center gap-1.5 text-burp-text-muted cursor-pointer" title="Set Content-Length to the real body length when sending. Turn off to send the header exactly as typed (request smuggling, length mismatch tests).">
                <input
                  type="checkbox"
                  checked={activeTab.updateContentLength !== false}
                  onChange={(e) => updateTab(activeTab.id, { updateContentLength: e.target.checked })}
                  className="accent-burp-accent"
                />
                Update Content-Length
              </label>
            )}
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
                <HttpMessageViewer
                  kind="request"
                  rawMessage={activeTab.rawRequest}
                  onChange={(v) => {
                    // Preserve the current scheme so editing the request never
                    // silently downgrades an https:// tab to http://.
                    const scheme = activeTab.url.toLowerCase().startsWith('https') ? 'https' : 'http'
                    const parsed = parseRawRequest(v, undefined, scheme)
                    updateTab(activeTab.id, { rawRequest: v, url: parsed.url, method: parsed.method })
                  }}
                  activeTab={activeTab.activeReqTab}
                  onTabChange={(t) => updateTab(activeTab.id, { activeReqTab: t as RequestTab })}
                  wordWrap={wordWrap}
                  onWordWrapChange={setWordWrap}
                  onContextMenu={(e) => handleEditorContextMenu(e, 'request')}
                />
                {activeTab.loading ? (
                  <div className="flex-1 flex items-center justify-center h-full text-burp-text-muted text-sm">
                    <div className="flex flex-col items-center gap-2">
                      <div className="w-6 h-6 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                      Sending request...
                    </div>
                  </div>
                ) : (
                  <HttpMessageViewer
                    kind="response"
                    rawMessage={rawResponse}
                    readOnly
                    activeTab={activeTab.activeRespTab}
                    onTabChange={(t) => updateTab(activeTab.id, { activeRespTab: t as ResponseTab })}
                    wordWrap={wordWrap}
                    onWordWrapChange={setWordWrap}
                    onContextMenu={(e) => handleEditorContextMenu(e, 'response')}
                    placeholder={activeTab.error ? `Request failed: ${activeTab.error}` : 'Send a request to see the response'}
                  />
                )}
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

      <ApiSpecImportModal isOpen={showSpecImport} onClose={() => setShowSpecImport(false)} />
    </div>
  )
}
