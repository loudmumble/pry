import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import { Plus, X, Send, ChevronLeft, ChevronRight, Clock, Terminal, FileCode, ExternalLink, Globe, Copy } from 'lucide-react'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { StatusBadge } from '../Common/StatusBadge'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { detectBodyLanguage, extractContentTypeFromMap } from '../../utils/detectLanguage'

interface RepeaterContextState {
  x: number
  y: number
  pane: 'request' | 'response'
}

export function RepeaterTool() {
  const { tabs, activeTabId, addTab, closeTab, setActiveTab, updateTab, sendRequest } = useRepeaterStore()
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

    const buildHeadersObj = () => {
      if (!tab.response?.headers) return {}
      return Object.entries(tab.response.headers)
        .reduce<Record<string, string>>((acc, [k, vs]) => {
          acc[k] = (vs || []).join(', ')
          return acc
        }, {})
    }

    return [
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => { setIntruderTemplate(tab.rawRequest); toast('Sent to Intruder', 'success') },
      },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => {
          const lines = tab.rawRequest.split(/\r?\n/)
          const parts = (lines[0] || '').split(' ')
          const method = parts[0] || 'GET'
          const headers: string[] = []
          for (let i = 1; i < lines.length; i++) {
            if (lines[i] === '') break
            headers.push(`-H '${lines[i]}'`)
          }
          const cmd = `curl -X ${method} ${headers.join(' ')} '${tab.url}'`
          void navigator.clipboard.writeText(cmd)
          toast('Copied as curl', 'success')
        },
      },
      {
        label: 'Copy as Python',
        icon: <FileCode size={12} />,
        action: () => {
          const hdrs = buildHeadersObj()
          const code = `import requests\n\nresponse = requests.${tab.method?.toLowerCase() || 'get'}("${tab.url}", headers=${JSON.stringify(hdrs, null, 4)})\nprint(response.text)`
          void navigator.clipboard.writeText(code)
          toast('Copied as Python', 'success')
        },
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => {
          const code = `fetch("${tab.url}", {\n  method: "${tab.method || 'GET'}"\n})\n.then(r => r.text())\n.then(console.log)`
          void navigator.clipboard.writeText(code)
          toast('Copied as fetch', 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy request',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(tab.rawRequest); toast('Request copied', 'success') },
      },
      {
        label: 'Copy response',
        icon: <Copy size={12} />,
        disabled: !tab.response,
        action: () => {
          if (tab.response) {
            const respText = `HTTP/1.1 ${tab.response.status}\n${Object.entries(tab.response.headers || {}).flatMap(([k, vs]) => (vs || []).map((v) => `${k}: ${v}`)).join('\n')}\n\n${tab.response.body}`
            void navigator.clipboard.writeText(respText)
            toast('Response copied', 'success')
          }
        },
      },
    ]
  }, [tabs, activeTabId, setIntruderTemplate])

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
            <span className="text-xs">{tab.name}</span>
            {tab.loading && (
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

            {activeTab.response && (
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

            {activeTab.error && (
              <span className="text-xs text-burp-method-delete ml-2">{activeTab.error}</span>
            )}
          </div>

          {/* Split: request / response */}
          <div className="flex-1 min-h-0">
            <SplitPane defaultSizes={[50, 50]}>
              {/* Request */}
              <div className="h-full flex flex-col" onContextMenu={(e) => handleEditorContextMenu(e, 'request')}>
                <div className="section-header">Request</div>
                <div className="flex-1 min-h-0">
                  <MonacoEditor
                    value={activeTab.rawRequest}
                    onChange={(v) => updateTab(activeTab.id, { rawRequest: v })}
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
                          ? 'plaintext'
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
