import { useState, useCallback, useMemo } from 'react'
import clsx from 'clsx'
import { ChevronRight, Trash2, FastForward, Copy, ArrowLeftRight, Shield, ShieldOff } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { HttpMessageViewer, RequestTab, ResponseTab } from '../Common/HttpMessageViewer'
import { useShortcut } from '../../utils/shortcuts'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { ModifyAndForward } from '../../../wailsjs/go/main/App'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { main } from '../../../wailsjs/go/models'
import { parseRawRequest, writeClipboard, changeMethodInRaw } from '../../utils/copyAs'
import { clipboardSection, sep, copyAsSubmenu, sendToSection, scanSection, openInBrowserItem, launchProxyBrowserItem, domInvaderItem, openInDomEditorItem, extensionsSubmenu, convertSelectionSubmenu, scopeSection } from '../../utils/contextMenuItems'
import { decodeBody } from '../../utils/decodeBody'

type InterceptSubTab = 'request' | 'response'

// decodeResponseBody is the same — kept for clarity at call sites.
const decodeResponseBody = decodeBody

function getStatusText(code: number): string {
  const texts: Record<number, string> = {
    100: 'Continue', 101: 'Switching Protocols',
    200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 206: 'Partial Content',
    301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect',
    400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
    408: 'Request Timeout', 409: 'Conflict', 410: 'Gone', 413: 'Payload Too Large', 414: 'URI Too Long',
    415: 'Unsupported Media Type', 418: "I'm a teapot", 422: 'Unprocessable Entity', 429: 'Too Many Requests',
    500: 'Internal Server Error', 501: 'Not Implemented', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout',
  }
  return texts[code] || ''
}

interface InterceptContextState {
  x: number
  y: number
  type: 'queue' | 'editor' | 'response_queue' | 'response_editor'
  item?: main.InterceptQueueItem
  responseItem?: main.ResponseInterceptQueueItem
}

export function Intercept() {
  const {
    status,
    interceptQueue,
    setInterceptEnabled,
    forwardRequest,
    dropRequest,
    responseInterceptEnabled,
    responseInterceptQueue,
    setResponseInterceptEnabled,
    forwardResponse,
    dropResponse,
    modifyAndForwardResponse,
  } = useProxyStore()

  const [activeSubTab, setActiveSubTab] = useState<InterceptSubTab>('request')

  // Request intercept state
  const [selectedQueueItem, setSelectedQueueItem] = useState<main.InterceptQueueItem | null>(null)
  const [reqEdit, setReqEdit] = useState<{ id: string; text: string } | null>(null)
  const [forwarding, setForwarding] = useState(false)
  const [contextMenu, setContextMenu] = useState<InterceptContextState | null>(null)

  // Response intercept state
  const [selectedResponseItem, setSelectedResponseItem] = useState<main.ResponseInterceptQueueItem | null>(null)
  const [respEdit, setRespEdit] = useState<{ id: string; text: string } | null>(null)
  const [forwardingResponse, setForwardingResponse] = useState(false)
  const [responseViewStyle, setResponseViewStyle] = useState<ResponseTab>('pretty')
  const [reqViewStyle, setReqViewStyle] = useState<RequestTab>('pretty')
  const [wordWrap, setWordWrap] = useState(true)

  const currentItem = selectedQueueItem ?? interceptQueue[0] ?? null
  const currentResponseItem = selectedResponseItem ?? responseInterceptQueue[0] ?? null

  // ── Request helpers ──────────────────────────────────────────────────

  const getRawRequest = (item: main.InterceptQueueItem): string => {
    const entry = item.entry
    if (!entry) return ''

    const headers = entry.request_headers || {}
    // Not sanitized: this text is edited and sent back, so it must stay the body.
    const body = decodeBody(entry.request_body, { sanitize: false })
    const proto = (entry.protocol || '').toLowerCase()
    const version = proto === 'h2' ? 'HTTP/2' : 'HTTP/1.1'

    const firstLine = `${entry.method} ${entry.path} ${version}`
    const headerLines = Object.entries(headers)
      .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
      .join('\r\n')

    return `${firstLine}\r\n${headerLines}\r\n\r\n${body}`
  }

  const handleSelectItem = (item: main.InterceptQueueItem) => {
    setSelectedQueueItem(item)
  }

  // An edit belongs to the item it was typed for. Keeping it as bare text meant
  // that after "Forward all", a drop, or a timeout the leftover text was shown
  // for — and sent as — whichever request came next.
  const originalRequest = useMemo(() => (currentItem ? getRawRequest(currentItem) : ''), [currentItem])
  const editedRequest = reqEdit && currentItem && reqEdit.id === currentItem.id ? reqEdit.text : originalRequest
  const setEditedRequest = (text: string) => {
    if (currentItem) setReqEdit({ id: currentItem.id, text })
  }
  const requestRaw = (item: main.InterceptQueueItem) =>
    reqEdit && reqEdit.id === item.id ? reqEdit.text : getRawRequest(item)

  const handleForward = async () => {
    if (!currentItem) return
    setForwarding(true)
    try {
      if (editedRequest !== originalRequest) {
        await ModifyAndForward(currentItem.id, editedRequest)
      } else {
        await forwardRequest(currentItem.id)
      }
      setSelectedQueueItem(null)
      setReqEdit(null)
    } finally {
      setForwarding(false)
    }
  }

  const handleDrop = async () => {
    if (!currentItem) return
    await dropRequest(currentItem.id)
    setSelectedQueueItem(null)
    setReqEdit(null)
  }

  const handleForwardAll = async () => {
    for (const item of [...interceptQueue]) {
      await forwardRequest(item.id)
    }
  }

  // ── Response helpers ─────────────────────────────────────────────────

  const getRawResponse = (item: main.ResponseInterceptQueueItem): string => {
    const entry = item.entry
    if (!entry) return ''

    const respStatus = entry.response_status || 200
    const headers = entry.response_headers || {}
    const body = decodeResponseBody(entry.response_body, { sanitize: false })
    const proto = (entry.protocol || '').toLowerCase()
    const version = proto === 'h2' ? 'HTTP/2' : 'HTTP/1.1'

    const statusText = getStatusText(respStatus)
    const statusLine = `${version} ${respStatus} ${statusText}`
    const headerLines = Object.entries(headers)
      .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
      .join('\r\n')

    return `${statusLine}\r\n${headerLines}\r\n\r\n${body}`
  }

  const handleSelectResponseItem = (item: main.ResponseInterceptQueueItem) => {
    setSelectedResponseItem(item)
  }

  const originalResponse = useMemo(() => (currentResponseItem ? getRawResponse(currentResponseItem) : ''), [currentResponseItem])
  const editedResponse = respEdit && currentResponseItem && respEdit.id === currentResponseItem.id ? respEdit.text : originalResponse
  const setEditedResponse = (text: string) => {
    if (currentResponseItem) setRespEdit({ id: currentResponseItem.id, text })
  }
  const responseRaw = (item: main.ResponseInterceptQueueItem) =>
    respEdit && respEdit.id === item.id ? respEdit.text : getRawResponse(item)

  const handleForwardResponse = async () => {
    if (!currentResponseItem) return
    setForwardingResponse(true)
    try {
      if (editedResponse !== originalResponse) {
        await modifyAndForwardResponse(currentResponseItem.id, editedResponse)
      } else {
        await forwardResponse(currentResponseItem.id)
      }
      setSelectedResponseItem(null)
      setRespEdit(null)
    } finally {
      setForwardingResponse(false)
    }
  }

  const handleDropResponse = async () => {
    if (!currentResponseItem) return
    await dropResponse(currentResponseItem.id)
    setSelectedResponseItem(null)
    setRespEdit(null)
  }

  // Forward / drop whichever queue is on screen.
  useShortcut('intercept-forward', () => {
    if (activeSubTab === 'response') void handleForwardResponse()
    else void handleForward()
  })
  useShortcut('intercept-drop', () => {
    if (activeSubTab === 'response') void handleDropResponse()
    else void handleDrop()
  })

  const handleForwardAllResponses = async () => {
    for (const item of [...responseInterceptQueue]) {
      await forwardResponse(item.id)
    }
  }

  // ── Context menu handlers ────────────────────────────────────────────

  const handleQueueContextMenu = useCallback((e: React.MouseEvent, item: main.InterceptQueueItem) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, type: 'queue', item })
  }, [])

  const handleEditorContextMenu = useCallback((e: React.MouseEvent) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, type: 'editor' })
  }, [])

  const getContextItems = useCallback((): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const item = contextMenu?.type === 'queue' ? contextMenu.item : currentItem
    if (!item) return []

    const raw = requestRaw(item)
    const proto = (item.entry?.protocol || '').toLowerCase()
    const entryScheme = proto === 'http' ? 'http' : 'https'
    const parsed = parseRawRequest(raw, item.entry ? `${entryScheme}://${item.entry.host}${item.entry.path}` : undefined)

    const baseItems: ContextMenuItem[] = [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(parsed.method, parsed.url, parsed.headers, parsed.body),
      sep(),
      ...sendToSection(raw, parsed.url, parsed.method),
      sep(),
      ...scanSection(parsed.url),
      openInBrowserItem(parsed.url),
      launchProxyBrowserItem(parsed.url),
      domInvaderItem(parsed.url),
      openInDomEditorItem(parsed.url),
      sep(),
      extensionsSubmenu(parsed.url, raw),
      sep(),
      convertSelectionSubmenu(),
    ]

    if (contextMenu?.type === 'editor') {
      const methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD']
      baseItems.push(
        sep(),
        {
          label: 'Change Request Method',
          icon: <ArrowLeftRight size={12} />,
          action: () => {},
          children: methods.map((m) => ({
            label: m,
            action: () => {
              setReqEdit({ id: item.id, text: changeMethodInRaw(raw, m) })
              toast(`Method changed to ${m}`, 'success')
            },
          })),
        }
      )
    }

    baseItems.push(sep(), ...scopeSection(parsed.url))

    if (contextMenu?.type === 'queue' && contextMenu.item) {
      const queueItem = contextMenu.item
      baseItems.push(
        sep(),
        {
          label: 'Delete',
          icon: <Trash2 size={12} />,
          action: () => {
            void dropRequest(queueItem.id)
            toast('Request dropped', 'success')
          },
        }
      )
    }

    return baseItems
  }, [contextMenu, currentItem, reqEdit, dropRequest])

  const handleResponseQueueContextMenu = useCallback((e: React.MouseEvent, item: main.ResponseInterceptQueueItem) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, type: 'response_queue', responseItem: item })
  }, [])

  const handleResponseEditorContextMenu = useCallback((e: React.MouseEvent) => {
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, type: 'response_editor' })
  }, [])

  const getResponseContextItems = useCallback((): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const item = contextMenu?.type === 'response_queue' ? contextMenu.responseItem : currentResponseItem
    if (!item) return []

    const raw = responseRaw(item)
    const url = item.entry ? `http://${item.entry.host}${item.entry.path}` : ''

    return [
      {
        label: 'Copy response',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(raw); toast('Response copied', 'success') },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(raw); useNavigationStore.getState().highlightTool('comparer'); toast('Sent to Comparer', 'success') },
      },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { if (url) writeClipboard(url); toast('URL copied', 'success') },
        disabled: !url,
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          if (url) {
            useScopeStore.getState().addToScope(url)
            toast('Added to scope', 'success')
          }
        },
        disabled: !url,
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          if (url) {
            useScopeStore.getState().excludeFromScope(url)
            toast('Excluded from scope', 'success')
          }
        },
        disabled: !url,
      },
      ...(contextMenu?.type === 'response_queue' && contextMenu.responseItem ? [
        { label: '', action: () => {}, divider: true },
        {
          label: 'Drop response',
          icon: <Trash2 size={12} />,
          action: () => {
            void dropResponse(contextMenu.responseItem!.id)
            toast('Response dropped', 'success')
          },
        },
      ] : []),
    ]
  }, [contextMenu, currentResponseItem, respEdit, dropResponse])

  return (
    <div className="flex flex-col h-full">
      {/* Sub-tab bar: Request | Response */}
      <div className="flex items-center border-b border-burp-border bg-burp-panel shrink-0">
        <button
          onClick={() => setActiveSubTab('request')}
          className={clsx(
            'px-4 py-1.5 text-xs font-medium transition-colors border-b-2',
            activeSubTab === 'request'
              ? 'text-burp-accent border-burp-accent'
              : 'text-burp-text-muted border-transparent hover:text-burp-text'
          )}
        >
          Request
          {interceptQueue.length > 0 && (
            <span className="ml-1.5 px-1.5 py-0.5 rounded-full bg-burp-accent/20 text-burp-accent text-[10px] font-bold">
              {interceptQueue.length}
            </span>
          )}
        </button>
        <button
          onClick={() => setActiveSubTab('response')}
          className={clsx(
            'px-4 py-1.5 text-xs font-medium transition-colors border-b-2',
            activeSubTab === 'response'
              ? 'text-orange-400 border-orange-400'
              : 'text-burp-text-muted border-transparent hover:text-burp-text'
          )}
        >
          Response
          {responseInterceptQueue.length > 0 && (
            <span className="ml-1.5 px-1.5 py-0.5 rounded-full bg-orange-500/20 text-orange-400 text-[10px] font-bold">
              {responseInterceptQueue.length}
            </span>
          )}
        </button>
      </div>

      {/* ── Request Intercept View ── */}
      {activeSubTab === 'request' && (
        <div className="flex flex-col flex-1 min-h-0">
          {/* Toolbar */}
          <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
            <button
              onClick={() => setInterceptEnabled(!status?.intercept_enabled)}
              className={clsx(
                'px-3 py-1.5 rounded text-xs font-semibold transition-all',
                status?.intercept_enabled
                  ? 'bg-burp-accent text-white hover:bg-burp-accent-hover'
                  : 'bg-burp-selected border border-burp-border text-burp-text-muted hover:text-burp-text'
              )}
            >
              Intercept {status?.intercept_enabled ? 'ON' : 'OFF'}
            </button>

            <div className="w-px h-5 bg-burp-border" />

            <button
              onClick={handleForward}
              disabled={!currentItem || forwarding}
              className="burp-btn flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronRight size={13} />
              Forward
            </button>

            <button
              onClick={handleDrop}
              disabled={!currentItem}
              className="burp-btn flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Trash2 size={13} />
              Drop
            </button>

            <button
              onClick={handleForwardAll}
              disabled={interceptQueue.length === 0}
              className="burp-btn flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <FastForward size={13} />
              Forward All
            </button>

            <span className="ml-auto text-xs text-burp-text-muted">
              {interceptQueue.length} queued
            </span>
          </div>

          {/* Content */}
          {interceptQueue.length === 0 ? (
            <div className="flex-1 flex items-center justify-center">
              <div className="text-center">
                <div className="text-burp-text-muted text-sm mb-2">No intercepted requests</div>
                <div className="text-burp-text-muted text-xs">
                  {status?.intercept_enabled
                    ? 'Waiting for requests through the proxy...'
                    : 'Enable intercept to capture requests'}
                </div>
              </div>
            </div>
          ) : (
            <div className="flex flex-1 min-h-0">
              {/* Queue list */}
              <div className="w-64 border-r border-burp-border flex flex-col bg-burp-sidebar overflow-y-auto">
                <div className="section-header">Queue ({interceptQueue.length})</div>
                {interceptQueue.map((item) => {
                  const entry = item.entry
                  if (!entry) return null
                  return (
                    <button
                      key={item.id}
                      onClick={() => handleSelectItem(item)}
                      onContextMenu={(e) => handleQueueContextMenu(e, item)}
                      className={clsx(
                        'w-full text-left px-2 py-2 border-b border-burp-border/50 hover:bg-burp-selected transition-colors',
                        currentItem?.id === item.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
                      )}
                    >
                      <div className="flex items-center gap-2 mb-1">
                        <MethodBadge method={entry.method} />
                        <span className="text-xs text-burp-text truncate">{entry.host}</span>
                      </div>
                      <div className="text-xs text-burp-text-muted truncate pl-1">{entry.path}</div>
                    </button>
                  )
                })}
              </div>

              {/* Request editor */}
              <div className="flex-1 flex flex-col min-h-0 min-w-0">
                <div className="section-header flex items-center gap-2">
                  Request Editor
                  {currentItem?.entry && (
                    <span className="text-burp-text-muted font-normal truncate">
                      — {currentItem.entry.method} {currentItem.entry.host}{currentItem.entry.path}
                    </span>
                  )}
                  {editedRequest !== originalRequest && (
                    <button onClick={() => setReqEdit(null)} className="ml-auto burp-btn text-xs py-0.5 px-2" title="Discard your changes to this request">
                      Revert edits
                    </button>
                  )}
                </div>
                <HttpMessageViewer
                  kind="request"
                  rawMessage={editedRequest}
                  onChange={setEditedRequest}
                  activeTab={reqViewStyle}
                  onTabChange={(t) => setReqViewStyle(t as RequestTab)}
                  wordWrap={wordWrap}
                  onWordWrapChange={setWordWrap}
                  onContextMenu={handleEditorContextMenu}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {/* ── Response Intercept View ── */}
      {activeSubTab === 'response' && (
        <div className="flex flex-col flex-1 min-h-0">
          <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
            <button
              onClick={() => setResponseInterceptEnabled(!responseInterceptEnabled)}
              className={clsx(
                'px-3 py-1.5 rounded text-xs font-semibold transition-all',
                responseInterceptEnabled
                  ? 'bg-orange-600 text-white hover:bg-orange-700'
                  : 'bg-burp-selected border border-burp-border text-burp-text-muted hover:text-burp-text'
              )}
            >
              Response Intercept {responseInterceptEnabled ? 'ON' : 'OFF'}
            </button>

            <div className="w-px h-5 bg-burp-border" />

            <button
              onClick={handleForwardResponse}
              disabled={!currentResponseItem || forwardingResponse}
              className="burp-btn flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronRight size={13} />
              Forward
            </button>

            <button
              onClick={handleDropResponse}
              disabled={!currentResponseItem}
              className="burp-btn flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Trash2 size={13} />
              Drop
            </button>

            <button
              onClick={handleForwardAllResponses}
              disabled={responseInterceptQueue.length === 0}
              className="burp-btn flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <FastForward size={13} />
              Forward All
            </button>

            <span className="ml-auto text-xs text-burp-text-muted">
              {responseInterceptQueue.length} queued
            </span>
          </div>

          {responseInterceptQueue.length === 0 ? (
            <div className="flex-1 flex items-center justify-center">
              <div className="text-center">
                <div className="text-burp-text-muted text-sm mb-2">No intercepted responses</div>
                <div className="text-burp-text-muted text-xs">
                  {responseInterceptEnabled
                    ? 'Waiting for responses through the proxy...'
                    : 'Enable response intercept to capture and modify responses'}
                </div>
              </div>
            </div>
          ) : (
            <div className="flex flex-1 min-h-0">
              <div className="w-64 border-r border-burp-border flex flex-col bg-burp-sidebar overflow-y-auto">
                <div className="section-header">Response Queue ({responseInterceptQueue.length})</div>
                {responseInterceptQueue.map((item) => {
                  const entry = item.entry
                  if (!entry) return null
                  return (
                    <button
                      key={item.id}
                      onClick={() => handleSelectResponseItem(item)}
                      onContextMenu={(e) => handleResponseQueueContextMenu(e, item)}
                      className={clsx(
                        'w-full text-left px-2 py-2 border-b border-burp-border/50 hover:bg-burp-selected transition-colors',
                        currentResponseItem?.id === item.id && 'bg-burp-selected border-l-2 border-l-orange-500'
                      )}
                    >
                      <div className="flex items-center gap-2 mb-1">
                        <MethodBadge method={entry.method} />
                        <StatusBadge status={entry.response_status || 0} />
                        <span className="text-xs text-burp-text truncate">{entry.host}</span>
                      </div>
                      <div className="text-xs text-burp-text-muted truncate pl-1">{entry.path}</div>
                    </button>
                  )
                })}
              </div>

              <div className="flex-1 flex flex-col min-h-0 min-w-0">
                <div className="section-header flex items-center gap-2">
                  Response Editor
                  {currentResponseItem?.entry && (
                    <span className="text-burp-text-muted font-normal truncate">
                      — {currentResponseItem.entry.response_status} {currentResponseItem.entry.host}{currentResponseItem.entry.path}
                    </span>
                  )}
                  {editedResponse !== originalResponse && (
                    <button onClick={() => setRespEdit(null)} className="ml-auto burp-btn text-xs py-0.5 px-2" title="Discard your changes to this response">
                      Revert edits
                    </button>
                  )}
                </div>
                <HttpMessageViewer
                  kind="response"
                  rawMessage={editedResponse}
                  onChange={setEditedResponse}
                  activeTab={responseViewStyle}
                  onTabChange={(t) => setResponseViewStyle(t as ResponseTab)}
                  wordWrap={wordWrap}
                  onWordWrapChange={setWordWrap}
                  onContextMenu={handleResponseEditorContextMenu}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={contextMenu.type === 'response_queue' || contextMenu.type === 'response_editor' ? getResponseContextItems() : getContextItems()}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
