import { useState, useCallback } from 'react'
import clsx from 'clsx'
import { ChevronRight, Trash2, FastForward, ExternalLink, Terminal, FileCode, Globe, Copy, ScanSearch, ArrowLeftRight, Shield, ShieldOff } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { ModifyAndForward } from '../../../wailsjs/go/main/App'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { main } from '../../../wailsjs/go/models'
import { detectRawRequestLanguage, detectBodyLanguage, extractContentTypeFromMap } from '../../utils/detectLanguage'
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
} from '../../utils/copyAs'

type InterceptSubTab = 'request' | 'response'

function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (typeof bodyBytes === 'string') return bodyBytes
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder().decode(new Uint8Array(bodyBytes))
  }
  return ''
}

function decodeResponseBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (typeof bodyBytes === 'string') {
    try {
      const binaryStr = atob(bodyBytes)
      const bytes = new Uint8Array(binaryStr.length)
      for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i)
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    } catch {
      return bodyBytes
    }
  }
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bodyBytes))
  }
  return ''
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
  const { addTab: addRepeaterTab } = useRepeaterStore()
  const { setTemplate: setIntruderTemplate } = useIntruderStore()
  const { scanURL } = useScannerStore()

  const [activeSubTab, setActiveSubTab] = useState<InterceptSubTab>('request')

  // Request intercept state
  const [selectedQueueItem, setSelectedQueueItem] = useState<main.InterceptQueueItem | null>(null)
  const [editedRequest, setEditedRequest] = useState('')
  const [forwarding, setForwarding] = useState(false)
  const [contextMenu, setContextMenu] = useState<InterceptContextState | null>(null)

  // Response intercept state
  const [selectedResponseItem, setSelectedResponseItem] = useState<main.ResponseInterceptQueueItem | null>(null)
  const [editedResponse, setEditedResponse] = useState('')
  const [forwardingResponse, setForwardingResponse] = useState(false)

  const currentItem = selectedQueueItem ?? interceptQueue[0] ?? null
  const currentResponseItem = selectedResponseItem ?? responseInterceptQueue[0] ?? null

  // ── Request helpers ──────────────────────────────────────────────────

  const getRawRequest = (item: main.InterceptQueueItem): string => {
    const entry = item.entry
    if (!entry) return ''

    const headers = entry.request_headers || {}
    const body = decodeBody(entry.request_body)

    const firstLine = `${entry.method} ${entry.path} HTTP/1.1`
    const headerLines = Object.entries(headers)
      .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
      .join('\r\n')

    return `${firstLine}\r\n${headerLines}\r\n\r\n${body}`
  }

  const handleSelectItem = (item: main.InterceptQueueItem) => {
    setSelectedQueueItem(item)
    setEditedRequest(getRawRequest(item))
  }

  const handleForward = async () => {
    if (!currentItem) return
    setForwarding(true)
    try {
      if (editedRequest) {
        await ModifyAndForward(currentItem.id, editedRequest)
      } else {
        await forwardRequest(currentItem.id)
      }
      setSelectedQueueItem(null)
      setEditedRequest('')
    } finally {
      setForwarding(false)
    }
  }

  const handleDrop = async () => {
    if (!currentItem) return
    await dropRequest(currentItem.id)
    setSelectedQueueItem(null)
    setEditedRequest('')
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
    const body = decodeResponseBody(entry.response_body)

    const statusLine = `HTTP/1.1 ${respStatus} OK`
    const headerLines = Object.entries(headers)
      .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
      .join('\r\n')

    return `${statusLine}\r\n${headerLines}\r\n\r\n${body}`
  }

  const handleSelectResponseItem = (item: main.ResponseInterceptQueueItem) => {
    setSelectedResponseItem(item)
    setEditedResponse(getRawResponse(item))
  }

  const handleForwardResponse = async () => {
    if (!currentResponseItem) return
    setForwardingResponse(true)
    try {
      if (editedResponse && editedResponse !== getRawResponse(currentResponseItem)) {
        await modifyAndForwardResponse(currentResponseItem.id, editedResponse)
      } else {
        await forwardResponse(currentResponseItem.id)
      }
      setSelectedResponseItem(null)
      setEditedResponse('')
    } finally {
      setForwardingResponse(false)
    }
  }

  const handleDropResponse = async () => {
    if (!currentResponseItem) return
    await dropResponse(currentResponseItem.id)
    setSelectedResponseItem(null)
    setEditedResponse('')
  }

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
    const highlight = useNavigationStore.getState().highlightTool
    const item = contextMenu?.type === 'queue' ? contextMenu.item : currentItem
    if (!item) return []

    const raw = editedRequest || getRawRequest(item)
    const parsed = parseRawRequest(raw, item.entry ? `http://${item.entry.host}${item.entry.path}` : undefined)

    const baseItems: ContextMenuItem[] = [
      {
        label: 'Send to Repeater',
        icon: <ExternalLink size={12} />,
        action: () => {
          addRepeaterTab({ rawRequest: raw, url: parsed.url, method: parsed.method })
          highlight('repeater')
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => {
          setIntruderTemplate(raw)
          highlight('intruder')
          toast('Sent to Intruder', 'success')
        },
      },
      {
        label: 'Send to Scanner',
        icon: <ScanSearch size={12} />,
        action: () => {
          void scanURL(parsed.url)
          highlight('scanner')
          toast('Sent to Scanner', 'success')
        },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(raw); highlight('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => {
          writeClipboard(parsed.url)
          toast('URL copied', 'success')
        },
      },
      {
        label: 'Copy request',
        icon: <Copy size={12} />,
        action: () => {
          writeClipboard(raw)
          toast('Request copied', 'success')
        },
      },
      { label: '', action: () => {}, divider: true },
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
    ]

    // Editor-only: Change Request Method submenu
    if (contextMenu?.type === 'editor') {
      const methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD']
      baseItems.push(
        { label: '', action: () => {}, divider: true },
        {
          label: 'Change Request Method',
          icon: <ArrowLeftRight size={12} />,
          action: () => {},
          children: methods.map((m) => ({
            label: m,
            action: () => {
              const updated = changeMethodInRaw(raw, m)
              setEditedRequest(updated)
              toast(`Method changed to ${m}`, 'success')
            },
          })),
        }
      )
    }

    // Scope actions
    baseItems.push(
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(parsed.url)
          toast('Added to scope', 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(parsed.url)
          toast('Excluded from scope', 'success')
        },
      },
    )

    // Queue-only: Delete
    if (contextMenu?.type === 'queue' && contextMenu.item) {
      const queueItem = contextMenu.item
      baseItems.push(
        { label: '', action: () => {}, divider: true },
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
  }, [contextMenu, currentItem, editedRequest, addRepeaterTab, setIntruderTemplate, scanURL, dropRequest])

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

    const raw = editedResponse || getRawResponse(item)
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
  }, [contextMenu, currentResponseItem, editedResponse, dropResponse])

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
              <div className="flex-1 flex flex-col min-h-0" onContextMenu={handleEditorContextMenu}>
                <div className="section-header flex items-center gap-2">
                  Request Editor
                  {currentItem?.entry && (
                    <span className="text-burp-text-muted font-normal">
                      — {currentItem.entry.method} {currentItem.entry.host}{currentItem.entry.path}
                    </span>
                  )}
                </div>
                <div className="flex-1 min-h-0">
                  <MonacoEditor
                    value={editedRequest || (currentItem ? getRawRequest(currentItem) : '')}
                    onChange={setEditedRequest}
                    language={detectRawRequestLanguage(editedRequest || (currentItem ? getRawRequest(currentItem) : ''))}
                    height="100%"
                  />
                </div>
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

              <div className="flex-1 flex flex-col min-h-0" onContextMenu={handleResponseEditorContextMenu}>
                <div className="section-header flex items-center gap-2">
                  Response Editor
                  {currentResponseItem?.entry && (
                    <span className="text-burp-text-muted font-normal">
                      — {currentResponseItem.entry.response_status} {currentResponseItem.entry.host}{currentResponseItem.entry.path}
                    </span>
                  )}
                </div>
                <div className="flex-1 min-h-0">
                  <MonacoEditor
                    value={editedResponse || (currentResponseItem ? getRawResponse(currentResponseItem) : '')}
                    onChange={setEditedResponse}
                    language={
                      currentResponseItem?.entry
                        ? detectBodyLanguage(
                            extractContentTypeFromMap(currentResponseItem.entry.response_headers as Record<string, string[]> | undefined),
                            decodeResponseBody(currentResponseItem.entry.response_body)
                          )
                        : 'plaintext'
                    }
                    height="100%"
                  />
                </div>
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
