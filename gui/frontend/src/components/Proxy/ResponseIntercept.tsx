import { useState } from 'react'
import clsx from 'clsx'
import { ChevronRight, Trash2, FastForward } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { MethodBadge } from '../Common/MethodBadge'
import { StatusBadge } from '../Common/StatusBadge'
import { main } from '../../../wailsjs/go/models'
import { detectBodyLanguage, extractContentTypeFromMap } from '../../utils/detectLanguage'

function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bodyBytes as number[]))
  }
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
  return ''
}

export function ResponseIntercept() {
  const {
    responseInterceptEnabled,
    responseInterceptQueue,
    setResponseInterceptEnabled,
    forwardResponse,
    dropResponse,
    modifyAndForwardResponse,
  } = useProxyStore()

  const [selectedItem, setSelectedItem] = useState<main.ResponseInterceptQueueItem | null>(null)
  const [editedResponse, setEditedResponse] = useState('')
  const [forwarding, setForwarding] = useState(false)

  const currentItem = selectedItem ?? responseInterceptQueue[0] ?? null

  const getRawResponse = (item: main.ResponseInterceptQueueItem): string => {
    const entry = item.entry
    if (!entry) return ''

    const status = entry.response_status || 200
    const headers = entry.response_headers || {}
    const body = decodeBody(entry.response_body)

    const statusLine = `HTTP/1.1 ${status} OK`
    const headerLines = Object.entries(headers)
      .flatMap(([key, vals]) => (vals || []).map((v: string) => `${key}: ${v}`))
      .join('\r\n')

    return `${statusLine}\r\n${headerLines}\r\n\r\n${body}`
  }

  const handleSelectItem = (item: main.ResponseInterceptQueueItem) => {
    setSelectedItem(item)
    setEditedResponse(getRawResponse(item))
  }

  const handleForward = async () => {
    if (!currentItem) return
    setForwarding(true)
    try {
      if (editedResponse && editedResponse !== getRawResponse(currentItem)) {
        await modifyAndForwardResponse(currentItem.id, editedResponse)
      } else {
        await forwardResponse(currentItem.id)
      }
      setSelectedItem(null)
      setEditedResponse('')
    } finally {
      setForwarding(false)
    }
  }

  const handleDrop = async () => {
    if (!currentItem) return
    await dropResponse(currentItem.id)
    setSelectedItem(null)
    setEditedResponse('')
  }

  const handleForwardAll = async () => {
    for (const item of [...responseInterceptQueue]) {
      await forwardResponse(item.id)
    }
  }

  return (
    <div className="flex flex-col h-full">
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
                  onClick={() => handleSelectItem(item)}
                  className={clsx(
                    'w-full text-left px-2 py-2 border-b border-burp-border/50 hover:bg-burp-selected transition-colors',
                    currentItem?.id === item.id && 'bg-burp-selected border-l-2 border-l-orange-500'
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

          <div className="flex-1 flex flex-col min-h-0">
            <div className="section-header flex items-center gap-2">
              Response Editor
              {currentItem?.entry && (
                <span className="text-burp-text-muted font-normal">
                  — {currentItem.entry.response_status} {currentItem.entry.host}{currentItem.entry.path}
                </span>
              )}
            </div>
            <div className="flex-1 min-h-0">
              <MonacoEditor
                value={editedResponse || (currentItem ? getRawResponse(currentItem) : '')}
                onChange={setEditedResponse}
                language={
                  currentItem?.entry
                    ? detectBodyLanguage(
                        extractContentTypeFromMap(currentItem.entry.response_headers as Record<string, string[]> | undefined),
                        decodeBody(currentItem.entry.response_body)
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
  )
}
