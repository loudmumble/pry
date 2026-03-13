import { useState } from 'react'
import clsx from 'clsx'
import { ChevronRight, Trash2, FastForward } from 'lucide-react'
import { useProxyStore } from '../../store/proxyStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ModifyAndForward } from '../../../wailsjs/go/main/App'
import { MethodBadge } from '../Common/MethodBadge'
import { main } from '../../../wailsjs/go/models'

// ─── Body decode helper ───────────────────────────────────────────────────────

function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (typeof bodyBytes === 'string') {
    try { return atob(bodyBytes) } catch { return bodyBytes }
  }
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder().decode(new Uint8Array(bodyBytes))
  }
  return ''
}

export function Intercept() {
  const {
    status,
    interceptQueue,
    setInterceptEnabled,
    forwardRequest,
    dropRequest,
  } = useProxyStore()

  const [selectedQueueItem, setSelectedQueueItem] = useState<main.InterceptQueueItem | null>(null)
  const [editedRequest, setEditedRequest] = useState('')
  const [forwarding, setForwarding] = useState(false)

  const currentItem = selectedQueueItem ?? interceptQueue[0] ?? null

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

  return (
    <div className="flex flex-col h-full">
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
          <div className="flex-1 flex flex-col min-h-0">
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
                height="100%"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
