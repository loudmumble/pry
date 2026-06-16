import { useState } from 'react'
import clsx from 'clsx'
import { MonacoEditor } from './MonacoEditor'
import { InspectorView } from './InspectorView'
import { prettifyHttpMessage, showNonPrintable, toHex } from '../../utils/decodeBody'
import { detectRawRequestLanguage, detectRawResponseLanguage } from '../../utils/detectLanguage'
import { parseRawRequest } from '../../utils/copyAs'

export interface HttpMessageViewerProps {
  kind: 'request' | 'response'
  rawMessage: string
  url?: string
  readOnly?: boolean
  onChange?: (val: string) => void
  onContextMenu?: (e: React.MouseEvent) => void
  statusCode?: number
}

// Minimal parseRawResponse stub for local use if not in copyAs.ts
function parseRawResp(raw: string) {
  const parts = raw.split('\r\n\r\n')
  const headerBlock = parts[0] || ''
  const lines = headerBlock.split('\r\n')
  const statusLine = lines[0] || ''
  const headers: Record<string, string[]> = {}
  
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]
    if (!line) continue
    const colonIdx = line.indexOf(':')
    if (colonIdx > 0) {
      const key = line.substring(0, colonIdx).trim()
      const val = line.substring(colonIdx + 1).trim()
      if (!headers[key]) headers[key] = []
      headers[key].push(val)
    }
  }
  return { statusLine, headers, body: parts.slice(1).join('\r\n\r\n') }
}

export function HttpMessageViewer({
  kind,
  rawMessage,
  url,
  readOnly = false,
  onChange,
  onContextMenu,
  statusCode,
}: HttpMessageViewerProps) {
  const [activeTab, setActiveTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'render' | 'inspector'>('raw')
  const [showNonprint, setShowNonprint] = useState(false)
  const [wordWrap, setWordWrap] = useState(true)

  const tabs = kind === 'request'
    ? (['pretty', 'raw', 'headers', 'hex', 'inspector'] as const)
    : (['pretty', 'raw', 'headers', 'hex', 'render', 'inspector'] as const)

  type Tab = typeof tabs[number]

  // Ensure active tab is valid for the kind
  const currentTab: Tab = (tabs as readonly string[]).includes(activeTab) ? activeTab : 'raw'

  const handleTabChange = (tab: Tab) => {
    setActiveTab(tab)
  }

  const isHtml = () => {
    if (kind === 'request') return false
    const parsed = parseRawResp(rawMessage)
    const trimmed = parsed.body.trimStart().toLowerCase()
    return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html')
  }

  return (
    <div className="flex-1 flex flex-col min-h-0" onContextMenu={onContextMenu}>
      <div className="flex items-center section-header gap-2 overflow-x-auto">
        {tabs.map((tab) => (
          <button
            key={tab}
            onClick={() => handleTabChange(tab)}
            className={clsx(
              'px-3 py-0.5 text-[10px] capitalize transition-colors border-b-2',
              currentTab === tab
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
          onClick={() => setShowNonprint(!showNonprint)}
          className={`px-2 py-1 text-[10px] transition-colors ${showNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted'}`}
          title="Show non-printable"
        >
          \n
        </button>
        <span className="text-[10px] text-burp-text-muted uppercase font-semibold mr-2">{kind}</span>
      </div>
      <div className="flex-1 min-h-0 relative">
        {currentTab === 'raw' && (
          <MonacoEditor
            value={showNonprint ? showNonPrintable(rawMessage) : rawMessage}
            onChange={readOnly ? undefined : (v) => {
              if (onChange) onChange(v) // note: editing with showNonprint enabled is flawed, but matches current logic
            }}
            language={kind === 'request' ? detectRawRequestLanguage(rawMessage) : detectRawResponseLanguage(rawMessage)}
            readOnly={readOnly}
            height="100%"
            wordWrap={wordWrap}
          />
        )}
        {currentTab === 'headers' && (() => {
          let headersText = ''
          if (kind === 'request') {
            const parsed = parseRawRequest(rawMessage, url || 'http://localhost')
            headersText = Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')
          } else {
            const parsed = parseRawResp(rawMessage)
            headersText = Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')
          }
          return (
            <MonacoEditor
              value={headersText}
              language="http"
              readOnly
              height="100%"
              wordWrap={wordWrap}
            />
          )
        })()}
        {currentTab === 'pretty' && (
          <MonacoEditor
            value={prettifyHttpMessage(rawMessage, { showNonPrintable: showNonprint }).value}
            language="http"
            readOnly
            height="100%"
            wordWrap={wordWrap}
          />
        )}
        {currentTab === 'hex' && (
          <MonacoEditor
            value={toHex(rawMessage)}
            readOnly
            language="text"
            height="100%"
            wordWrap={false}
          />
        )}
        {currentTab === 'render' && kind === 'response' && (() => {
          if (isHtml()) {
            const parsed = parseRawResp(rawMessage)
            return (
              <div className="h-full overflow-auto bg-white">
                <iframe srcDoc={parsed.body} sandbox="allow-same-origin" className="w-full h-full border-0" title="Response render" />
              </div>
            )
          }
          return (
            <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
              Response is not HTML — render not available.
            </div>
          )
        })()}
        {currentTab === 'inspector' && (
          <div className="h-full overflow-auto bg-burp-panel">
            {(() => {
              if (kind === 'request') {
                const parsed = parseRawRequest(rawMessage, url || 'http://localhost')
                return (
                  <InspectorView
                    method={parsed.method || ''}
                    url={parsed.url || ''}
                    protocol="HTTP/1.1"
                    headers={parsed.headers || {}}
                    body={showNonprint ? showNonPrintable(parsed.body || '') : (parsed.body || '')}
                  />
                )
              } else {
                const parsed = parseRawResp(rawMessage)
                return (
                  <InspectorView
                    method=""
                    url=""
                    protocol={parsed.statusLine}
                    headers={parsed.headers || {}}
                    body={showNonprint ? showNonPrintable(parsed.body || '') : (parsed.body || '')}
                    isResponse
                    statusCode={statusCode}
                  />
                )
              }
            })()}
          </div>
        )}
      </div>
    </div>
  )
}
