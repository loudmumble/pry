import { Eye, Copy, X, ChevronRight } from 'lucide-react'
import clsx from 'clsx'
import { useInspectorStore, DecodeResult } from '../../store/inspectorStore'
import { useToastStore } from '../../store/toastStore'
import { writeClipboard } from '../../utils/clipboard'

const typeColors: Record<DecodeResult['type'], string> = {
  'jwt-header': 'text-amber-400 bg-amber-950/30 border-amber-800/40',
  'jwt-payload': 'text-amber-300 bg-amber-950/30 border-amber-800/40',
  'base64': 'text-sky-400 bg-sky-950/30 border-sky-800/40',
  'url': 'text-green-400 bg-green-950/30 border-green-800/40',
  'html': 'text-pink-400 bg-pink-950/30 border-pink-800/40',
  'hex': 'text-violet-400 bg-violet-950/30 border-violet-800/40',
  'hash-label': 'text-orange-400 bg-orange-950/30 border-orange-800/40',
  'raw': 'text-burp-text-muted bg-burp-bg border-burp-border',
}

const typeLabels: Record<DecodeResult['type'], string> = {
  'jwt-header': 'JWT',
  'jwt-payload': 'JWT',
  'base64': 'B64',
  'url': 'URL',
  'html': 'HTML',
  'hex': 'HEX',
  'hash-label': 'HASH',
  'raw': 'RAW',
}

function copyToClipboard(text: string) {
  void writeClipboard(text)
  useToastStore.getState().addToast('Copied to clipboard', 'success')
}

export function InspectorPanel() {
  const { selectedText, decodedResults, panelOpen, togglePanel, sourceEditor } = useInspectorStore()

  if (!panelOpen) {
    return (
      <button
        onClick={togglePanel}
        className="fixed right-0 top-1/2 -translate-y-1/2 z-50 bg-burp-sidebar border border-burp-border border-r-0 rounded-l-lg px-1 py-3 text-burp-text-muted hover:text-burp-accent transition-colors group"
        title="Open Inspector"
      >
        <Eye size={14} className="group-hover:scale-110 transition-transform" />
      </button>
    )
  }

  return (
    <div className="w-72 bg-burp-sidebar border-l border-burp-border flex flex-col h-full shrink-0 overflow-hidden">
      {/* Header */}
      <div className="flex items-center justify-between px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0">
        <div className="flex items-center gap-2">
          <Eye size={14} className="text-burp-accent" />
          <span className="text-xs font-semibold text-burp-text-bright">Inspector</span>
        </div>
        <button
          onClick={togglePanel}
          className="text-burp-text-muted hover:text-burp-text p-0.5 transition-colors"
        >
          <X size={14} />
        </button>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto">
        {!selectedText ? (
          <div className="flex flex-col items-center justify-center h-full gap-2 px-4 text-center">
            <Eye size={24} className="text-burp-text-muted opacity-30" />
            <p className="text-xs text-burp-text-muted">
              Select text in any editor to auto-decode
            </p>
            <p className="text-[10px] text-burp-text-muted opacity-60">
              JWTs, Base64, URL encoding, HTML entities, hex, hashes
            </p>
          </div>
        ) : (
          <div className="p-2 space-y-2">
            {/* Source indicator */}
            {sourceEditor && (
              <div className="flex items-center gap-1 text-[10px] text-burp-text-muted px-1">
                <ChevronRight size={10} />
                <span>Source: {sourceEditor}</span>
              </div>
            )}

            {/* Selected text preview */}
            <div className="bg-burp-bg border border-burp-border rounded p-2">
              <div className="flex items-center justify-between mb-1">
                <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">Selected</span>
                <button
                  onClick={() => copyToClipboard(selectedText)}
                  className="text-burp-text-muted hover:text-burp-text p-0.5 transition-colors"
                  title="Copy"
                >
                  <Copy size={10} />
                </button>
              </div>
              <pre className="text-xs font-mono text-burp-text break-all whitespace-pre-wrap max-h-20 overflow-y-auto">
                {selectedText.length > 500 ? `${selectedText.slice(0, 500)}…` : selectedText}
              </pre>
            </div>

            {/* Decoded results */}
            {decodedResults.length === 0 ? (
              <div className="text-xs text-burp-text-muted text-center py-4">
                No decodable patterns detected
              </div>
            ) : (
              decodedResults.map((result, i) => (
                <div
                  key={i}
                  className={clsx(
                    'border rounded p-2',
                    typeColors[result.type]
                  )}
                >
                  <div className="flex items-center justify-between mb-1.5">
                    <div className="flex items-center gap-1.5">
                      <span className={clsx(
                        'text-[9px] font-bold uppercase tracking-wider px-1.5 py-0.5 rounded',
                        typeColors[result.type]
                      )}>
                        {typeLabels[result.type]}
                      </span>
                      <span className="text-[11px] font-medium">{result.label}</span>
                    </div>
                    <button
                      onClick={() => copyToClipboard(result.decoded)}
                      className="text-burp-text-muted hover:text-burp-text p-0.5 transition-colors"
                      title="Copy decoded value"
                    >
                      <Copy size={10} />
                    </button>
                  </div>
                  <pre className="text-xs font-mono break-all whitespace-pre-wrap max-h-40 overflow-y-auto leading-relaxed">
                    {result.decoded}
                  </pre>
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  )
}
