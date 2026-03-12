import { useState } from 'react'
import clsx from 'clsx'
import { Columns, Clipboard } from 'lucide-react'
import { CompareText } from '../../../wailsjs/go/main/App'
import { main } from '../../../wailsjs/go/models'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useToastStore } from '../../store/toastStore'
export function ComparerTool() {
  const [textA, setTextA] = useState('')
  const [textB, setTextB] = useState('')
  const [diffMode, setDiffMode] = useState<'words' | 'bytes'>('words')
  const [chunks, setChunks] = useState<main.DiffChunk[]>([])
  const [loading, setLoading] = useState(false)
  const [compared, setCompared] = useState(false)
  const { addTab } = useRepeaterStore()

  const handleCompare = async () => {
    if (!textA.trim() && !textB.trim()) return
    setLoading(true)
    try {
      const result = await CompareText(textA, textB)
      setChunks(result || [])
      setCompared(true)
    } catch (e) {
      useToastStore.getState().addToast(`Compare failed: ${e}`, 'error')
    } finally {
      setLoading(false)
    }
  }

  const stats = {
    equal: chunks.filter((c) => c.type === 'equal').length,
    modified: chunks.filter((c) => c.type === 'modify').length,
    added: chunks.filter((c) => c.type === 'insert').length,
    removed: chunks.filter((c) => c.type === 'delete').length,
  }

  const getChunkStyle = (type: string) => {
    switch (type) {
      case 'insert': return 'bg-green-900/30 text-green-300 border-l-2 border-green-600'
      case 'delete': return 'bg-red-900/30 text-red-300 border-l-2 border-red-600'
      case 'modify': return 'bg-yellow-900/20 text-yellow-300 border-l-2 border-yellow-600'
      default: return 'text-burp-text-muted'
    }
  }

  const getChunkPrefix = (type: string) => {
    switch (type) {
      case 'insert': return '+'
      case 'delete': return '-'
      case 'modify': return '~'
      default: return ' '
    }
  }

  const handlePasteA = async () => {
    try {
      const text = await navigator.clipboard.readText()
      setTextA(text)
    } catch (e) { useToastStore.getState().addToast(`Paste failed — clipboard access denied`, 'warn') }
  }

  const handlePasteB = async () => {
    try {
      const text = await navigator.clipboard.readText()
      setTextB(text)
    } catch (e) { useToastStore.getState().addToast(`Paste failed — clipboard access denied`, 'warn') }
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <div className="flex items-center gap-1 bg-burp-bg border border-burp-border rounded p-0.5">
          {(['words', 'bytes'] as const).map((mode) => (
            <button
              key={mode}
              onClick={() => setDiffMode(mode)}
              className={clsx(
                'px-3 py-0.5 rounded text-xs capitalize transition-all',
                diffMode === mode
                  ? 'bg-burp-accent text-white'
                  : 'text-burp-text-muted hover:text-burp-text'
              )}
            >
              {mode}
            </button>
          ))}
        </div>

        <button
          onClick={handleCompare}
          disabled={loading}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
        >
          {loading ? (
            <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
          ) : (
            <Columns size={12} />
          )}
          Compare
        </button>

        {compared && (
          <div className="flex items-center gap-3 text-xs ml-2">
            <span className="text-burp-text-muted">Equal: <span className="text-burp-text">{stats.equal}</span></span>
            <span className="text-yellow-400">Modified: {stats.modified}</span>
            <span className="text-green-400">Added: {stats.added}</span>
            <span className="text-red-400">Removed: {stats.removed}</span>
          </div>
        )}

        <div className="flex-1" />

        <button
          onClick={() => addTab({ rawRequest: textA })}
          className="burp-btn text-xs py-1"
        >
          Item 1 → Repeater
        </button>
        <button
          onClick={() => addTab({ rawRequest: textB })}
          className="burp-btn text-xs py-1"
        >
          Item 2 → Repeater
        </button>
      </div>

      {/* Input areas */}
      <div className="flex h-48 border-b border-burp-border shrink-0">
        {/* Item A */}
        <div className="flex-1 flex flex-col border-r border-burp-border">
          <div className="section-header flex items-center gap-2">
            Item 1
            <button onClick={handlePasteA} className="ml-auto burp-btn text-xs py-0.5 flex items-center gap-1">
              <Clipboard size={10} /> Paste
            </button>
          </div>
          <textarea
            value={textA}
            onChange={(e) => setTextA(e.target.value)}
            className="flex-1 bg-burp-bg text-burp-text text-xs font-mono p-3 resize-none outline-none border-0"
            placeholder="Paste text to compare..."
          />
        </div>

        {/* Item B */}
        <div className="flex-1 flex flex-col">
          <div className="section-header flex items-center gap-2">
            Item 2
            <button onClick={handlePasteB} className="ml-auto burp-btn text-xs py-0.5 flex items-center gap-1">
              <Clipboard size={10} /> Paste
            </button>
          </div>
          <textarea
            value={textB}
            onChange={(e) => setTextB(e.target.value)}
            className="flex-1 bg-burp-bg text-burp-text text-xs font-mono p-3 resize-none outline-none border-0"
            placeholder="Paste text to compare..."
          />
        </div>
      </div>

      {/* Diff output */}
      <div className="flex-1 min-h-0 overflow-y-auto">
        {compared ? (
          chunks.length === 0 ? (
            <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
              No differences found — texts are identical
            </div>
          ) : (
            <div className="font-mono text-xs">
              {chunks.map((chunk, i) => (
                <div
                  key={i}
                  className={clsx('px-4 py-0.5 flex gap-2', getChunkStyle(chunk.type))}
                >
                  <span className="shrink-0 w-4 text-center opacity-60">{getChunkPrefix(chunk.type)}</span>
                  <span className="whitespace-pre-wrap break-all">{chunk.text}</span>
                </div>
              ))}
            </div>
          )
        ) : (
          <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
            Enter text in both panels and click Compare
          </div>
        )}
      </div>
    </div>
  )
}
