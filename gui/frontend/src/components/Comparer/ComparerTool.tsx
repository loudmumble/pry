import { useState, useCallback, useEffect, useRef } from 'react'
import clsx from 'clsx'
import { Columns, Clipboard, RotateCcw, History, Trash2, Copy, ClipboardPaste, MousePointerSquareDashed, Send, Terminal } from 'lucide-react'
import { CompareText, CompareBytes } from '../../../wailsjs/go/main/App'
import { main, proxy } from '../../../wailsjs/go/models'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useComparerStore, placeIncoming } from '../../store/comparerStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { parseRawRequest, writeClipboard, extractUrlFromRaw, copyAsCurl } from '../../utils/copyAs'

export function ComparerTool() {
  const [textA, setTextA] = useState('')
  const [textB, setTextB] = useState('')

  // Items sent from context menus: explicit A/B, or queued for the next free
  // pane. Refs hold the current pane text so queued items land correctly.
  const textARef = useRef(textA)
  const textBRef = useRef(textB)
  textARef.current = textA
  textBRef.current = textB
  useEffect(() => {
    const take = (state: ReturnType<typeof useComparerStore.getState>) => {
      if (state.textA) { textARef.current = state.consumeTextA(); setTextA(textARef.current) }
      if (state.textB) { textBRef.current = state.consumeTextB(); setTextB(textBRef.current) }
      if (state.incoming.length > 0) {
        const placed = placeIncoming(textARef.current, textBRef.current, state.consumeIncoming())
        textARef.current = placed.a
        textBRef.current = placed.b
        setTextA(placed.a)
        setTextB(placed.b)
      }
    }
    take(useComparerStore.getState())
    return useComparerStore.subscribe(take)
  }, [])
  const [diffMode, setDiffMode] = useState<'words' | 'bytes'>('words')
  const [chunks, setChunks] = useState<main.DiffChunk[]>([])
  const [loading, setLoading] = useState(false)
  const [compared, setCompared] = useState(false)
  const [byteDiffResult, setByteDiffResult] = useState<proxy.ByteDiffResult | null>(null)
  const { addTab } = useRepeaterStore()

  // "Compare with original" feature — stores original text on first snapshot
  const [originalA, setOriginalA] = useState<string | null>(null)
  const [originalB, setOriginalB] = useState<string | null>(null)
  const [showSideBySide, setShowSideBySide] = useState(false)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; pane: 'a' | 'b' } | null>(null)

  const getTextAreaContextItems = useCallback((pane: 'a' | 'b'): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const text = pane === 'a' ? textA : textB
    const setText = pane === 'a' ? setTextA : setTextB
    const isHttpRequest = text.startsWith('GET ') || text.startsWith('POST ') || text.startsWith('PUT ') || text.startsWith('DELETE ') || text.startsWith('PATCH ') || text.startsWith('OPTIONS ') || text.startsWith('HEAD ')
    const parsed = isHttpRequest ? parseRawRequest(text) : null
    const url = parsed?.url || (isHttpRequest ? extractUrlFromRaw(text) : '')

    return [
      {
        label: 'Copy',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(text); toast('Copied', 'success') },
        disabled: !text,
      },
      {
        label: 'Paste',
        icon: <ClipboardPaste size={12} />,
        action: () => {
          void navigator.clipboard.readText().then((t) => setText(t)).catch(() => toast('Paste failed', 'warn'))
        },
      },
      {
        label: 'Select All',
        icon: <MousePointerSquareDashed size={12} />,
        action: () => {
          const el = document.querySelector<HTMLTextAreaElement>(`textarea[data-pane="${pane}"]`)
          if (el) { el.focus(); el.select() }
        },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Clear',
        icon: <Trash2 size={12} />,
        action: () => { setText(''); toast('Cleared', 'info') },
        disabled: !text,
      },
      ...(isHttpRequest && parsed ? [
        { label: '', action: () => {}, divider: true },
        {
          label: 'Send to Repeater',
          icon: <Send size={12} />,
          action: () => {
            const { addTab } = useRepeaterStore.getState()
            addTab({ rawRequest: text, url, method: parsed.method })
            useNavigationStore.getState().highlightTool('repeater')
            toast('Sent to Repeater', 'success')
          },
        },
        {
          label: 'Copy URL',
          icon: <Copy size={12} />,
          action: () => { void navigator.clipboard.writeText(url); toast('URL copied', 'success') },
        },
        {
          label: 'Copy as curl',
          icon: <Terminal size={12} />,
          action: () => {
            const cmd = copyAsCurl(parsed.method, url, parsed.headers, parsed.body)
            void navigator.clipboard.writeText(cmd)
            toast('Copied as curl', 'success')
          },
        },
      ] : []),
    ]
  }, [textA, textB])
  const [sideBySideChunksA, setSideBySideChunksA] = useState<main.DiffChunk[]>([])
  const [sideBySideChunksB, setSideBySideChunksB] = useState<main.DiffChunk[]>([])

  const handleCompare = async () => {
    if (!textA.trim() && !textB.trim()) return
    setLoading(true)
    setShowSideBySide(false)
    setByteDiffResult(null)
    try {
      if (diffMode === 'bytes' && typeof CompareBytes === 'function') {
        const result = await CompareBytes(textA, textB)
        setByteDiffResult(result)
        setChunks([])
      } else {
        const result = await CompareText(textA, textB)
        setChunks(result || [])
      }
      setCompared(true)
    } catch (e) {
      useToastStore.getState().addToast(`Compare failed: ${e}`, 'error')
    } finally {
      setLoading(false)
    }
  }

  const handleSnapshotOriginal = useCallback(() => {
    const toast = useToastStore.getState().addToast
    if (textA.trim()) setOriginalA(textA)
    if (textB.trim()) setOriginalB(textB)
    toast('Original snapshot saved — edit text then click "Compare vs Original"', 'success')
  }, [textA, textB])

  const handleCompareWithOriginal = useCallback(async () => {
    const toast = useToastStore.getState().addToast
    if (!originalA && !originalB) {
      toast('No original snapshot — click "Save Original" first', 'warn')
      return
    }
    setLoading(true)
    setShowSideBySide(true)
    try {
      // Compare Item 1 current vs original
      if (originalA && textA.trim()) {
        const resultA = await CompareText(originalA, textA)
        setSideBySideChunksA(resultA || [])
      } else {
        setSideBySideChunksA([])
      }
      // Compare Item 2 current vs original
      if (originalB && textB.trim()) {
        const resultB = await CompareText(originalB, textB)
        setSideBySideChunksB(resultB || [])
      } else {
        setSideBySideChunksB([])
      }
      setCompared(true)
    } catch (e) {
      toast(`Compare failed: ${e}`, 'error')
    } finally {
      setLoading(false)
    }
  }, [originalA, originalB, textA, textB])

  const handleClearComparison = useCallback(() => {
    setChunks([])
    setCompared(false)
    setShowSideBySide(false)
    setSideBySideChunksA([])
    setSideBySideChunksB([])
    setOriginalA(null)
    setOriginalB(null)
    setTextA('')
    setTextB('')
  }, [])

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
    } catch {
      useToastStore.getState().addToast(`Paste failed — clipboard access denied`, 'warn')
    }
  }

  const handlePasteB = async () => {
    try {
      const text = await navigator.clipboard.readText()
      setTextB(text)
    } catch {
      useToastStore.getState().addToast(`Paste failed — clipboard access denied`, 'warn')
    }
  }

  const renderDiffChunks = (diffChunks: main.DiffChunk[]) => (
    <div className="font-mono text-xs">
      {diffChunks.map((chunk, i) => (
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

        <div className="w-px h-5 bg-burp-border" />

        <button
          onClick={handleSnapshotOriginal}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
          title="Save current text as the original for later comparison"
        >
          <History size={12} />
          Save Original
        </button>

        <button
          onClick={handleCompareWithOriginal}
          disabled={loading || (!originalA && !originalB)}
          className={clsx(
            'burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-40',
            (originalA || originalB) && 'border-burp-accent/50 text-burp-accent'
          )}
          title="Compare current text against the saved original"
        >
          <RotateCcw size={12} />
          Compare vs Original
        </button>

        <button
          onClick={handleClearComparison}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
          title="Clear all text and reset comparison"
        >
          <Trash2 size={12} />
          Reset
        </button>

        {compared && !showSideBySide && (
          <div className="flex items-center gap-3 text-xs ml-2">
            <span className="text-burp-text-muted">Equal: <span className="text-burp-text">{stats.equal}</span></span>
            <span className="text-yellow-400">Modified: {stats.modified}</span>
            <span className="text-green-400">Added: {stats.added}</span>
            <span className="text-red-400">Removed: {stats.removed}</span>
          </div>
        )}

        {(originalA || originalB) && (
          <span className="text-[10px] text-burp-accent ml-auto">Original saved</span>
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
            {originalA && <span className="text-[9px] text-burp-accent bg-burp-accent/10 px-1.5 py-0.5 rounded">has original</span>}
            <button onClick={handlePasteA} className="ml-auto burp-btn text-xs py-0.5 flex items-center gap-1">
              <Clipboard size={10} /> Paste
            </button>
          </div>
          <textarea
            data-pane="a"
            value={textA}
            onChange={(e) => setTextA(e.target.value)}
            onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, pane: 'a' }) }}
            className="flex-1 bg-burp-bg text-burp-text text-xs font-mono p-3 resize-none outline-none border-0"
            placeholder="Paste text to compare..."
          />
        </div>

        {/* Item B */}
        <div className="flex-1 flex flex-col">
          <div className="section-header flex items-center gap-2">
            Item 2
            {originalB && <span className="text-[9px] text-burp-accent bg-burp-accent/10 px-1.5 py-0.5 rounded">has original</span>}
            <button onClick={handlePasteB} className="ml-auto burp-btn text-xs py-0.5 flex items-center gap-1">
              <Clipboard size={10} /> Paste
            </button>
          </div>
          <textarea
            data-pane="b"
            value={textB}
            onChange={(e) => setTextB(e.target.value)}
            onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, pane: 'b' }) }}
            className="flex-1 bg-burp-bg text-burp-text text-xs font-mono p-3 resize-none outline-none border-0"
            placeholder="Paste text to compare..."
          />
        </div>
      </div>

      {/* Diff output */}
      <div className="flex-1 min-h-0 overflow-y-auto">
        {compared ? (
          showSideBySide ? (
            /* Side-by-side diff: original vs current for both items */
            <div className="flex h-full">
              <div className="flex-1 flex flex-col border-r border-burp-border overflow-y-auto">
                <div className="section-header text-xs">Item 1: Original → Current</div>
                {sideBySideChunksA.length === 0 ? (
                  <div className="flex items-center justify-center flex-1 text-burp-text-muted text-sm">
                    {originalA ? 'No differences — Item 1 unchanged' : 'No original saved for Item 1'}
                  </div>
                ) : (
                  renderDiffChunks(sideBySideChunksA)
                )}
              </div>
              <div className="flex-1 flex flex-col overflow-y-auto">
                <div className="section-header text-xs">Item 2: Original → Current</div>
                {sideBySideChunksB.length === 0 ? (
                  <div className="flex items-center justify-center flex-1 text-burp-text-muted text-sm">
                    {originalB ? 'No differences — Item 2 unchanged' : 'No original saved for Item 2'}
                  </div>
                ) : (
                  renderDiffChunks(sideBySideChunksB)
                )}
              </div>
            </div>
          ) : byteDiffResult ? (
            byteDiffResult.identical ? (
              <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                No differences found — {byteDiffResult.size1} bytes identical
              </div>
            ) : (
              <div className="p-4 space-y-3">
                <div className="flex gap-4 text-xs text-burp-text-muted">
                  <span>Size A: <span className="text-burp-text-bright font-mono">{byteDiffResult.size1}</span> bytes</span>
                  <span>Size B: <span className="text-burp-text-bright font-mono">{byteDiffResult.size2}</span> bytes</span>
                  <span>Differences: <span className="text-burp-status-5xx font-mono">{byteDiffResult.difference_count}</span></span>
                </div>
                <table className="w-full text-xs border-collapse font-mono">
                  <thead className="sticky top-0 bg-burp-sidebar">
                    <tr>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Offset</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Byte A</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Byte B</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Char A</th>
                      <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium border-b border-burp-border">Char B</th>
                    </tr>
                  </thead>
                  <tbody>
                    {byteDiffResult.differences.map((d, i) => {
                      const charA = d.byte1 ? String.fromCharCode(parseInt(d.byte1, 16)) : ''
                      const charB = d.byte2 ? String.fromCharCode(parseInt(d.byte2, 16)) : ''
                      const printable = (c: string) => c && c.charCodeAt(0) >= 32 && c.charCodeAt(0) < 127 ? c : '.'
                      return (
                        <tr key={i} className="border-b border-burp-border/30 hover:bg-burp-selected/50">
                          <td className="px-3 py-1 text-burp-accent">0x{d.offset.toString(16).padStart(4, '0')}</td>
                          <td className={clsx('px-3 py-1', d.byte1 ? 'text-burp-status-5xx' : 'text-burp-text-muted')}>{d.byte1 ?? '—'}</td>
                          <td className={clsx('px-3 py-1', d.byte2 ? 'text-burp-status-2xx' : 'text-burp-text-muted')}>{d.byte2 ?? '—'}</td>
                          <td className="px-3 py-1 text-burp-text-muted">{printable(charA)}</td>
                          <td className="px-3 py-1 text-burp-text-muted">{printable(charB)}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )
          ) : chunks.length === 0 ? (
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

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getTextAreaContextItems(contextMenu.pane)}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
