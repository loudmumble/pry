import { useState, useCallback } from 'react'
import { Plus, Zap, Hash, Copy, Trash2 } from 'lucide-react'
import { Encode, Decode, SmartDecode, Hash as HashFn } from '../../../wailsjs/go/main/App'
import { main } from '../../../wailsjs/go/models'
import { useToastStore } from '../../store/toastStore'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { writeClipboard } from '../../utils/copyAs'
import { clipboardSection, sep } from '../../utils/contextMenuItems'
import { useDecoderStore, type DecoderOpType as OpType, type DecoderRow } from '../../store/decoderStore'

const decodeSchemes = [
  'base64', 'base64url', 'url', 'url_all', 'html', 'html_decimal', 'html_hex',
  'hex', 'ascii_hex', 'unicode', 'octal', 'binary', 'gzip', 'deflate'
]

const encodeSchemes = [
  'base64', 'base64url', 'url', 'url_all', 'html', 'html_decimal', 'html_hex',
  'hex', 'ascii_hex', 'unicode', 'octal', 'binary'
]

const hashAlgos = ['md5', 'sha1', 'sha256', 'sha384', 'sha512']

export function DecoderTool() {
  const rows = useDecoderStore((s) => s.rows)
  const setRows = useDecoderStore((s) => s.setRows)
  const updateRow = useDecoderStore((s) => s.updateRow)
  const addRow = useDecoderStore((s) => s.addRow)
  const removeRow = useDecoderStore((s) => s.removeRow)
  const smartInput = useDecoderStore((s) => s.smartInput)
  const setSmartInput = useDecoderStore((s) => s.setSmartInput)
  const hashInput = useDecoderStore((s) => s.hashInput)
  const setHashInput = useDecoderStore((s) => s.setHashInput)

  const [smartResult, setSmartResult] = useState<main.SmartDecodeResult | null>(null)
  const [hashResults, setHashResults] = useState<Record<string, string>>({})
  const [smartLoading, setSmartLoading] = useState(false)
  const [hashLoading, setHashLoading] = useState(false)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; target: 'smart' | 'hash' | { rowId: string; field: 'input' | 'output' } } | null>(null)

  const getDecoderContextItems = useCallback((): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    if (!contextMenu) return []
    const target = contextMenu.target

    let text = ''
    let clearFn: (() => void) | null = null
    let isEditable = true

    if (target === 'smart') {
      text = smartInput
      clearFn = () => { setSmartInput(''); setSmartResult(null) }
    } else if (target === 'hash') {
      text = hashInput
      clearFn = () => { setHashInput(''); setHashResults({}) }
    } else {
      const row = rows.find((r) => r.id === target.rowId)
      if (row) {
        text = target.field === 'input' ? row.input : row.output
        if (target.field === 'input') {
          clearFn = () => updateRow(target.rowId, { input: '' })
        } else {
          isEditable = false
        }
      }
    }

    const items: ContextMenuItem[] = isEditable
      ? [
          ...clipboardSection(),
          sep(),
          {
            label: 'Copy All Text',
            icon: <Copy size={12} />,
            action: () => { writeClipboard(text); toast('Copied', 'success') },
            disabled: !text,
          },
        ]
      : [
          {
            label: 'Copy Output',
            icon: <Copy size={12} />,
            action: () => { writeClipboard(text); toast('Copied', 'success') },
            disabled: !text,
          },
        ]

    if (clearFn) {
      const clear = clearFn
      items.push({
        label: 'Clear',
        icon: <Trash2 size={12} />,
        action: () => { clear(); toast('Cleared', 'info') },
        disabled: !text,
      })
    }

    return items
  }, [contextMenu, smartInput, hashInput, rows, updateRow, setSmartInput, setHashInput])

  const processRow = async (row: DecoderRow) => {
    updateRow(row.id, { loading: true, error: null, output: '' })
    try {
      let result: string
      if (row.op === 'hash') {
        result = await HashFn(row.input, row.scheme)
      } else if (row.op === 'decode') {
        result = await Decode(row.input, row.scheme)
      } else {
        result = await Encode(row.input, row.scheme)
      }
      updateRow(row.id, { output: result, loading: false })

      // Chain: next row takes this output as input
      const currentRows = useDecoderStore.getState().rows
      const idx = currentRows.findIndex((r) => r.id === row.id)
      if (idx >= 0 && idx < currentRows.length - 1) {
        setRows((prev) =>
          prev.map((r, i) => (i === idx + 1 ? { ...r, input: result } : r))
        )
      }
    } catch (e) {
      updateRow(row.id, { error: String(e), loading: false })
    }
  }

  const handleSmartDecode = async () => {
    if (!smartInput.trim()) return
    setSmartLoading(true)
    try {
      const result = await SmartDecode(smartInput)
      setSmartResult(result)
    } catch (e) {
      console.warn('Smart decode failed:', e)
      setSmartResult(null)
    } finally {
      setSmartLoading(false)
    }
  }

  const handleHashAll = async () => {
    if (!hashInput.trim()) return
    setHashLoading(true)
    const results: Record<string, string> = {}
    for (const algo of hashAlgos) {
      try {
        results[algo] = await HashFn(hashInput, algo)
      } catch (e) {
        console.warn(`Hash ${algo} failed:`, e)
        results[algo] = 'Error'
      }
    }
    setHashResults(results)
    setHashLoading(false)
  }

  const getSchemes = (op: OpType) => {
    if (op === 'hash') return hashAlgos
    if (op === 'encode') return encodeSchemes
    return decodeSchemes
  }

  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      {/* Smart Decode */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        <div className="section-header flex items-center gap-2">
          <Zap size={13} className="text-burp-accent" />
          Smart Decode
        </div>
        <div className="p-3 space-y-2">
          <div className="flex gap-2">
            <textarea
              value={smartInput}
              onChange={(e) => setSmartInput(e.target.value)}
              onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, target: 'smart' }) }}
              className="burp-input flex-1 h-16 text-xs font-mono resize-none"
              placeholder="Paste encoded text here..."
            />
            <button
              onClick={handleSmartDecode}
              disabled={smartLoading}
              className="burp-btn-accent text-xs py-2 px-3 self-stretch flex items-center gap-1"
            >
              {smartLoading ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Zap size={12} />
              )}
              Smart Decode
            </button>
          </div>
          {smartResult && (
            <div className="bg-burp-bg border border-burp-border rounded p-3 text-xs">
              <div className="text-burp-text-muted mb-1">
                Detected: <span className="text-burp-accent font-mono">{smartResult.detected}</span>
              </div>
              <div className="font-mono text-burp-text break-all">{smartResult.decoded}</div>
            </div>
          )}
        </div>
      </section>

      {/* Decoder chain */}
      <section className="space-y-2">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-burp-text-bright">Decoder Chain</h3>
          <span className="text-xs text-burp-text-muted">Each row feeds its output to the next</span>
        </div>

        {rows.map((row, idx) => (
          <div
            key={row.id}
            className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden"
          >
            <div className="flex items-center gap-2 px-3 py-2 bg-burp-sidebar border-b border-burp-border">
              <span className="text-xs text-burp-text-muted font-mono w-5">#{idx + 1}</span>
              <select
                value={row.op}
                onChange={(e) => {
                  const newOp = e.target.value as OpType
                  const schemes = getSchemes(newOp)
                  updateRow(row.id, { op: newOp, scheme: schemes[0] })
                }}
                className="burp-input text-xs py-0.5"
              >
                <option value="decode">Decode</option>
                <option value="encode">Encode</option>
                <option value="hash">Hash</option>
              </select>
              <select
                value={row.scheme}
                onChange={(e) => updateRow(row.id, { scheme: e.target.value })}
                className="burp-input text-xs py-0.5"
              >
                {getSchemes(row.op).map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
              <button
                onClick={() => processRow(row)}
                disabled={row.loading}
                className="burp-btn-accent text-xs py-0.5 px-3"
              >
                {row.loading ? '...' : 'Go'}
              </button>
              {rows.length > 1 && (
                <button
                  onClick={() => removeRow(row.id)}
                  className="ml-auto text-xs text-burp-text-muted hover:text-burp-method-delete"
                >
                  ×
                </button>
              )}
            </div>
            <div className="p-3 space-y-2">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Input</label>
                <textarea
                  value={row.input}
                  onChange={(e) => updateRow(row.id, { input: e.target.value })}
                  onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, target: { rowId: row.id, field: 'input' } }) }}
                  className="burp-input w-full h-16 text-xs font-mono resize-none"
                  placeholder="Input text..."
                />
              </div>
              {(row.output || row.error) && (
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">
                    {row.error ? 'Error' : 'Output'}
                  </label>
                  <div
                    className={`font-mono text-xs p-2 rounded border break-all min-h-[2rem] ${
                      row.error
                        ? 'text-burp-method-delete bg-red-950/20 border-red-900/50'
                        : 'text-burp-status-2xx bg-burp-bg border-burp-border cursor-pointer'
                    }`}
                    onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, target: { rowId: row.id, field: 'output' } }) }}
                  >
                    {row.error || row.output}
                  </div>
                  {row.output && (
                    <button
                      onClick={() => addRow(row.output)}
                      className="mt-1 text-xs text-burp-text-muted hover:text-burp-text"
                    >
                      + Add next step with this output
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        ))}

        <button
          onClick={() => addRow()}
          className="w-full burp-btn flex items-center justify-center gap-2 py-2 text-xs"
        >
          <Plus size={13} />
          Add Step
        </button>
      </section>

      {/* Hash All */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        <div className="section-header flex items-center gap-2">
          <Hash size={13} className="text-burp-accent" />
          Hash All Algorithms
        </div>
        <div className="p-3 space-y-2">
          <div className="flex gap-2">
            <input
              value={hashInput}
              onChange={(e) => setHashInput(e.target.value)}
              onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, target: 'hash' }) }}
              className="burp-input flex-1 text-xs font-mono"
              placeholder="Text to hash..."
              onKeyDown={(e) => e.key === 'Enter' && handleHashAll()}
            />
            <button
              onClick={handleHashAll}
              disabled={hashLoading}
              className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1"
            >
              {hashLoading ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Hash size={12} />
              )}
              Hash All
            </button>
          </div>
          {Object.keys(hashResults).length > 0 && (
            <table className="w-full text-xs border-collapse">
              <thead>
                <tr>
                  <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium w-16 bg-burp-sidebar">Algorithm</th>
                  <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium bg-burp-sidebar">Hash</th>
                </tr>
              </thead>
              <tbody>
                {hashAlgos.map((algo) => (
                  <tr key={algo} className="border-t border-burp-border">
                    <td className="px-2 py-1.5 text-burp-text-muted">{algo.toUpperCase()}</td>
                    <td
                      className="px-2 py-1.5 font-mono text-burp-status-2xx break-all cursor-pointer hover:bg-burp-selected"
                      onClick={() => {
                        writeClipboard(hashResults[algo])
                        useToastStore.getState().addToast(`${algo.toUpperCase()} hash copied`, 'success')
                      }}
                    >
                      {hashResults[algo]}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getDecoderContextItems()}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
