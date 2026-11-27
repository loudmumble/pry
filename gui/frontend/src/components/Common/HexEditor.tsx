import { useEffect, useMemo, useRef, useState } from 'react'
import { bytesToText, deleteByte, hexDigit, insertByte, printable, setByte, setNibble } from '../../utils/hexEdit'

const ROW = 16
const ROW_HEIGHT = 18
const OVERSCAN = 8

interface HexEditorProps {
  bytes: Uint8Array
  /** Called with the edited message when the bytes are valid UTF-8. Omit for a read-only view. */
  onChange?: (text: string) => void
  /** Shown under the grid, e.g. when the view is truncated. */
  note?: string
}

/**
 * Offset / hex / ASCII grid with a byte cursor. Click a byte and type hex
 * digits to overwrite it, or click the text column and type characters.
 * Insert adds a 00 byte at the cursor; Delete and Backspace remove bytes.
 */
export function HexEditor({ bytes, onChange, note }: HexEditorProps) {
  const editable = !!onChange
  // The draft holds edits that cannot be emitted yet (invalid UTF-8) and keeps
  // the cursor stable while the parent echoes an emitted edit back.
  const [draft, setDraft] = useState<Uint8Array>(bytes)
  const emitted = useRef<Uint8Array | null>(null)
  const [invalid, setInvalid] = useState(false)
  const [cursor, setCursor] = useState(0)
  const [highNibble, setHighNibble] = useState(true)
  const [pane, setPane] = useState<'hex' | 'ascii'>('hex')
  const [scrollTop, setScrollTop] = useState(0)
  const [height, setHeight] = useState(300)
  const scroller = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const mine = emitted.current
    const same = mine && mine.length === bytes.length && mine.every((b, i) => b === bytes[i])
    if (!same) {
      setDraft(bytes)
      setInvalid(false)
      setCursor((c) => Math.min(c, Math.max(0, bytes.length - 1)))
      setHighNibble(true)
    }
  }, [bytes])

  useEffect(() => {
    const el = scroller.current
    if (!el) return
    const measure = () => setHeight(el.clientHeight || 300)
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const rows = Math.max(1, Math.ceil(draft.length / ROW))
  const first = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN)
  const last = Math.min(rows, Math.ceil((scrollTop + height) / ROW_HEIGHT) + OVERSCAN)

  const apply = (next: Uint8Array) => {
    setDraft(next)
    const text = bytesToText(next)
    if (text === null) {
      setInvalid(true)
      return
    }
    setInvalid(false)
    emitted.current = next
    onChange?.(text)
  }

  const reveal = (index: number) => {
    const el = scroller.current
    if (!el) return
    const top = Math.floor(index / ROW) * ROW_HEIGHT
    if (top < el.scrollTop) el.scrollTop = top
    else if (top + ROW_HEIGHT > el.scrollTop + el.clientHeight) el.scrollTop = top + ROW_HEIGHT - el.clientHeight
  }

  const move = (index: number) => {
    const clamped = Math.max(0, Math.min(index, Math.max(0, draft.length - 1)))
    setCursor(clamped)
    setHighNibble(true)
    reveal(clamped)
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return
    const nav: Record<string, number> = {
      ArrowLeft: cursor - 1, ArrowRight: cursor + 1, ArrowUp: cursor - ROW, ArrowDown: cursor + ROW,
      PageUp: cursor - ROW * 16, PageDown: cursor + ROW * 16,
      Home: cursor - (cursor % ROW), End: cursor - (cursor % ROW) + ROW - 1,
    }
    if (e.key in nav) {
      e.preventDefault()
      move(nav[e.key])
      return
    }
    if (e.key === 'Tab') {
      e.preventDefault()
      setPane(pane === 'hex' ? 'ascii' : 'hex')
      setHighNibble(true)
      return
    }
    if (!editable) return
    if (e.key === 'Insert') {
      e.preventDefault()
      apply(insertByte(draft, draft.length === 0 ? 0 : cursor, 0))
      setHighNibble(true)
      return
    }
    if (e.key === 'Delete' || e.key === 'Backspace') {
      e.preventDefault()
      if (draft.length === 0) return
      const target = e.key === 'Backspace' && highNibble ? cursor - 1 : cursor
      if (target < 0) return
      const next = deleteByte(draft, target)
      apply(next)
      setCursor(Math.max(0, Math.min(target, next.length - 1)))
      setHighNibble(true)
      return
    }
    if (draft.length === 0) return
    if (pane === 'hex') {
      const digit = hexDigit(e.key)
      if (digit < 0) return
      e.preventDefault()
      apply(setNibble(draft, cursor, highNibble, digit))
      if (highNibble) setHighNibble(false)
      else move(cursor + 1)
    } else if (e.key.length === 1 && e.key.charCodeAt(0) >= 32 && e.key.charCodeAt(0) < 127) {
      e.preventDefault()
      apply(setByte(draft, cursor, e.key.charCodeAt(0)))
      move(cursor + 1)
    }
  }

  const visible = useMemo(() => {
    const out: { row: number; offset: number; cells: number[] }[] = []
    for (let r = first; r < last; r++) {
      const offset = r * ROW
      out.push({ row: r, offset, cells: Array.from(draft.subarray(offset, offset + ROW)) })
    }
    return out
  }, [draft, first, last])

  const select = (index: number, which: 'hex' | 'ascii') => {
    setPane(which)
    setCursor(index)
    setHighNibble(true)
  }

  const cellClass = (index: number, which: 'hex' | 'ascii') => {
    if (index !== cursor) return 'hover:bg-burp-selected'
    return which === pane ? 'bg-burp-accent text-white' : 'bg-burp-selected outline outline-1 outline-burp-accent'
  }

  return (
    <div className="flex flex-col h-full bg-burp-bg text-burp-text">
      <div
        ref={scroller}
        tabIndex={0}
        role="grid"
        aria-label="Hex editor"
        aria-readonly={!editable}
        onKeyDown={onKeyDown}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
        className="flex-1 min-h-0 overflow-auto font-mono text-xs outline-none focus:ring-1 focus:ring-inset focus:ring-burp-accent"
      >
        <div style={{ height: rows * ROW_HEIGHT, position: 'relative' }}>
          {draft.length === 0 && (
            <div className="px-2 text-burp-text-muted" style={{ lineHeight: `${ROW_HEIGHT}px` }}>
              {editable ? 'Empty — press Insert to add a byte.' : 'Empty.'}
            </div>
          )}
          {visible.map(({ row, offset, cells }) => (
            <div
              key={row}
              role="row"
              className="absolute left-0 flex whitespace-pre px-2"
              style={{ top: row * ROW_HEIGHT, height: ROW_HEIGHT, lineHeight: `${ROW_HEIGHT}px` }}
            >
              <span className="text-burp-text-muted select-none">{offset.toString(16).padStart(8, '0')}</span>
              <span className="ml-3 inline-block" style={{ width: `${ROW * 3}ch` }}>
                {cells.map((b, i) => (
                  <span
                    key={i}
                    role="gridcell"
                    onMouseDown={() => select(offset + i, 'hex')}
                    className={`cursor-default ${i === 8 ? 'ml-[1ch]' : ''} ${cellClass(offset + i, 'hex')}`}
                    style={{ marginRight: '1ch' }}
                  >
                    {b.toString(16).padStart(2, '0')}
                  </span>
                ))}
              </span>
              <span className="ml-3 border-l border-burp-border pl-2">
                {cells.map((b, i) => (
                  <span key={i} onMouseDown={() => select(offset + i, 'ascii')} className={`cursor-default ${cellClass(offset + i, 'ascii')}`}>
                    {printable(b)}
                  </span>
                ))}
              </span>
            </div>
          ))}
        </div>
      </div>
      <div className="flex items-center gap-3 px-2 py-0.5 border-t border-burp-border bg-burp-panel text-[10px] text-burp-text-muted">
        <span>
          {draft.length === 0 ? 'no bytes' : `offset 0x${cursor.toString(16)} (${cursor}) of ${draft.length} bytes`}
        </span>
        {editable && <span>type to overwrite · Tab hex/text · Insert adds 00 · Delete removes</span>}
        {invalid && (
          <span className="text-burp-method-delete" role="alert">
            Not valid UTF-8 yet — this edit is not applied to the request until the byte sequence is completed.
          </span>
        )}
        {note && <span className="ml-auto">{note}</span>}
      </div>
    </div>
  )
}
