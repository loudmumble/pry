// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { writeClipboard, readClipboard } from './clipboard'
import {
  registerMonacoEditor,
  updateMonacoReadOnly,
  captureActiveContextTarget,
  getActiveSelection,
  replaceActiveSelection,
  copyActiveSelection,
  cutActiveSelection,
  pasteIntoActiveTarget,
  selectAllInActiveTarget,
  _resetEditorBridgeForTest,
} from './editorBridge'

describe('clipboard utility', () => {
  const origRuntime = (window as unknown as Record<string, unknown>).runtime
  const origClipboard = navigator.clipboard

  beforeEach(() => {
    delete (window as unknown as Record<string, unknown>).runtime
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    })
  })

  afterEach(() => {
    if (origRuntime === undefined) delete (window as unknown as Record<string, unknown>).runtime
    else (window as unknown as Record<string, unknown>).runtime = origRuntime
    Object.defineProperty(navigator, 'clipboard', {
      value: origClipboard,
      configurable: true,
    })
  })

  it('prefers Wails runtime ClipboardSetText and ClipboardGetText', async () => {
    let osClip = ''
    ;(window as unknown as Record<string, unknown>).runtime = {
      ClipboardSetText: vi.fn(async (t: string) => { osClip = t; return true }),
      ClipboardGetText: vi.fn(async () => osClip),
    }

    const ok = await writeClipboard('secret-token')
    expect(ok).toBe(true)
    expect(await readClipboard()).toBe('secret-token')
  })

  it('falls back to navigator.clipboard when Wails runtime is absent', async () => {
    const writeText = vi.fn(async () => {})
    const readText = vi.fn(async () => 'from-browser')
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText, readText },
      configurable: true,
    })

    expect(await writeClipboard('hello')).toBe(true)
    expect(writeText).toHaveBeenCalledWith('hello')
    expect(await readClipboard()).toBe('from-browser')
  })
})

describe('editorBridge', () => {
  let osClip = ''

  beforeEach(() => {
    _resetEditorBridgeForTest()
    osClip = ''
    ;(window as unknown as Record<string, unknown>).runtime = {
      ClipboardSetText: vi.fn(async (t: string) => { osClip = t; return true }),
      ClipboardGetText: vi.fn(async () => osClip),
    }
  })

  afterEach(() => {
    _resetEditorBridgeForTest()
    delete (window as unknown as Record<string, unknown>).runtime
    document.body.innerHTML = ''
  })

  it('handles Copy, Cut, Paste, Replace, and Select All on a textarea', async () => {
    const ta = document.createElement('textarea')
    ta.value = 'GET /api/users HTTP/1.1'
    document.body.appendChild(ta)
    ta.focus()
    ta.setSelectionRange(4, 14) // "/api/users"
    captureActiveContextTarget(ta)

    expect(getActiveSelection()).toBe('/api/users')

    expect(await copyActiveSelection()).toBe(true)
    expect(osClip).toBe('/api/users')

    expect(replaceActiveSelection('/api/v2/users')).toBe(true)
    expect(ta.value).toBe('GET /api/v2/users HTTP/1.1')

    ta.setSelectionRange(4, 17) // "/api/v2/users"
    captureActiveContextTarget(ta)
    expect(await cutActiveSelection()).toBe(true)
    expect(osClip).toBe('/api/v2/users')
    expect(ta.value).toBe('GET  HTTP/1.1')

    osClip = '/admin'
    captureActiveContextTarget(ta)
    expect(await pasteIntoActiveTarget()).toBe(true)
    expect(ta.value).toBe('GET /admin HTTP/1.1')

    expect(selectAllInActiveTarget()).toBe(true)
    expect(ta.selectionStart).toBe(0)
    expect(ta.selectionEnd).toBe(ta.value.length)
  })

  it('handles Monaco editor selection, cut, paste, and readOnly guard', async () => {
    const domNode = document.createElement('div')
    document.body.appendChild(domNode)
    let text = 'Authorization: Bearer tok123'
    const mkSel = (startColumn: number, endColumn: number) => ({
      startLineNumber: 1,
      startColumn,
      endLineNumber: 1,
      endColumn,
      isEmpty: () => startColumn === endColumn,
    })
    let selection = mkSel(23, 29)
    const model = {
      getValueInRange: vi.fn((r: typeof selection) => text.slice(r.startColumn - 1, r.endColumn - 1)),
      getFullModelRange: vi.fn(() => mkSel(1, text.length + 1)),
    }
    const mockEditor = {
      getDomNode: () => domNode,
      getModel: () => model,
      getSelection: () => selection,
      setSelection: vi.fn((r: typeof selection) => { selection = r }),
      executeEdits: vi.fn((_src: string, edits: Array<{ range: typeof selection; text: string }>) => {
        const e = edits[0]
        text = text.slice(0, e.range.startColumn - 1) + e.text + text.slice(e.range.endColumn - 1)
        return true
      }),
      onDidFocusEditorText: vi.fn(() => ({ dispose: () => {} })),
      focus: vi.fn(),
    }

    const unregister = registerMonacoEditor(mockEditor as never, false)
    captureActiveContextTarget(domNode)

    expect(getActiveSelection()).toBe('tok123')
    expect(await cutActiveSelection()).toBe(true)
    expect(osClip).toBe('tok123')
    expect(text).toBe('Authorization: Bearer ')

    // Switching to readOnly blocks edits
    updateMonacoReadOnly(mockEditor as never, true)
    selection = mkSel(1, 14)
    expect(replaceActiveSelection('Blocked')).toBe(false)
    expect(await pasteIntoActiveTarget()).toBe(false)

    unregister()
  })
})
