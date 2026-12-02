/**
 * Bridges context menu editing actions (Cut, Copy, Paste, Select All, Convert
 * Selection, Send to Decoder) to whichever Monaco editor, native <input>,
 * <textarea>, or DOM selection was active when the user right-clicked.
 *
 * Monaco renders text in virtual spans rather than native DOM selections, so
 * window.getSelection() is always empty inside Monaco. Registering mounted
 * Monaco instances here lets context menus read and mutate Monaco selections
 * cleanly without losing focus.
 */
import type * as monaco from 'monaco-editor'
import { readClipboard, writeClipboard } from './clipboard'

interface TrackedMonaco {
  editor: monaco.editor.IStandaloneCodeEditor
  readOnly: boolean
}

const monacoEditors = new Set<TrackedMonaco>()

type ActiveTarget =
  | { kind: 'monaco'; entry: TrackedMonaco }
  | { kind: 'input'; el: HTMLInputElement | HTMLTextAreaElement; start: number; end: number }
  | { kind: 'dom'; text: string }
  | null

let activeTarget: ActiveTarget = null
let lastFocusedMonaco: TrackedMonaco | null = null

/** Registers a mounted Monaco editor and returns an unregister cleanup fn. */
export function registerMonacoEditor(
  editor: monaco.editor.IStandaloneCodeEditor,
  readOnly: boolean
): () => void {
  const entry: TrackedMonaco = { editor, readOnly }
  monacoEditors.add(entry)
  const focusDisp = editor.onDidFocusEditorText(() => {
    lastFocusedMonaco = entry
    activeTarget = { kind: 'monaco', entry }
  })
  return () => {
    focusDisp.dispose()
    monacoEditors.delete(entry)
    if (lastFocusedMonaco === entry) lastFocusedMonaco = null
    if (activeTarget?.kind === 'monaco' && activeTarget.entry === entry) {
      activeTarget = null
    }
  }
}

/** Updates readOnly state for an already-registered Monaco editor. */
export function updateMonacoReadOnly(
  editor: monaco.editor.IStandaloneCodeEditor,
  readOnly: boolean
): void {
  for (const entry of monacoEditors) {
    if (entry.editor === editor) {
      entry.readOnly = readOnly
      return
    }
  }
}

function findMonacoForNode(node: Node | null): TrackedMonaco | null {
  if (!node) return null
  for (const entry of monacoEditors) {
    const dom = entry.editor.getDomNode()
    if (dom && (dom === node || dom.contains(node))) {
      return entry
    }
  }
  return null
}

function isTextInput(el: unknown): el is HTMLInputElement | HTMLTextAreaElement {
  if (!el || typeof el !== 'object') return false
  if (el instanceof HTMLTextAreaElement) return true
  if (el instanceof HTMLInputElement) {
    const t = (el.type || 'text').toLowerCase()
    return !['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'image', 'range', 'color'].includes(t)
  }
  return false
}

/**
 * Captures the active editor/input/selection at the moment a context menu
 * opens (before any menu button click can alter focus).
 */
export function captureActiveContextTarget(eventTarget?: EventTarget | null): void {
  const targetNode = eventTarget instanceof Node ? eventTarget : null

  // 1. Right-click directly inside a registered Monaco editor
  const monacoFromEvent = findMonacoForNode(targetNode)
  if (monacoFromEvent) {
    lastFocusedMonaco = monacoFromEvent
    activeTarget = { kind: 'monaco', entry: monacoFromEvent }
    return
  }

  // 2. Right-click directly inside a native <input> or <textarea>
  if (isTextInput(targetNode)) {
    activeTarget = {
      kind: 'input',
      el: targetNode,
      start: targetNode.selectionStart ?? targetNode.value.length,
      end: targetNode.selectionEnd ?? targetNode.value.length,
    }
    return
  }

  // 3. Currently focused Monaco editor
  for (const entry of monacoEditors) {
    if (entry.editor.hasTextFocus()) {
      lastFocusedMonaco = entry
      activeTarget = { kind: 'monaco', entry }
      return
    }
  }

  // 4. Currently focused <input> or <textarea> (not Monaco's internal textarea)
  if (typeof document !== 'undefined' && isTextInput(document.activeElement)) {
    const monacoFromActive = findMonacoForNode(document.activeElement)
    if (monacoFromActive) {
      lastFocusedMonaco = monacoFromActive
      activeTarget = { kind: 'monaco', entry: monacoFromActive }
      return
    }
    const el = document.activeElement
    activeTarget = {
      kind: 'input',
      el,
      start: el.selectionStart ?? el.value.length,
      end: el.selectionEnd ?? el.value.length,
    }
    return
  }

  // 5. General DOM text selection
  const domSel = typeof window !== 'undefined' ? window.getSelection()?.toString() ?? '' : ''
  if (domSel) {
    activeTarget = { kind: 'dom', text: domSel }
    return
  }

  // 6. Fallback to last focused Monaco if still mounted
  if (lastFocusedMonaco && monacoEditors.has(lastFocusedMonaco)) {
    activeTarget = { kind: 'monaco', entry: lastFocusedMonaco }
    return
  }

  activeTarget = null
}

/** Returns the currently highlighted text across Monaco, inputs, or DOM. */
export function getActiveSelection(): string {
  if (activeTarget?.kind === 'monaco') {
    const { editor } = activeTarget.entry
    const model = editor.getModel()
    const sel = editor.getSelection()
    if (model && sel && !sel.isEmpty()) {
      return model.getValueInRange(sel)
    }
  }
  if (activeTarget?.kind === 'input') {
    const { el } = activeTarget
    const start = el.selectionStart ?? activeTarget.start
    const end = el.selectionEnd ?? activeTarget.end
    if (end > start) {
      return el.value.slice(start, end)
    }
  }
  if (activeTarget?.kind === 'dom' && activeTarget.text) {
    return activeTarget.text
  }
  // Check any focused Monaco editor even if captureActiveContextTarget wasn't called
  for (const entry of monacoEditors) {
    if (entry.editor.hasTextFocus()) {
      const model = entry.editor.getModel()
      const sel = entry.editor.getSelection()
      if (model && sel && !sel.isEmpty()) {
        return model.getValueInRange(sel)
      }
    }
  }
  if (typeof document !== 'undefined' && isTextInput(document.activeElement)) {
    const el = document.activeElement
    const s = el.selectionStart ?? 0
    const e = el.selectionEnd ?? 0
    if (e > s) return el.value.slice(s, e)
  }
  return typeof window !== 'undefined' ? window.getSelection()?.toString() ?? '' : ''
}

function setNativeInputValue(
  el: HTMLInputElement | HTMLTextAreaElement,
  nextValue: string,
  caretPos: number
): void {
  const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set
  if (setter) {
    setter.call(el, nextValue)
  } else {
    el.value = nextValue
  }
  el.dispatchEvent(new Event('input', { bubbles: true }))
  try {
    el.focus()
    el.setSelectionRange(caretPos, caretPos)
  } catch {
    // Some input types do not support setSelectionRange
  }
}

/** Replaces the active selection with replacement text (for Cut/Paste/Convert). */
export function replaceActiveSelection(replacement: string): boolean {
  if (activeTarget?.kind === 'monaco') {
    const { editor, readOnly } = activeTarget.entry
    if (readOnly) return false
    const sel = editor.getSelection()
    if (!sel) return false
    editor.focus()
    editor.executeEdits('pry-context-menu', [
      { range: sel, text: replacement, forceMoveMarkers: true },
    ])
    return true
  }

  if (activeTarget?.kind === 'input') {
    const { el } = activeTarget
    if (el.readOnly || el.disabled) return false
    const start = el.selectionStart ?? activeTarget.start
    const end = el.selectionEnd ?? activeTarget.end
    const next = el.value.slice(0, start) + replacement + el.value.slice(end)
    setNativeInputValue(el, next, start + replacement.length)
    activeTarget.start = start + replacement.length
    activeTarget.end = start + replacement.length
    return true
  }

  return false
}

export async function copyActiveSelection(): Promise<boolean> {
  const sel = getActiveSelection()
  if (!sel) return false
  return writeClipboard(sel)
}

export async function cutActiveSelection(): Promise<boolean> {
  const sel = getActiveSelection()
  if (!sel) return false
  const copied = await writeClipboard(sel)
  if (!copied) return false
  replaceActiveSelection('')
  return true
}

export async function pasteIntoActiveTarget(): Promise<boolean> {
  const text = await readClipboard()
  if (!text) return false
  return replaceActiveSelection(text)
}

export function selectAllInActiveTarget(): boolean {
  if (activeTarget?.kind === 'monaco') {
    const { editor } = activeTarget.entry
    const model = editor.getModel()
    if (!model) return false
    editor.focus()
    editor.setSelection(model.getFullModelRange())
    return true
  }

  if (activeTarget?.kind === 'input') {
    const { el } = activeTarget
    el.focus()
    el.select()
    activeTarget.start = 0
    activeTarget.end = el.value.length
    return true
  }

  if (typeof document !== 'undefined') {
    try {
      return document.execCommand('selectAll')
    } catch {
      return false
    }
  }
  return false
}

/** Resets internal state (for unit tests). */
export function _resetEditorBridgeForTest(): void {
  monacoEditors.clear()
  activeTarget = null
  lastFocusedMonaco = null
}
