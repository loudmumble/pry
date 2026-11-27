import { useEffect, useRef } from 'react'

/**
 * Keyboard shortcuts. Every shortcut the app handles is listed in SHORTCUTS so
 * the command palette and the docs show the same keys the handlers use.
 *
 * A combo is written like "Ctrl+Shift+R" or "Ctrl+Enter". Ctrl also matches the
 * Command key on macOS.
 */
export interface ShortcutInfo {
  id: string
  combo: string
  label: string
  /** Where it works. */
  scope: string
}

export const SHORTCUTS: ShortcutInfo[] = [
  { id: 'palette', combo: 'Ctrl+K', label: 'Command palette', scope: 'Everywhere' },
  { id: 'nav-proxy', combo: 'Ctrl+Shift+P', label: 'Go to Proxy', scope: 'Everywhere' },
  { id: 'nav-target', combo: 'Ctrl+Shift+T', label: 'Go to Target', scope: 'Everywhere' },
  { id: 'nav-repeater', combo: 'Ctrl+Shift+R', label: 'Go to Repeater', scope: 'Everywhere' },
  { id: 'nav-intruder', combo: 'Ctrl+Shift+I', label: 'Go to Intruder', scope: 'Everywhere' },
  { id: 'nav-scanner', combo: 'Ctrl+Shift+S', label: 'Go to Scanner', scope: 'Everywhere' },
  { id: 'nav-logger', combo: 'Ctrl+Shift+L', label: 'Go to Logger', scope: 'Everywhere' },
  { id: 'nav-bounty', combo: 'Ctrl+Shift+B', label: 'Go to Bounty', scope: 'Everywhere' },
  { id: 'nav-ai', combo: 'Ctrl+Shift+A', label: 'Go to AI', scope: 'Everywhere' },
  { id: 'repeater-send', combo: 'Ctrl+Enter', label: 'Send request', scope: 'Repeater' },
  { id: 'intercept-forward', combo: 'Ctrl+Shift+F', label: 'Forward intercepted message', scope: 'Proxy → Intercept' },
  { id: 'intercept-drop', combo: 'Ctrl+Shift+D', label: 'Drop intercepted message', scope: 'Proxy → Intercept' },
  { id: 'history-repeater', combo: 'Ctrl+R', label: 'Send selected request to Repeater', scope: 'Proxy → HTTP history' },
  { id: 'history-intruder', combo: 'Ctrl+I', label: 'Send selected request to Intruder', scope: 'Proxy → HTTP history' },
]

export function shortcutCombo(id: string): string {
  return SHORTCUTS.find((s) => s.id === id)?.combo ?? ''
}

interface ParsedCombo {
  ctrl: boolean
  shift: boolean
  alt: boolean
  key: string
}

export function parseCombo(combo: string): ParsedCombo {
  const parts = combo.split('+').map((p) => p.trim().toLowerCase())
  return {
    ctrl: parts.includes('ctrl'),
    shift: parts.includes('shift'),
    alt: parts.includes('alt'),
    key: parts[parts.length - 1],
  }
}

/** The fields of a KeyboardEvent the matcher reads. */
export type KeyLike = Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'shiftKey' | 'altKey'>

export function matchesCombo(e: KeyLike, combo: string): boolean {
  const c = parseCombo(combo)
  if ((e.ctrlKey || e.metaKey) !== c.ctrl) return false
  if (e.shiftKey !== c.shift) return false
  if (e.altKey !== c.alt) return false
  return e.key.toLowerCase() === c.key
}

/**
 * Run `handler` when the shortcut with this id is pressed, for as long as the
 * calling component is mounted. The listener runs in the capture phase so the
 * shortcut wins over the code editor's own binding for the same keys (Ctrl+Enter
 * would otherwise insert a line) and over the webview's (Ctrl+R would reload
 * the app and lose unsaved state). Pass enabled=false to leave the keys alone.
 */
export function useShortcut(id: string, handler: () => void, enabled = true): void {
  const handlerRef = useRef(handler)
  handlerRef.current = handler
  useEffect(() => {
    if (!enabled) return
    const combo = shortcutCombo(id)
    if (!combo) return
    const onKey = (e: KeyboardEvent) => {
      if (!matchesCombo(e, combo)) return
      e.preventDefault()
      e.stopPropagation()
      handlerRef.current()
    }
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [id, enabled])
}
