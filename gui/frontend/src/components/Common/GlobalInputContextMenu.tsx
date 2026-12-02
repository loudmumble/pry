import { useEffect, useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { ContextMenu, type ContextMenuItem } from './ContextMenu'
import { clipboardSection, convertSelectionSubmenu, sep } from '../../utils/contextMenuItems'
import { captureActiveContextTarget, getActiveSelection } from '../../utils/editorBridge'
import { useDecoderStore } from '../../store/decoderStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useToastStore } from '../../store/toastStore'

const TEXT_INPUT_TYPES = new Set([
  '',
  'text',
  'search',
  'url',
  'email',
  'tel',
  'password',
  'number',
])

function isEditableTextTarget(el: EventTarget | null): HTMLElement | null {
  if (!(el instanceof HTMLElement)) return null
  if (el instanceof HTMLTextAreaElement) return el
  if (el instanceof HTMLInputElement && TEXT_INPUT_TYPES.has((el.type || '').toLowerCase())) {
    return el
  }
  if (el.isContentEditable) return el
  return null
}

/**
 * Fallback context menu for any <textarea>, text <input>, or contentEditable
 * element across the app that does not already define a custom onContextMenu
 * handler (e.g. TurboIntruder, Bambdas, BChecks, Sequencer, Authz, WebSocket,
 * Scope, Settings, AI). Never overrides custom menus because it checks
 * `e.defaultPrevented`.
 */
export function GlobalInputContextMenu() {
  const [menu, setMenu] = useState<{ x: number; y: number; value: string } | null>(null)

  useEffect(() => {
    const onContextMenu = (e: MouseEvent) => {
      if (e.defaultPrevented) return
      const target = isEditableTextTarget(e.target)
      if (!target) return
      e.preventDefault()
      captureActiveContextTarget(target)
      const value =
        target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement
          ? target.value
          : target.textContent ?? ''
      setMenu({ x: e.clientX, y: e.clientY, value })
    }
    window.addEventListener('contextmenu', onContextMenu)
    return () => window.removeEventListener('contextmenu', onContextMenu)
  }, [])

  if (!menu) return null

  const items: ContextMenuItem[] = [
    ...clipboardSection(),
    sep(),
    convertSelectionSubmenu(),
    sep(),
    {
      label: 'Send to Decoder',
      icon: <RefreshCw size={12} />,
      action: () => {
        const sel = getActiveSelection()
        const payload = sel || menu.value
        if (!payload) return
        useDecoderStore.getState().setText(payload)
        useNavigationStore.getState().highlightTool('decoder')
        useToastStore.getState().addToast(
          sel ? 'Selection sent to Decoder' : 'Text sent to Decoder',
          'success',
        )
      },
      disabled: !menu.value && !getActiveSelection(),
    },
  ]

  return (
    <ContextMenu
      x={menu.x}
      y={menu.y}
      items={items}
      onClose={() => setMenu(null)}
    />
  )
}
