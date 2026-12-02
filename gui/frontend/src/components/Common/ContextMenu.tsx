import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import { ChevronRight } from 'lucide-react'
import { captureActiveContextTarget } from '../../utils/editorBridge'

export interface ContextMenuItem {
  label: string
  action: () => void
  divider?: boolean
  disabled?: boolean
  icon?: React.ReactNode
  children?: ContextMenuItem[]
}

interface Props {
  x: number
  y: number
  items: ContextMenuItem[]
  onClose: () => void
}

interface PanelProps {
  items: ContextMenuItem[]
  anchorX: number
  anchorY: number
  /** Parent item's left edge when flipping a nested submenu to the left. */
  parentLeft?: number
  depth: number
  onClose: () => void
  onHoverPanel?: () => void
  onLeavePanel?: () => void
}

const SUBMENU_CLOSE_DELAY_MS = 150

function MenuPanel({
  items,
  anchorX,
  anchorY,
  parentLeft,
  depth,
  onClose,
  onHoverPanel,
  onLeavePanel,
}: PanelProps) {
  const panelRef = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState({ left: anchorX, top: anchorY })
  const [openSubIndex, setOpenSubIndex] = useState<number | null>(null)
  const [openSubRect, setOpenSubRect] = useState<DOMRect | null>(null)
  const closeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  const clearCloseTimer = useCallback(() => {
    if (closeTimerRef.current !== null) {
      clearTimeout(closeTimerRef.current)
      closeTimerRef.current = null
    }
  }, [])

  const scheduleCloseSubmenu = useCallback(() => {
    clearCloseTimer()
    closeTimerRef.current = setTimeout(() => {
      setOpenSubIndex(null)
      setOpenSubRect(null)
    }, SUBMENU_CLOSE_DELAY_MS)
  }, [clearCloseTimer])

  useEffect(() => () => clearCloseTimer(), [clearCloseTimer])

  useLayoutEffect(() => {
    if (!panelRef.current) return
    const rect = panelRef.current.getBoundingClientRect()
    let left = anchorX
    let top = anchorY

    if (left + rect.width > window.innerWidth - 4) {
      if (parentLeft !== undefined) {
        left = Math.max(4, parentLeft - rect.width)
      } else {
        left = Math.max(4, window.innerWidth - rect.width - 8)
      }
    }
    if (top + rect.height > window.innerHeight - 4) {
      top = Math.max(4, window.innerHeight - rect.height - 8)
    }
    if (left < 4) left = 4
    if (top < 4) top = 4
    setPos({ left, top })
  }, [anchorX, anchorY, parentLeft, items.length])

  const openSubmenu = (index: number, el: HTMLButtonElement | null) => {
    clearCloseTimer()
    setOpenSubIndex(index)
    if (el) {
      setOpenSubRect(el.getBoundingClientRect())
    }
  }

  return (
    <div
      ref={panelRef}
      role="menu"
      className="fixed bg-burp-sidebar border border-burp-border rounded shadow-xl py-1 min-w-[180px] max-h-[85vh] overflow-y-auto"
      style={{ left: pos.left, top: pos.top, zIndex: 100 + depth }}
      // Prevent menu clicks from stealing focus away from Monaco or inputs.
      onMouseDown={(e) => e.preventDefault()}
      onMouseEnter={() => {
        clearCloseTimer()
        onHoverPanel?.()
      }}
      onMouseLeave={() => {
        scheduleCloseSubmenu()
        onLeavePanel?.()
      }}
    >
      {items.map((item, i) => {
        const isPureDivider = Boolean(item.divider) && !item.label
        if (isPureDivider) {
          return <div key={i} role="separator" className="border-t border-burp-border my-1" />
        }
        const hasChildren = Boolean(item.children && item.children.length > 0)
        return (
          <React.Fragment key={i}>
            {item.divider && <div role="separator" className="border-t border-burp-border my-1" />}
            <button
              type="button"
              role="menuitem"
              className={clsx(
                'w-full text-left px-3 py-1.5 text-xs flex items-center gap-2 transition-colors',
                item.disabled
                  ? 'text-burp-text-muted cursor-not-allowed'
                  : 'text-burp-text hover:bg-burp-selected hover:text-burp-text-bright cursor-pointer',
                hasChildren && openSubIndex === i && 'bg-burp-selected text-burp-text-bright'
              )}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => {
                if (item.disabled) return
                if (hasChildren) return
                item.action()
                onClose()
              }}
              onMouseEnter={(e) => {
                if (hasChildren) {
                  openSubmenu(i, e.currentTarget)
                } else {
                  scheduleCloseSubmenu()
                }
              }}
              disabled={item.disabled}
            >
              {item.icon && <span className="opacity-70 shrink-0">{item.icon}</span>}
              <span className="flex-1 truncate">{item.label}</span>
              {hasChildren && <ChevronRight size={10} className="opacity-50 shrink-0" />}
            </button>
            {hasChildren && openSubIndex === i && openSubRect && (
              <MenuPanel
                items={item.children!}
                anchorX={openSubRect.right - 2}
                anchorY={openSubRect.top}
                parentLeft={openSubRect.left}
                depth={depth + 1}
                onClose={onClose}
                onHoverPanel={clearCloseTimer}
                onLeavePanel={scheduleCloseSubmenu}
              />
            )}
          </React.Fragment>
        )
      })}
    </div>
  )
}

export function ContextMenu({ x, y, items, onClose }: Props) {
  const rootRef = useRef<HTMLDivElement>(null)

  // Capture whichever Monaco editor, input, textarea, or DOM selection is
  // active when the menu opens so Cut/Copy/Paste/Select All work reliably.
  useLayoutEffect(() => {
    captureActiveContextTarget()
  }, [])

  useEffect(() => {
    const handleMouseDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        onClose()
      }
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('mousedown', handleMouseDown)
    document.addEventListener('keydown', handleKey)
    return () => {
      document.removeEventListener('mousedown', handleMouseDown)
      document.removeEventListener('keydown', handleKey)
    }
  }, [onClose])

  return (
    <div ref={rootRef}>
      <MenuPanel
        items={items}
        anchorX={x}
        anchorY={y}
        depth={0}
        onClose={onClose}
      />
    </div>
  )
}
