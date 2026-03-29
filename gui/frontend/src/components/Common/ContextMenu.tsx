import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import { ChevronRight } from 'lucide-react'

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

function SubMenu({ item, parentRight, parentTop }: { item: ContextMenuItem; parentRight: number; parentTop: number }) {
  const ref = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState({ left: parentRight, top: parentTop })

  useLayoutEffect(() => {
    if (!ref.current) return
    const rect = ref.current.getBoundingClientRect()
    let left = parentRight
    let top = parentTop

    if (left + rect.width > window.innerWidth) {
      left = parentRight - rect.width - 180
    }
    if (top + rect.height > window.innerHeight) {
      top = window.innerHeight - rect.height - 8
    }
    // Prevent clipping at top of viewport
    if (top < 0) top = 0
    setPos({ left, top })
  }, [parentRight, parentTop])

  if (!item.children || item.children.length === 0) return null

  return (
    <div
      ref={ref}
      className="fixed z-[101] bg-burp-sidebar border border-burp-border rounded shadow-xl py-1 min-w-[160px]"
      style={{ left: pos.left, top: pos.top }}
    >
      {item.children.map((child, i) => (
        <React.Fragment key={i}>
          {child.divider && <div className="border-t border-burp-border my-1" />}
          <button
            className={clsx(
              'w-full text-left px-3 py-1.5 text-xs flex items-center gap-2 transition-colors',
              child.disabled
                ? 'text-burp-text-muted cursor-not-allowed'
                : 'text-burp-text hover:bg-burp-selected hover:text-burp-text-bright cursor-pointer'
            )}
            onClick={() => {
              if (!child.disabled) child.action()
            }}
            disabled={child.disabled}
          >
            {child.icon && <span className="opacity-70">{child.icon}</span>}
            {child.label}
          </button>
        </React.Fragment>
      ))}
    </div>
  )
}

export function ContextMenu({ x, y, items, onClose }: Props) {
  const menuRef = useRef<HTMLDivElement>(null)
  const [hoveredSubmenu, setHoveredSubmenu] = useState<number | null>(null)
  const itemRectsRef = useRef<Map<number, DOMRect>>(new Map())
  const buttonRefsMap = useRef<Map<number, HTMLButtonElement>>(new Map())

  useEffect(() => {
    const handleClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose()
      }
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('mousedown', handleClick)
    document.addEventListener('keydown', handleKey)
    return () => {
      document.removeEventListener('mousedown', handleClick)
      document.removeEventListener('keydown', handleKey)
    }
  }, [onClose])

  useLayoutEffect(() => {
    buttonRefsMap.current.forEach((el, index) => {
      itemRectsRef.current.set(index, el.getBoundingClientRect())
    })
  })

  const adjustedX = Math.min(x, window.innerWidth - 220)
  // Allow menu to extend upward if needed — clamp so top edge is at least 0
  const estimatedHeight = items.length * 32 + 16
  const adjustedY = Math.max(0, Math.min(y, window.innerHeight - estimatedHeight))

  const setButtonRef = useCallback((el: HTMLButtonElement | null, index: number) => {
    if (el) {
      buttonRefsMap.current.set(index, el)
    } else {
      buttonRefsMap.current.delete(index)
    }
  }, [])

  return (
    <div
      ref={menuRef}
      className="fixed z-[100] bg-burp-sidebar border border-burp-border rounded shadow-xl py-1 min-w-[180px]"
      style={{ left: adjustedX, top: adjustedY }}
    >
      {items.map((item, i) => (
        <React.Fragment key={i}>
          {item.divider && <div className="border-t border-burp-border my-1" />}
          <button
            ref={item.children ? (el) => setButtonRef(el, i) : undefined}
            className={clsx(
              'w-full text-left px-3 py-1.5 text-xs flex items-center gap-2 transition-colors',
              item.disabled
                ? 'text-burp-text-muted cursor-not-allowed'
                : 'text-burp-text hover:bg-burp-selected hover:text-burp-text-bright cursor-pointer'
            )}
            onClick={() => {
              if (!item.disabled && !item.children) {
                item.action()
                onClose()
              }
            }}
            onMouseEnter={() => { if (item.children) setHoveredSubmenu(i) }}
            onMouseLeave={() => { if (item.children) setHoveredSubmenu(null) }}
            disabled={item.disabled}
          >
            {item.icon && <span className="opacity-70">{item.icon}</span>}
            <span className="flex-1">{item.label}</span>
            {item.children && <ChevronRight size={10} className="opacity-50" />}
          </button>
          {item.children && hoveredSubmenu === i && itemRectsRef.current.get(i) && (
            <div
              onMouseEnter={() => setHoveredSubmenu(i)}
              onMouseLeave={() => setHoveredSubmenu(null)}
            >
              <SubMenu
                item={item}
                parentRight={itemRectsRef.current.get(i)!.right}
                parentTop={itemRectsRef.current.get(i)!.top}
              />
            </div>
          )}
        </React.Fragment>
      ))}
    </div>
  )
}
