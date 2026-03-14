import React, { useEffect, useRef, useState } from 'react'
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

  useEffect(() => {
    if (!ref.current) return
    const rect = ref.current.getBoundingClientRect()
    let left = parentRight
    let top = parentTop

    // Flip left if it would overflow the viewport
    if (left + rect.width > window.innerWidth) {
      left = parentRight - rect.width - 180
    }
    // Clamp top
    if (top + rect.height > window.innerHeight) {
      top = window.innerHeight - rect.height - 8
    }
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
  const ref = useRef<HTMLDivElement>(null)
  const [hoveredSubmenu, setHoveredSubmenu] = useState<number | null>(null)
  const [itemRects, setItemRects] = useState<Map<number, DOMRect>>(new Map())

  useEffect(() => {
    const handleClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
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

  // Adjust position to stay in viewport
  const adjustedX = Math.min(x, window.innerWidth - 220)
  const adjustedY = Math.min(y, window.innerHeight - items.length * 32 - 16)

  const handleItemRef = (el: HTMLButtonElement | null, index: number) => {
    if (el) {
      const rect = el.getBoundingClientRect()
      setItemRects((prev) => {
        const next = new Map(prev)
        next.set(index, rect)
        return next
      })
    }
  }

  return (
    <div
      ref={ref}
      className="fixed z-[100] bg-burp-sidebar border border-burp-border rounded shadow-xl py-1 min-w-[180px]"
      style={{ left: adjustedX, top: adjustedY }}
    >
      {items.map((item, i) => (
        <React.Fragment key={i}>
          {item.divider && <div className="border-t border-burp-border my-1" />}
          <button
            ref={(el) => { if (item.children) handleItemRef(el, i) }}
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
          {item.children && hoveredSubmenu === i && itemRects.get(i) && (
            <div
              onMouseEnter={() => setHoveredSubmenu(i)}
              onMouseLeave={() => setHoveredSubmenu(null)}
            >
              <SubMenu
                item={item}
                parentRight={itemRects.get(i)!.right}
                parentTop={itemRects.get(i)!.top}
              />
            </div>
          )}
        </React.Fragment>
      ))}
    </div>
  )
}
