import React, { useEffect } from 'react'
import { X } from 'lucide-react'
import clsx from 'clsx'

interface Props {
  isOpen: boolean
  onClose: () => void
  title: string
  children: React.ReactNode
  width?: string
}

export function Modal({ isOpen, onClose, title, children, width = 'max-w-2xl' }: Props) {
  useEffect(() => {
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    if (isOpen) {
      document.addEventListener('keydown', handleKey)
    }
    return () => document.removeEventListener('keydown', handleKey)
  }, [isOpen, onClose])

  if (!isOpen) return null

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-black/70 backdrop-blur-sm"
        onClick={onClose}
      />
      {/* Dialog */}
      <div
        className={clsx(
          'relative z-10 w-full mx-4 bg-burp-panel border border-burp-border rounded-lg shadow-2xl',
          width
        )}
      >
        {/* Header */}
        <div className="flex items-center justify-between px-4 py-3 border-b border-burp-border">
          <h2 className="text-sm font-semibold text-burp-text-bright">{title}</h2>
          <button
            onClick={onClose}
            className="p-1 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text transition-colors"
          >
            <X size={14} />
          </button>
        </div>
        {/* Content */}
        <div className="p-4">{children}</div>
      </div>
    </div>
  )
}
