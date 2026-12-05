import { useEffect, useRef, useState } from 'react'
import { usePromptStore } from '../../store/promptStore'

export function PromptModal() {
  const current = usePromptStore((s) => s.current)
  const submit = usePromptStore((s) => s.submit)
  const confirm = usePromptStore((s) => s.confirm)
  const cancel = usePromptStore((s) => s.cancel)
  const [value, setValue] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)
  const confirmBtnRef = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!current) return
    if (current.kind === 'prompt') {
      setValue(current.defaultValue ?? '')
      const id = requestAnimationFrame(() => {
        inputRef.current?.focus()
        inputRef.current?.select()
      })
      return () => cancelAnimationFrame(id)
    } else {
      const id = requestAnimationFrame(() => {
        confirmBtnRef.current?.focus()
      })
      return () => cancelAnimationFrame(id)
    }
  }, [current])

  if (!current) return null

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (current.kind === 'prompt') submit(value)
    else confirm()
  }

  return (
    <div
      className="fixed inset-0 z-[10000] flex items-center justify-center bg-black/60 backdrop-blur-[1px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) cancel()
      }}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.preventDefault()
          cancel()
        }
      }}
    >
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-md mx-4 bg-burp-panel border border-burp-border rounded-lg shadow-2xl overflow-hidden"
        role="dialog"
        aria-modal="true"
        aria-labelledby="pry-prompt-title"
      >
        <div className="px-4 py-2.5 bg-burp-sidebar border-b border-burp-border">
          <h3 id="pry-prompt-title" className="text-xs font-semibold text-burp-text-bright">
            {current.title}
          </h3>
        </div>
        <div className="p-4 space-y-3">
          <p className="text-xs text-burp-text-muted whitespace-pre-wrap">{current.message}</p>
          {current.kind === 'prompt' && (
            <input
              ref={inputRef}
              type="text"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={current.placeholder}
              className="burp-input w-full text-xs font-mono"
            />
          )}
        </div>
        <div className="px-4 py-2.5 bg-burp-sidebar border-t border-burp-border flex justify-end gap-2">
          <button
            type="button"
            onClick={cancel}
            className="burp-btn text-xs py-1 px-3"
          >
            {current.kind === 'confirm' ? (current.cancelLabel || 'Cancel') : 'Cancel'}
          </button>
          <button
            ref={confirmBtnRef}
            type="submit"
            className={
              current.kind === 'confirm' && current.danger
                ? 'px-3 py-1 rounded text-xs font-medium bg-red-600 hover:bg-red-500 text-white transition-colors'
                : 'burp-btn-accent text-xs py-1 px-3'
            }
          >
            {current.confirmLabel || (current.kind === 'confirm' ? 'Confirm' : 'OK')}
          </button>
        </div>
      </form>
    </div>
  )
}
