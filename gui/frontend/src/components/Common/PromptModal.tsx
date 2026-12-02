import { useEffect, useRef, useState } from 'react'
import { usePromptStore } from '../../store/promptStore'

export function PromptModal() {
  const current = usePromptStore((s) => s.current)
  const submit = usePromptStore((s) => s.submit)
  const cancel = usePromptStore((s) => s.cancel)
  const [value, setValue] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (!current) return
    setValue(current.defaultValue ?? '')
    // Focus and select on next frame so the dialog is mounted
    const id = requestAnimationFrame(() => {
      inputRef.current?.focus()
      inputRef.current?.select()
    })
    return () => cancelAnimationFrame(id)
  }, [current])

  if (!current) return null

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    submit(value)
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
          <p className="text-xs text-burp-text-muted">{current.message}</p>
          <input
            ref={inputRef}
            type="text"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            placeholder={current.placeholder}
            className="burp-input w-full text-xs font-mono"
          />
        </div>
        <div className="px-4 py-2.5 bg-burp-sidebar border-t border-burp-border flex justify-end gap-2">
          <button
            type="button"
            onClick={cancel}
            className="burp-btn text-xs py-1 px-3"
          >
            Cancel
          </button>
          <button
            type="submit"
            className="burp-btn-accent text-xs py-1 px-3"
          >
            {current.confirmLabel || 'OK'}
          </button>
        </div>
      </form>
    </div>
  )
}
