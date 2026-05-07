import { useState, useEffect, useRef } from 'react'
import clsx from 'clsx'
import { ChevronDown } from 'lucide-react'
import { AiConfig } from '../../store/aiStore'

export const PROVIDERS = ['ollama', 'anthropic', 'openai', 'google', 'llama.cpp', 'custom'] as const

interface ProviderDropdownProps {
  value: string
  onChange: (v: string) => void
  config: AiConfig | null
}

export function ProviderDropdown({ value, onChange, config }: ProviderDropdownProps) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const configKeys = config?.providers ? Object.keys(config.providers) : []
  const providers = configKeys.length > 0
    ? [...new Set([...configKeys, ...PROVIDERS])]
    : [...PROVIDERS]

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="burp-input flex items-center gap-1 text-xs px-2 py-1 min-w-[90px]"
      >
        <span className="truncate">{value}</span>
        <ChevronDown size={12} />
      </button>
      {open && (
        <div className="absolute top-full left-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg min-w-[120px]">
          {providers.map((p) => (
            <button
              key={p}
              onClick={() => {
                onChange(p)
                setOpen(false)
              }}
              className={clsx(
                'block w-full text-left px-3 py-1.5 text-xs hover:bg-burp-selected transition-colors',
                p === value ? 'text-burp-accent' : 'text-burp-text'
              )}
            >
              {p}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

interface ModelDropdownProps {
  value: string
  models: string[]
  onChange: (v: string) => void
}

export function ModelDropdown({ value, models, onChange }: ModelDropdownProps) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="burp-input flex items-center gap-1 text-xs px-2 py-1 min-w-[120px]"
      >
        <span className="truncate">{value || 'Select model'}</span>
        <ChevronDown size={12} />
      </button>
      {open && models.length > 0 && (
        <div className="absolute top-full left-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg max-h-48 overflow-y-auto min-w-[160px]">
          {models.map((m) => (
            <button
              key={m}
              onClick={() => {
                onChange(m)
                setOpen(false)
              }}
              className={clsx(
                'block w-full text-left px-3 py-1.5 text-xs hover:bg-burp-selected transition-colors',
                m === value ? 'text-burp-accent' : 'text-burp-text'
              )}
            >
              {m}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}
