import { useState, useEffect, useRef } from 'react'
import clsx from 'clsx'
import { ChevronDown, Sparkles } from 'lucide-react'
import { AiConfig } from '../../store/aiStore'
import { AUTO_MODEL, isAutoModel } from '../../utils/aiModels'

/** Provider names offered before any AI settings have been saved. */
export const PROVIDERS = ['ollama', 'anthropic', 'openai', 'google', 'llama.cpp'] as const

interface ProviderDropdownProps {
  value: string
  onChange: (v: string) => void
  config: AiConfig | null
  /** When set, an entry with value "" is offered under this label (e.g. "Active provider"). */
  defaultLabel?: string
  /** More names to offer, e.g. bounty endpoints that are not in AI settings. */
  extra?: string[]
}

function useOutsideClose(open: boolean, close: () => void) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) close()
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [open, close])
  return ref
}

export function ProviderDropdown({ value, onChange, config, defaultLabel, extra = [] }: ProviderDropdownProps) {
  const [open, setOpen] = useState(false)
  const ref = useOutsideClose(open, () => setOpen(false))

  // Only providers that exist in AI settings can be used; the built-in names
  // are offered when nothing has been configured yet.
  const configKeys = config?.providers ? Object.keys(config.providers) : []
  const providers: string[] = configKeys.length > 0 ? configKeys : [...PROVIDERS]
  for (const e of extra) if (!providers.includes(e)) providers.push(e)
  if (value && !providers.includes(value)) providers.push(value)
  const active = config?.active_provider || ''
  const shown = value === '' && defaultLabel ? `${defaultLabel}${active ? ` (${active})` : ''}` : value

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="burp-input flex items-center gap-1 text-xs px-2 py-1 min-w-[90px]"
        title={value && configKeys.length > 0 && !configKeys.includes(value) ? `${value} is not in AI settings` : undefined}
      >
        <span className="truncate">{shown || 'Select provider'}</span>
        <ChevronDown size={12} />
      </button>
      {open && (
        <div className="absolute top-full left-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg min-w-[140px]">
          {defaultLabel && (
            <button
              onClick={() => { onChange(''); setOpen(false) }}
              className={clsx(
                'block w-full text-left px-3 py-1.5 text-xs hover:bg-burp-selected transition-colors',
                value === '' ? 'text-burp-accent' : 'text-burp-text'
              )}
            >
              {defaultLabel}{active ? ` (${active})` : ''}
            </button>
          )}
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
              {p === active && <span className="text-burp-text-muted"> · active</span>}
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
  /** The value stored for automatic selection, e.g. "auto" or "auto:coder". */
  autoValue?: string
  /** The model automatic selection resolves to right now, when known. */
  autoResolved?: string
  /** Shown in the list when the provider could not be reached. */
  error?: string
}

/**
 * Model picker. The first entry is automatic selection (the best model the
 * provider currently offers); below it the provider's live models, best
 * first. Typing filters the list and also allows any name the provider
 * accepts that it does not list.
 */
export function ModelDropdown({ value, models, onChange, autoValue = AUTO_MODEL, autoResolved, error }: ModelDropdownProps) {
  const [open, setOpen] = useState(false)
  const [filter, setFilter] = useState('')
  const ref = useOutsideClose(open, () => setOpen(false))

  const auto = isAutoModel(value)
  const label = auto
    ? `Auto${autoResolved ? ` · ${autoResolved}` : ''}`
    : value || 'Select model'
  const q = filter.trim().toLowerCase()
  const shown = q ? models.filter((m) => m.toLowerCase().includes(q)) : models
  const custom = q && !models.some((m) => m.toLowerCase() === q) ? filter.trim() : ''

  const choose = (v: string) => {
    onChange(v)
    setOpen(false)
    setFilter('')
  }

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="burp-input flex items-center gap-1 text-xs px-2 py-1 min-w-[140px] max-w-[260px]"
        title={auto ? 'Automatic: the best model this provider currently offers' : value}
      >
        {auto && <Sparkles size={11} className="text-burp-accent shrink-0" />}
        <span className="truncate">{label}</span>
        <ChevronDown size={12} className="shrink-0" />
      </button>
      {open && (
        <div className="absolute top-full left-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg min-w-[240px] max-w-[360px]">
          <div className="p-1.5 border-b border-burp-border">
            <input
              autoFocus
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  if (shown.length === 1) choose(shown[0])
                  else if (custom) choose(custom)
                }
                if (e.key === 'Escape') setOpen(false)
              }}
              placeholder="Filter or type a model name"
              className="burp-input w-full text-xs px-2 py-1"
            />
          </div>
          <div className="max-h-64 overflow-y-auto">
            <button
              onClick={() => choose(autoValue)}
              className={clsx(
                'flex items-center gap-1.5 w-full text-left px-3 py-1.5 text-xs hover:bg-burp-selected transition-colors',
                auto ? 'text-burp-accent' : 'text-burp-text'
              )}
            >
              <Sparkles size={11} className="shrink-0" />
              <span className="truncate">
                Auto — best available{autoResolved ? ` (${autoResolved})` : ''}
              </span>
            </button>
            {custom && (
              <button
                onClick={() => choose(custom)}
                className="block w-full text-left px-3 py-1.5 text-xs text-burp-text hover:bg-burp-selected"
              >
                Use “{custom}”
              </button>
            )}
            {shown.map((m) => (
              <button
                key={m}
                onClick={() => choose(m)}
                className={clsx(
                  'block w-full text-left px-3 py-1.5 text-xs font-mono hover:bg-burp-selected transition-colors truncate',
                  m === value ? 'text-burp-accent' : 'text-burp-text'
                )}
                title={m}
              >
                {m}
              </button>
            ))}
            {models.length === 0 && (
              <div className="px-3 py-2 text-[10px] text-burp-text-muted">
                {error || 'No models listed — refresh, or type a name above.'}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
