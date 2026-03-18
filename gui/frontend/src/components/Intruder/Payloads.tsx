import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import { createPortal } from 'react-dom'
import clsx from 'clsx'
import { ChevronDown, BookOpen, Loader2 } from 'lucide-react'
import { useIntruderStore } from '../../store/intruderStore'
import { GetWordlists, GetWordlistContent } from '../../../wailsjs/go/main/App'
import { isWailsReady } from '../../store/wailsEnv'

interface WordlistInfo {
  Name: string
  Category: string
  Count: number
  Description: string
}

interface GroupedWordlists {
  [category: string]: WordlistInfo[]
}

function WordlistDropdown({ onSelect }: { onSelect: (content: string) => void }) {
  const [wordlists, setWordlists] = useState<WordlistInfo[]>([])
  const [isOpen, setIsOpen] = useState(false)
  const [loading, setLoading] = useState<string | null>(null)
  const [hoveredItem, setHoveredItem] = useState<WordlistInfo | null>(null)
  const dropdownRef = useRef<HTMLDivElement>(null)
  const buttonRef = useRef<HTMLButtonElement>(null)
  const [dropdownPos, setDropdownPos] = useState<{ top: number; left: number } | null>(null)

  useEffect(() => {
    if (!isWailsReady()) return
    GetWordlists().then(setWordlists).catch(() => {})
  }, [])

  useEffect(() => {
    function handleClickOutside(e: MouseEvent) {
      if (dropdownRef.current && !dropdownRef.current.contains(e.target as Node)) {
        setIsOpen(false)
      }
    }
    if (isOpen) {
      document.addEventListener('mousedown', handleClickOutside)
      return () => document.removeEventListener('mousedown', handleClickOutside)
    }
  }, [isOpen])

  const handleSelect = useCallback(async (name: string) => {
    if (!isWailsReady()) return
    setLoading(name)
    try {
      const content = await GetWordlistContent(name)
      const lines = content
        .split('\n')
        .map((l: string) => l.trim())
        .filter((l: string) => l && !l.startsWith('#'))
        .join('\n')
      onSelect(lines)
      setIsOpen(false)
    } catch {
      // silently fail
    } finally {
      setLoading(null)
    }
  }, [onSelect])

  const grouped: GroupedWordlists = {}
  for (const wl of wordlists) {
    if (!grouped[wl.Category]) grouped[wl.Category] = []
    grouped[wl.Category].push(wl)
  }

  const categoryOrder = ['Credentials', 'Discovery', 'Injection']

  return (
    <div ref={dropdownRef}>
      <button
        ref={buttonRef}
        onClick={() => {
          if (!isOpen && buttonRef.current) {
            const r = buttonRef.current.getBoundingClientRect()
            setDropdownPos({ top: r.bottom + 4, left: r.left })
          }
          setIsOpen(!isOpen)
        }}
        className="burp-btn text-xs py-1 flex items-center gap-1.5"
        disabled={wordlists.length === 0}
      >
        <BookOpen size={12} />
        Load Wordlist
        <ChevronDown size={11} className={clsx('transition-transform', isOpen && 'rotate-180')} />
      </button>

      {isOpen && wordlists.length > 0 && dropdownPos && createPortal(
        <div
          style={{ position: 'fixed', top: dropdownPos.top, left: dropdownPos.left, zIndex: 9999 }}
          className="w-80 max-h-96 overflow-y-auto bg-burp-panel border border-burp-border rounded-md shadow-xl"
          ref={(el) => {
            if (el) {
              const handleOutside = (e: MouseEvent) => {
                if (!el.contains(e.target as Node) && !buttonRef.current?.contains(e.target as Node)) {
                  setIsOpen(false)
                }
              }
              document.addEventListener('mousedown', handleOutside, { once: true })
            }
          }}
        >
          {categoryOrder
            .filter((cat) => grouped[cat])
            .map((category) => (
              <div key={category}>
                <div className="px-3 py-1.5 text-[10px] font-bold uppercase tracking-wider text-burp-accent bg-burp-bg/50 border-b border-burp-border sticky top-0">
                  {category}
                </div>
                {grouped[category].map((wl) => (
                  <button
                    key={wl.Name}
                    onClick={() => handleSelect(wl.Name)}
                    onMouseEnter={() => setHoveredItem(wl)}
                    onMouseLeave={() => setHoveredItem(null)}
                    disabled={loading !== null}
                    className={clsx(
                      'w-full text-left px-3 py-2 text-xs border-b border-burp-border/30 transition-colors',
                      'hover:bg-burp-selected/70',
                      loading === wl.Name && 'opacity-60'
                    )}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-burp-text-bright font-medium">{wl.Name}</span>
                      <span className="flex items-center gap-1.5">
                        {loading === wl.Name && <Loader2 size={10} className="animate-spin" />}
                        <span className="text-burp-text-muted text-[10px]">{wl.Count} entries</span>
                      </span>
                    </div>
                    {hoveredItem?.Name === wl.Name && (
                      <div className="text-[10px] text-burp-text-muted mt-0.5 leading-tight">
                        {wl.Description}
                      </div>
                    )}
                  </button>
                ))}
              </div>
            ))}
        </div>,
        document.body
      )}
    </div>
  )
}

export function Payloads() {
  const {
    payloadSets,
    activePayloadSetIndex,
    setActivePayloadSetIndex,
    updatePayloadSet,
    attackType,
    grepMatch,
    setGrepMatch,
  } = useIntruderStore()

  const isMultiSet = attackType === 'pitchfork' || attackType === 'cluster_bomb'
  const activeSet = payloadSets[activePayloadSetIndex] || payloadSets[0]
  const activeIdx = Math.min(activePayloadSetIndex, payloadSets.length - 1)

  if (!activeSet) return null

  const payloadCount =
    activeSet.type === 'list'
      ? activeSet.payloads.split('\n').filter(Boolean).length
      : Math.max(0, Math.ceil((activeSet.numberTo - activeSet.numberFrom) / activeSet.numberStep + 1))

  const updateActive = (updates: Partial<typeof activeSet>) => {
    updatePayloadSet(activeIdx, updates)
  }

  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      {isMultiSet && payloadSets.length > 1 && (
        <section>
          <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Set</h3>
          <div className="flex gap-1 flex-wrap">
            {payloadSets.map((_, i) => (
              <button
                key={i}
                onClick={() => setActivePayloadSetIndex(i)}
                className={clsx(
                  'px-3 py-1.5 text-xs rounded border transition-all',
                  activeIdx === i
                    ? 'border-burp-accent bg-burp-selected text-burp-text-bright font-semibold'
                    : 'border-burp-border bg-burp-bg text-burp-text-muted hover:border-burp-accent/50'
                )}
              >
                Set {i + 1}
              </button>
            ))}
          </div>
          <p className="text-xs text-burp-text-muted mt-2">
            {attackType === 'pitchfork'
              ? 'Pitchfork: each set is iterated in parallel (lockstep) with its position.'
              : 'Cluster Bomb: all combinations across all sets are tested.'}
          </p>
        </section>
      )}

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Type</h3>
        <div className="flex gap-3">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="radio"
              name={`payloadType-${activeIdx}`}
              value="list"
              checked={activeSet.type === 'list'}
              onChange={() => updateActive({ type: 'list' })}
              className="accent-burp-accent"
            />
            Simple List
          </label>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="radio"
              name={`payloadType-${activeIdx}`}
              value="numbers"
              checked={activeSet.type === 'numbers'}
              onChange={() => updateActive({ type: 'numbers' })}
              className="accent-burp-accent"
            />
            Numbers
          </label>
        </div>
      </section>

      <section>
        {activeSet.type === 'list' ? (
          <div>
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-sm font-semibold text-burp-text-bright">Payload List</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <textarea
              value={activeSet.payloads}
              onChange={(e) => updateActive({ payloads: e.target.value })}
              className="burp-input w-full h-48 text-xs font-mono resize-none"
              placeholder="One payload per line..."
            />
            <div className="flex gap-2 mt-2 flex-wrap">
              <WordlistDropdown onSelect={(content) => updateActive({ payloads: content })} />
              <button
                onClick={() => {
                  const input = document.createElement('input')
                  input.type = 'file'
                  input.onchange = (e) => {
                    const file = (e.target as HTMLInputElement).files?.[0]
                    if (file) {
                      const reader = new FileReader()
                      reader.onload = (ev) => updateActive({ payloads: (ev.target?.result as string) || '' })
                      reader.readAsText(file)
                    }
                  }
                  input.click()
                }}
                className="burp-btn text-xs py-1"
              >
                Load from file
              </button>
              <button onClick={() => updateActive({ payloads: '' })} className="burp-btn text-xs py-1">Clear</button>
            </div>
          </div>
        ) : (
          <div>
            <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Number Range</h3>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">From</label>
                <input
                  type="number"
                  value={activeSet.numberFrom}
                  onChange={(e) => updateActive({ numberFrom: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">To</label>
                <input
                  type="number"
                  value={activeSet.numberTo}
                  onChange={(e) => updateActive({ numberTo: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Step</label>
                <input
                  type="number"
                  value={activeSet.numberStep}
                  onChange={(e) => updateActive({ numberStep: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
            <div className="mt-2 text-xs text-burp-text-muted">
              Total: {payloadCount} payloads
            </div>
          </div>
        )}
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Processing</h3>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={activeSet.urlEncode}
              onChange={(e) => updateActive({ urlEncode: e.target.checked })}
              className="accent-burp-accent"
            />
            URL encode all characters
          </label>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={activeSet.base64Encode}
              onChange={(e) => updateActive({ base64Encode: e.target.checked })}
              className="accent-burp-accent"
            />
            Base64 encode payload
          </label>
        </div>
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Grep &mdash; Match</h3>
        <div className="space-y-2">
          <label className="block text-xs text-burp-text-muted mb-1">Match strings in response (one per line)</label>
          <textarea
            value={grepMatch}
            onChange={(e) => setGrepMatch(e.target.value)}
            className="burp-input w-full h-20 text-xs font-mono resize-none"
            placeholder="error&#10;exception&#10;invalid"
          />
        </div>
      </section>
    </div>
  )
}
