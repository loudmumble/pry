import { useState, useEffect, useCallback, useMemo, useRef } from 'react'
import clsx from 'clsx'
import { BookOpen, Plus, X, ChevronDown, ChevronRight } from 'lucide-react'
import { useIntruderStore, MAX_GENERATED_PAYLOADS, type ProcessingRuleConfig, type GrepExtractConfig, type IteratorPosition } from '../../store/intruderStore'
import { cachedGeneratorResult, GENERATOR_TIMEOUT_MS } from '../../utils/sandbox'
import { useGeneratorResult } from '../../utils/sandboxHooks'
import { GetWordlists, GetWordlistContent, ReadPayloadFile } from '../../../wailsjs/go/main/App'
import { isWailsReady } from '../../store/wailsEnv'

interface WordlistInfo {
  name: string
  category: string
  count: number
  description: string
}

interface GroupedWordlists {
  [category: string]: WordlistInfo[]
}

// Module-level cache so wordlists survive component remounts
let cachedWordlists: WordlistInfo[] | null = null

// ─── Payload List Section (Simple List type) ────────────────────────────
// Two-panel layout: predefined wordlists on the left, loaded payloads on the right.

function PayloadListSection({
  activeSet, updateActive, manualPayload, setManualPayload,
  listSearch, setListSearch, selectedPayloadIndices, setSelectedPayloadIndices,
}: {
  activeSet: ReturnType<typeof useIntruderStore.getState>['payloadSets'][0]
  updateActive: (u: Partial<typeof activeSet>) => void
  manualPayload: string
  setManualPayload: (v: string) => void
  listSearch: string
  setListSearch: (v: string) => void
  selectedPayloadIndices: Set<number>
  setSelectedPayloadIndices: (v: Set<number>) => void
}) {
  const [wordlists, setWordlists] = useState<WordlistInfo[]>([])
  const [loadedName, setLoadedName] = useState<string | null>(null)
  const [loadingName, setLoadingName] = useState<string | null>(null)
  const [showTextarea, setShowTextarea] = useState(false)
  const scrollRef = useRef<HTMLDivElement>(null)
  const [scrollTop, setScrollTop] = useState(0)

  useEffect(() => {
    if (cachedWordlists && cachedWordlists.length > 0) {
      setWordlists(cachedWordlists)
      return
    }
    let cancelled = false
    let retries = 0
    function load() {
      if (!isWailsReady()) {
        if (retries++ < 20) setTimeout(load, 250)
        return
      }
      GetWordlists().then((raw) => {
        if (cancelled) return
        const arr = Array.isArray(raw) ? raw : []
        const mapped = arr.map((w: any) => ({
          name: String(w.name ?? w.Name ?? ''),
          category: String(w.category ?? w.Category ?? 'Other'),
          count: Number(w.count ?? w.Count ?? 0),
          description: String(w.description ?? w.Description ?? ''),
        })).filter(w => w.name !== '')
        cachedWordlists = mapped
        setWordlists(mapped)
      }).catch((err) => console.error('[pry] GetWordlists failed:', err))
    }
    load()
    return () => { cancelled = true }
  }, [])

  const handleLoadWordlist = useCallback(async (name: string) => {
    if (!isWailsReady() || !name) return
    setLoadingName(name)
    try {
      const content = await GetWordlistContent(name)
      if (typeof content !== 'string' || !content) return
      const lines = content.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).join('\n')
      if (lines) {
        updateActive({ payloads: lines })
        setLoadedName(name)
      }
    } catch (err) {
      console.error('[pry] GetWordlistContent failed:', name, err)
    } finally {
      setLoadingName(null)
    }
  }, [updateActive])

  const handleAppendWordlist = useCallback(async (name: string) => {
    if (!isWailsReady() || !name) return
    setLoadingName(name)
    try {
      const content = await GetWordlistContent(name)
      if (typeof content !== 'string' || !content) return
      const lines = content.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#')).join('\n')
      if (lines) {
        const existing = activeSet.payloads.trim()
        updateActive({ payloads: existing ? existing + '\n' + lines : lines })
        setLoadedName(name)
      }
    } catch (err) {
      console.error('[pry] GetWordlistContent failed:', name, err)
    } finally {
      setLoadingName(null)
    }
  }, [activeSet.payloads, updateActive])

  // Memoize expensive computations
  const allLines = useMemo(() => activeSet.payloads.split('\n').filter(Boolean), [activeSet.payloads])
  const uniqueCount = useMemo(() => new Set(allLines).size, [allLines])
  const dupeCount = allLines.length - uniqueCount

  const filtered = useMemo(() => {
    if (!listSearch) return allLines
    const q = listSearch.toLowerCase()
    return allLines.filter(p => p.toLowerCase().includes(q))
  }, [allLines, listSearch])

  // Build index mapping filtered position → real position (avoids O(n²) indexOf)
  const filteredRealIndices = useMemo(() => {
    if (!listSearch) return null
    const q = listSearch.toLowerCase()
    const indices: number[] = []
    for (let i = 0; i < allLines.length; i++) {
      if (allLines[i].toLowerCase().includes(q)) indices.push(i)
    }
    return indices
  }, [allLines, listSearch])

  // Virtual scrolling: only render visible rows
  const ROW_HEIGHT = 22
  const containerHeight = scrollRef.current?.clientHeight ?? 400
  const totalRows = filtered.length
  const visibleCount = Math.ceil(containerHeight / ROW_HEIGHT) + 4 // buffer
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - 2)
  const endIdx = Math.min(totalRows, startIdx + visibleCount)
  const paddingTop = startIdx * ROW_HEIGHT
  const paddingBottom = Math.max(0, (totalRows - endIdx) * ROW_HEIGHT)

  const handleScroll = useCallback((e: React.UIEvent<HTMLDivElement>) => {
    setScrollTop(e.currentTarget.scrollTop)
  }, [])

  const grouped: GroupedWordlists = useMemo(() => {
    const g: GroupedWordlists = {}
    for (const wl of wordlists) {
      if (!g[wl.category]) g[wl.category] = []
      g[wl.category].push(wl)
    }
    return g
  }, [wordlists])
  const categoryOrder = ['Injection', 'Discovery', 'Credentials', 'AI Security', 'Other']

  return (
    <div className="flex gap-3" style={{ minHeight: 360 }}>
      {/* ─── Left Panel: Predefined Wordlists ─── */}
      <div className="w-64 shrink-0 flex flex-col border border-burp-border rounded overflow-hidden">
        <div className="bg-burp-sidebar px-2 py-1.5 text-xs font-semibold text-burp-text-bright border-b border-burp-border flex items-center gap-1.5">
          <BookOpen size={12} />
          Predefined Wordlists
          <span className="text-burp-text-muted font-normal ml-auto">{wordlists.length}</span>
        </div>
        <div className="flex-1 overflow-y-auto bg-burp-bg">
          {wordlists.length === 0 ? (
            <div className="px-3 py-6 text-xs text-burp-text-muted text-center">Loading wordlists...</div>
          ) : (
            categoryOrder.filter(cat => grouped[cat]).map(category => (
              <div key={category}>
                <div className="px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-burp-accent bg-burp-sidebar/80 border-b border-burp-border/50 sticky top-0">
                  {category}
                </div>
                {grouped[category].map(wl => (
                  <div
                    key={wl.name}
                    className={clsx(
                      'px-2 py-1.5 border-b border-burp-border/20 hover:bg-burp-selected/50 cursor-pointer group',
                      loadedName === wl.name && 'bg-burp-accent/10 border-l-2 border-l-burp-accent'
                    )}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-burp-text-bright font-medium truncate">{wl.name}</span>
                      <span className="text-[10px] text-burp-text-muted shrink-0 ml-1">{wl.count}</span>
                    </div>
                    <div className="text-[10px] text-burp-text-muted truncate">{wl.description}</div>
                    <div className="flex gap-1 mt-1 opacity-0 group-hover:opacity-100 transition-opacity">
                      <button
                        onClick={() => handleLoadWordlist(wl.name)}
                        disabled={loadingName !== null}
                        className="text-[10px] px-1.5 py-0.5 rounded bg-burp-accent/20 text-burp-accent hover:bg-burp-accent/30"
                      >
                        {loadingName === wl.name ? 'Loading...' : 'Load'}
                      </button>
                      <button
                        onClick={() => handleAppendWordlist(wl.name)}
                        disabled={loadingName !== null}
                        className="text-[10px] px-1.5 py-0.5 rounded bg-burp-border/50 text-burp-text-muted hover:text-burp-text hover:bg-burp-border"
                      >
                        Append
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ))
          )}
        </div>
      </div>

      {/* ─── Right Panel: Current Payload List ─── */}
      <div className="flex-1 flex flex-col min-w-0">
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-burp-text-bright">Payload List</h3>
            {loadedName && (
              <span className="text-[10px] px-1.5 py-0.5 rounded bg-burp-accent/15 text-burp-accent font-mono">
                {loadedName}
              </span>
            )}
          </div>
          <span className="text-xs text-burp-text-muted">{allLines.length.toLocaleString()} items{listSearch ? ` (${filtered.length.toLocaleString()} shown)` : ''}</span>
        </div>

        {/* Action bar */}
        <div className="flex gap-1 mb-1.5 flex-wrap">
          <button onClick={async () => {
            try {
              const w = window as unknown as { go: { main: { App: { SelectPayloadFile: () => Promise<{ path: string; line_count: number; size_bytes: number; preview: string[] }> } } } }
              const info = await w.go.main.App.SelectPayloadFile()
              if (!info?.path) return
              // Files over 1MB or 50K lines: stream from disk via runtime_file (never load into browser)
              if (info.size_bytes > 1024 * 1024 || info.line_count > 50000) {
                updateActive({ type: 'runtime_file', payloadFile: info })
                setLoadedName(info.path.split('/').pop()?.replace(/\.[^.]+$/, '') || 'file')
                return
              }
              // Small files: load into the list directly
              const content = await ReadPayloadFile(info.path)
              if (content) {
                updateActive({ payloads: content })
                setLoadedName(info.path.split('/').pop()?.replace(/\.[^.]+$/, '') || 'custom file')
              }
            } catch (err) { console.error('[pry] Load file failed:', err) }
          }} className="burp-btn text-[10px] py-0.5">Load File</button>
          <button onClick={async () => {
            try {
              const text = await navigator.clipboard.readText()
              if (text.trim()) {
                const existing = activeSet.payloads.trim()
                updateActive({ payloads: existing ? existing + '\n' + text.trim() : text.trim() })
              }
            } catch { /* noop */ }
          }} className="burp-btn text-[10px] py-0.5">Paste</button>
          <button onClick={() => updateActive({ payloads: [...new Set(allLines)].join('\n') })} className="burp-btn text-[10px] py-0.5">Dedupe ({dupeCount})</button>
          <button onClick={() => updateActive({ payloads: [...allLines].sort().join('\n') })} className="burp-btn text-[10px] py-0.5">Sort A-Z</button>
          <button onClick={() => updateActive({ payloads: [...allLines].sort(() => Math.random() - 0.5).join('\n') })} className="burp-btn text-[10px] py-0.5">Shuffle</button>
          <button onClick={() => { updateActive({ payloads: '' }); setLoadedName(null) }} className="burp-btn text-[10px] py-0.5 text-red-400 hover:text-red-300">Clear</button>
          <button
            onClick={() => setShowTextarea(!showTextarea)}
            className="burp-btn text-[10px] py-0.5 flex items-center gap-0.5"
          >
            {showTextarea ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
            Edit Raw
          </button>
        </div>

        {/* Add single + Search */}
        <div className="flex gap-1.5 mb-1.5">
          <input
            value={manualPayload}
            onChange={(e) => setManualPayload(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && manualPayload.trim()) {
                const existing = activeSet.payloads.trim()
                updateActive({ payloads: existing ? existing + '\n' + manualPayload.trim() : manualPayload.trim() })
                setManualPayload('')
              }
            }}
            placeholder="Add payload (Enter to add)..."
            className="burp-input flex-1 text-xs font-mono"
          />
          <input
            value={listSearch}
            onChange={(e) => setListSearch(e.target.value)}
            placeholder="Search..."
            className="burp-input w-32 text-xs"
          />
        </div>

        {/* Collapsible textarea for bulk editing — hidden by default for large lists */}
        {showTextarea && (
          <textarea
            value={activeSet.payloads}
            onChange={(e) => updateActive({ payloads: e.target.value })}
            placeholder="Paste or type payloads here, one per line..."
            className="burp-input w-full text-xs font-mono h-24 resize-y mb-1.5"
            spellCheck={false}
          />
        )}

        {/* Virtualized payload table */}
        <div className="border border-burp-border rounded flex-1 min-h-0 flex flex-col overflow-hidden">
          <div className="bg-burp-sidebar px-2 py-0.5 text-[9px] text-burp-text-muted flex items-center gap-3 shrink-0">
            <span>{allLines.length.toLocaleString()} total</span>
            <span>{uniqueCount.toLocaleString()} unique</span>
            {selectedPayloadIndices.size > 0 && (
              <>
                <span className="text-burp-accent">{selectedPayloadIndices.size} selected</span>
                <button onClick={() => {
                  const remaining = allLines.filter((_, i) => !selectedPayloadIndices.has(i))
                  updateActive({ payloads: remaining.join('\n') })
                  setSelectedPayloadIndices(new Set())
                }} className="text-red-400 hover:text-red-300">Delete selected</button>
                <button onClick={() => setSelectedPayloadIndices(new Set())} className="text-burp-text-muted hover:text-burp-text">Deselect</button>
              </>
            )}
            <button onClick={() => setSelectedPayloadIndices(new Set(allLines.map((_, i) => i)))} className="ml-auto text-burp-text-muted hover:text-burp-text">Select all</button>
          </div>
          <div ref={scrollRef} className="flex-1 overflow-y-auto bg-burp-bg" onScroll={handleScroll}>
            {filtered.length === 0 ? (
              <div className="px-3 py-8 text-xs text-burp-text-muted text-center">
                {allLines.length === 0 ? 'Select a wordlist from the left panel, paste from clipboard, or type below to add payloads.' : 'No matches for search.'}
              </div>
            ) : (
              <div style={{ paddingTop, paddingBottom }}>
                <table className="w-full text-[11px] border-collapse">
                  <tbody>
                    {filtered.slice(startIdx, endIdx).map((p, vi) => {
                      const fi = startIdx + vi
                      const realIdx = filteredRealIndices ? filteredRealIndices[fi] : fi
                      const isSelected = selectedPayloadIndices.has(realIdx)
                      return (
                        <tr key={fi} style={{ height: ROW_HEIGHT }} className={clsx('border-b border-burp-border/10 hover:bg-burp-selected/40 group', isSelected && 'bg-burp-accent/10')}>
                          <td className="w-7 px-1 py-px text-center">
                            <input type="checkbox" checked={isSelected} onChange={() => {
                              const next = new Set(selectedPayloadIndices)
                              isSelected ? next.delete(realIdx) : next.add(realIdx)
                              setSelectedPayloadIndices(next)
                            }} className="accent-burp-accent w-3 h-3" />
                          </td>
                          <td className="px-1 py-px text-burp-text-muted font-mono w-10 text-right text-[10px]">{realIdx + 1}</td>
                          <td className="px-2 py-px font-mono text-burp-text truncate max-w-0">{p}</td>
                          <td className="w-12 px-1 py-px text-right opacity-0 group-hover:opacity-100 transition-opacity whitespace-nowrap">
                            <button onClick={() => {
                              if (realIdx > 0) {
                                const arr = [...allLines]; [arr[realIdx - 1], arr[realIdx]] = [arr[realIdx], arr[realIdx - 1]]
                                updateActive({ payloads: arr.join('\n') })
                              }
                            }} className="text-burp-text-muted hover:text-burp-text text-[9px] px-0.5" title="Move up">▲</button>
                            <button onClick={() => {
                              if (realIdx < allLines.length - 1) {
                                const arr = [...allLines]; [arr[realIdx], arr[realIdx + 1]] = [arr[realIdx + 1], arr[realIdx]]
                                updateActive({ payloads: arr.join('\n') })
                              }
                            }} className="text-burp-text-muted hover:text-burp-text text-[9px] px-0.5" title="Move down">▼</button>
                            <button onClick={() => {
                              const arr = [...allLines]; arr.splice(realIdx, 1)
                              updateActive({ payloads: arr.join('\n') })
                            }} className="text-burp-text-muted hover:text-red-400 text-[9px] px-0.5" title="Remove">×</button>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

const PAYLOAD_TYPES = [
  { value: 'list', label: 'Simple List' },
  { value: 'numbers', label: 'Numbers' },
  { value: 'dates', label: 'Dates' },
  { value: 'bruteforce', label: 'Brute Force' },
  { value: 'usernames', label: 'Usernames' },
  { value: 'null_payloads', label: 'Null Payloads' },
  { value: 'recursive_grep', label: 'Recursive Grep' },
  { value: 'char_substitution', label: 'Char Substitution' },
  { value: 'case_modification', label: 'Case Modification' },
  { value: 'runtime_file', label: 'Runtime File' },
  { value: 'character_frobber', label: 'Character Frobber' },
  { value: 'bit_flipper', label: 'Bit Flipper' },
  { value: 'custom_iterator', label: 'Custom Iterator' },
  { value: 'ecb_block_shuffler', label: 'ECB Block Shuffler' },
  { value: 'extension_generated', label: 'Extension-generated' },
  { value: 'copy_other_payload', label: 'Copy Other Payload' },
  { value: 'illegal_unicode', label: 'Illegal Unicode' },
] as const

const RULE_TYPES: { value: ProcessingRuleConfig['type']; label: string }[] = [
  { value: 'prefix', label: 'Add prefix' },
  { value: 'suffix', label: 'Add suffix' },
  { value: 'match_replace', label: 'Match / Replace' },
  { value: 'encode', label: 'Encode' },
  { value: 'decode', label: 'Decode' },
  { value: 'hash', label: 'Hash' },
  { value: 'skip_if_matches', label: 'Skip if matches' },
  { value: 'url_encode', label: 'URL-encode' },
]

const ENCODE_OPTIONS = ['base64', 'url', 'hex', 'html']
const HASH_OPTIONS = ['md5', 'sha1', 'sha256', 'sha512']

function computePayloadCount(activeSet: ReturnType<typeof useIntruderStore.getState>['payloadSets'][0]): number {
  switch (activeSet.type) {
    case 'list':
      return activeSet.payloads.split('\n').filter(Boolean).length
    case 'numbers': {
      const step = Math.abs(activeSet.numberStep)
      if (!(step > 0)) return 0
      return Math.min(MAX_GENERATED_PAYLOADS, Math.floor(Math.abs(activeSet.numberTo - activeSet.numberFrom) / step + 1e-9) + 1)
    }
    case 'dates': {
      const from = new Date(activeSet.dateFrom + 'T00:00:00')
      const to = new Date(activeSet.dateTo + 'T00:00:00')
      if (isNaN(from.getTime()) || isNaN(to.getTime())) return 0
      const diffDays = Math.floor((to.getTime() - from.getTime()) / 86400000)
      return Math.max(0, Math.floor(diffDays / Math.max(1, activeSet.dateStep)) + 1)
    }
    case 'bruteforce': {
      const charLen = activeSet.bruteCharset.length
      if (charLen === 0) return 0
      let total = 0
      for (let i = activeSet.bruteMinLength; i <= activeSet.bruteMaxLength; i++) {
        total += Math.pow(charLen, i)
      }
      return total
    }
    case 'usernames':
      return (activeSet.usernameFirst.trim() && activeSet.usernameLast.trim()) ? 14 : 0
    case 'null_payloads':
      return Math.max(0, activeSet.nullCount)
    case 'recursive_grep':
      return 0
    case 'runtime_file':
      return activeSet.payloadFile?.line_count || 0
    case 'char_substitution': {
      const base = activeSet.payloads.split('\n').filter(Boolean).length
      const hasSubs = Object.keys(activeSet.charSubstitutions).length > 0
      return hasSubs ? base * 2 : base
    }
    case 'case_modification':
      return activeSet.payloads.split('\n').filter(Boolean).length
    case 'character_frobber':
      return activeSet.frobberBaseValue.length
    case 'bit_flipper': {
      const byteLen = activeSet.bitFlipperFormat === 'hex'
        ? Math.floor(activeSet.bitFlipperBaseValue.replace(/\s/g, '').length / 2)
        : activeSet.bitFlipperBaseValue.length
      return byteLen * 8
    }
    case 'custom_iterator': {
      const lists = activeSet.iteratorPositions.map(p => p.items.split('\n').filter(Boolean).length)
      if (lists.some(l => l === 0)) return 0
      return lists.reduce((a, b) => a * b, 1)
    }
    case 'ecb_block_shuffler': {
      const hex = activeSet.ecbBaseValue.replace(/\s/g, '')
      const charsPerBlock = activeSet.ecbBlockSize * 2
      if (hex.length === 0 || hex.length % charsPerBlock !== 0) return 0
      const blockCount = hex.length / charsPerBlock
      let factorial = 1
      for (let i = 2; i <= blockCount; i++) factorial *= i
      return factorial
    }
    case 'extension_generated':
      return cachedGeneratorResult(activeSet.extensionScript)?.payloads.length ?? 0
    case 'copy_other_payload':
      return 0
    case 'illegal_unicode': {
      const bases = activeSet.unicodeBasePayloads.split('\n').filter(Boolean).length
      return bases * activeSet.unicodeEncodings.length
    }
    default:
      return 0
  }
}

function computeUsernamePreview(first: string, last: string): string[] {
  const f = first.toLowerCase().trim()
  const l = last.toLowerCase().trim()
  if (!f || !l) return []
  const fi = f[0]
  return [
    f, l,
    `${f}.${l}`, `${l}.${f}`,
    `${fi}${l}`, `${l}${fi}`,
    `${fi}.${l}`, `${l}.${fi}`,
    `${f}_${l}`, `${l}_${f}`,
    `${f}${l}`, `${l}${f}`,
    `${f}-${l}`, `${l}-${f}`,
  ]
}

function computeBrutePreview(charset: string, minLen: number, maxLen: number): string[] {
  const chars = charset.split('')
  if (chars.length === 0) return []
  const results: string[] = []
  const generate = (targetLen: number, current: string) => {
    if (results.length >= 100) return
    if (current.length === targetLen) {
      results.push(current)
      return
    }
    for (const c of chars) {
      if (results.length >= 100) return
      generate(targetLen, current + c)
    }
  }
  for (let len = minLen; len <= maxLen; len++) {
    generate(len, '')
    if (results.length >= 100) break
  }
  return results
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

  const [manualPayload, setManualPayload] = useState('')
  const [listSearch, setListSearch] = useState('')
  const [selectedPayloadIndices, setSelectedPayloadIndices] = useState<Set<number>>(new Set())

  const isMultiSet = attackType === 'pitchfork' || attackType === 'cluster_bomb'
  const activeSet = payloadSets[activePayloadSetIndex] || payloadSets[0]
  const activeIdx = Math.min(activePayloadSetIndex, payloadSets.length - 1)

  if (!activeSet) return null

  // Runs the generator script in the sandbox; the re-render it triggers also
  // refreshes the count below.
  const generator = useGeneratorResult(activeSet.type === 'extension_generated' ? activeSet.extensionScript : '')
  const payloadCount = computePayloadCount(activeSet)

  const usernamePreview = useMemo(
    () => activeSet.type === 'usernames' ? computeUsernamePreview(activeSet.usernameFirst, activeSet.usernameLast) : [],
    [activeSet.type, activeSet.usernameFirst, activeSet.usernameLast],
  )

  const brutePreview = useMemo(
    () => activeSet.type === 'bruteforce' ? computeBrutePreview(activeSet.bruteCharset, activeSet.bruteMinLength, activeSet.bruteMaxLength) : [],
    [activeSet.type, activeSet.bruteCharset, activeSet.bruteMinLength, activeSet.bruteMaxLength],
  )

  const previewPayloads = useMemo(() => {
    const rawList = activeSet.payloads.split('\n').filter(Boolean).slice(0, 5)
    return rawList.map(p => {
      let result = p
      for (const rule of activeSet.processingRules) {
        switch (rule.type) {
          case 'prefix': result = rule.value + result; break
          case 'suffix': result = result + rule.value; break
          case 'url_encode': result = encodeURIComponent(result); break
          case 'encode':
            if (rule.value === 'base64') result = btoa(result)
            else if (rule.value === 'url') result = encodeURIComponent(result)
            else if (rule.value === 'hex') result = Array.from(result).map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')
            break
          case 'hash':
            result = `[${rule.value}(${result})]`
            break
          case 'match_replace':
            if (rule.matchPattern) result = result.replace(new RegExp(rule.matchPattern, 'g'), rule.value)
            break
        }
      }
      if (activeSet.urlEncode) result = encodeURIComponent(result)
      if (activeSet.base64Encode) result = btoa(result)
      return result
    })
  }, [activeSet.payloads, activeSet.processingRules, activeSet.urlEncode, activeSet.base64Encode])

  const updateActive = (updates: Partial<typeof activeSet>) => {
    updatePayloadSet(activeIdx, updates)
  }

  const addProcessingRule = () => {
    updateActive({ processingRules: [...activeSet.processingRules, { type: 'prefix', value: '' }] })
  }

  const updateProcessingRule = (ruleIdx: number, updates: Partial<ProcessingRuleConfig>) => {
    const newRules = [...activeSet.processingRules]
    newRules[ruleIdx] = { ...newRules[ruleIdx], ...updates }
    updateActive({ processingRules: newRules })
  }

  const removeProcessingRule = (ruleIdx: number) => {
    updateActive({ processingRules: activeSet.processingRules.filter((_, i) => i !== ruleIdx) })
  }

  const addGrepExtract = () => {
    updateActive({ grepExtracts: [...activeSet.grepExtracts, { name: '', pattern: '', isRegex: false, group: 0, useOffsets: false, startOffset: 0, endOffset: 0 }] })
  }

  const updateGrepExtract = (idx: number, updates: Partial<GrepExtractConfig>) => {
    const newExtracts = [...activeSet.grepExtracts]
    newExtracts[idx] = { ...newExtracts[idx], ...updates }
    updateActive({ grepExtracts: newExtracts })
  }

  const removeGrepExtract = (idx: number) => {
    updateActive({ grepExtracts: activeSet.grepExtracts.filter((_, i) => i !== idx) })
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
        <div className="grid grid-cols-3 gap-2">
          {PAYLOAD_TYPES.map((pt) => (
            <label key={pt.value} className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
              <input
                type="radio"
                name={`payloadType-${activeIdx}`}
                value={pt.value}
                checked={activeSet.type === pt.value}
                onChange={() => updateActive({ type: pt.value })}
                className="accent-burp-accent"
              />
              {pt.label}
            </label>
          ))}
        </div>
      </section>

      <section>
        {activeSet.type === 'list' && <PayloadListSection
          activeSet={activeSet}
          updateActive={updateActive}
          manualPayload={manualPayload}
          setManualPayload={setManualPayload}
          listSearch={listSearch}
          setListSearch={setListSearch}
          selectedPayloadIndices={selectedPayloadIndices}
          setSelectedPayloadIndices={setSelectedPayloadIndices}
        />}

        {activeSet.type === 'numbers' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Number Range</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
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
            <div className="grid grid-cols-2 gap-3 mt-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Format</label>
                <select
                  value={activeSet.numberFormat}
                  onChange={(e) => updateActive({ numberFormat: e.target.value as 'decimal' | 'hex' | 'octal' })}
                  className="burp-input w-full text-xs"
                >
                  <option value="decimal">Decimal</option>
                  <option value="hex">Hex</option>
                  <option value="octal">Octal</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Min integer length (zero-pad)</label>
                <input
                  type="number"
                  min={0}
                  value={activeSet.numberMinLength}
                  onChange={(e) => updateActive({ numberMinLength: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
          </div>
        )}

        {activeSet.type === 'dates' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Date Range</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">From</label>
                <input
                  type="date"
                  value={activeSet.dateFrom}
                  onChange={(e) => updateActive({ dateFrom: e.target.value })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">To</label>
                <input
                  type="date"
                  value={activeSet.dateTo}
                  onChange={(e) => updateActive({ dateTo: e.target.value })}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3 mt-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Step (days)</label>
                <input
                  type="number"
                  min={1}
                  value={activeSet.dateStep}
                  onChange={(e) => updateActive({ dateStep: Math.max(1, Number(e.target.value)) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Format (Go style)</label>
                <input
                  type="text"
                  value={activeSet.dateFormat}
                  onChange={(e) => updateActive({ dateFormat: e.target.value })}
                  className="burp-input w-full text-xs font-mono"
                  placeholder="2006-01-02"
                />
              </div>
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              Go reference format: 2006=year, 01=month, 02=day
            </p>
          </div>
        )}

        {activeSet.type === 'bruteforce' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Brute Force</h3>
              <span className="text-xs text-burp-text-muted">
                {payloadCount > 100000 ? `${payloadCount.toLocaleString()} (limited to 100k)` : `${payloadCount.toLocaleString()} payloads`}
              </span>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Character set</label>
              <input
                type="text"
                value={activeSet.bruteCharset}
                onChange={(e) => updateActive({ bruteCharset: e.target.value })}
                className="burp-input w-full text-xs font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-3 mt-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Min length</label>
                <input
                  type="number"
                  min={1}
                  value={activeSet.bruteMinLength}
                  onChange={(e) => updateActive({ bruteMinLength: Math.max(1, Number(e.target.value)) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Max length</label>
                <input
                  type="number"
                  min={1}
                  value={activeSet.bruteMaxLength}
                  onChange={(e) => updateActive({ bruteMaxLength: Math.max(1, Number(e.target.value)) })}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
            {brutePreview.length > 0 && (
              <div className="mt-3">
                <label className="block text-xs text-burp-text-muted mb-1">
                  Preview (first {Math.min(brutePreview.length, 100)}{payloadCount > 100 ? ` of ${payloadCount.toLocaleString()}` : ''})
                </label>
                <div className="burp-input w-full h-24 text-xs font-mono overflow-y-auto whitespace-pre">
                  {brutePreview.join('\n')}
                </div>
              </div>
            )}
          </div>
        )}

        {activeSet.type === 'usernames' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Username Generator</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">First name</label>
                <input
                  type="text"
                  value={activeSet.usernameFirst}
                  onChange={(e) => updateActive({ usernameFirst: e.target.value })}
                  className="burp-input w-full text-xs"
                  placeholder="John"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Last name</label>
                <input
                  type="text"
                  value={activeSet.usernameLast}
                  onChange={(e) => updateActive({ usernameLast: e.target.value })}
                  className="burp-input w-full text-xs"
                  placeholder="Doe"
                />
              </div>
            </div>
            {usernamePreview.length > 0 && (
              <div className="mt-3">
                <label className="block text-xs text-burp-text-muted mb-1">Generated variants ({usernamePreview.length})</label>
                <div className="burp-input w-full h-40 text-xs font-mono overflow-y-auto whitespace-pre">
                  {usernamePreview.join('\n')}
                </div>
              </div>
            )}
          </div>
        )}

        {activeSet.type === 'null_payloads' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Null Payloads</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Number of payloads</label>
              <input
                type="number"
                min={1}
                value={activeSet.nullCount}
                onChange={(e) => updateActive({ nullCount: Math.max(1, Number(e.target.value)) })}
                className="burp-input w-full text-xs"
              />
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              Sends empty payloads. Useful for timing-based attacks, testing rate limiting, or session analysis where the payload position is replaced with an empty string.
            </p>
          </div>
        )}

        {activeSet.type === 'recursive_grep' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Recursive Grep</h3>
              <span className="text-xs text-burp-text-muted">dynamic</span>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Extract pattern</label>
              <input
                type="text"
                value={activeSet.recursiveGrepPattern}
                onChange={(e) => updateActive({ recursiveGrepPattern: e.target.value })}
                placeholder={'e.g. name="csrf" value="([^"]+)"'}
                className="burp-input w-full text-xs font-mono"
                spellCheck={false}
              />
            </div>
            <div className="grid grid-cols-3 gap-2 mt-2">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">First payload</label>
                <input
                  type="text"
                  value={activeSet.recursiveGrepInitial ?? ''}
                  onChange={(e) => updateActive({ recursiveGrepInitial: e.target.value })}
                  placeholder="(empty)"
                  className="burp-input w-full text-xs font-mono"
                  spellCheck={false}
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Capture group</label>
                <input
                  type="number"
                  min={0}
                  value={activeSet.recursiveGrepGroup ?? 1}
                  onChange={(e) => updateActive({ recursiveGrepGroup: Math.max(0, parseInt(e.target.value, 10) || 0) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Max requests</label>
                <input
                  type="number"
                  min={1}
                  value={activeSet.recursiveGrepMaxRequests ?? 100}
                  onChange={(e) => updateActive({ recursiveGrepMaxRequests: Math.max(1, parseInt(e.target.value, 10) || 1) })}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
            <p className="text-[10px] text-burp-text-muted mt-1">
              Requests are sent one at a time. The first uses the first payload; each later one uses what the pattern captured from the previous response (group 0 is the whole match). The attack stops when the pattern no longer matches or the request limit is reached.
            </p>
          </div>
        )}

        {activeSet.type === 'char_substitution' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Character Substitution</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div className="space-y-2">
              <textarea
                value={activeSet.payloads}
                onChange={(e) => updateActive({ payloads: e.target.value })}
                placeholder="Base wordlist (one per line)"
                className="burp-input w-full text-xs font-mono h-20 resize-none"
              />
              <div className="grid grid-cols-4 gap-1">
                {([['a','@'],['e','3'],['i','1'],['o','0'],['s','$'],['t','7']] as const).map(([from, to]) => (
                  <label key={from} className="flex items-center gap-1 text-xs text-burp-text">
                    <input
                      type="checkbox"
                      checked={!!activeSet.charSubstitutions[from]}
                      onChange={(e) => {
                        const next = { ...activeSet.charSubstitutions }
                        if (e.target.checked) next[from] = to
                        else delete next[from]
                        updateActive({ charSubstitutions: next })
                      }}
                      className="accent-burp-accent"
                    />
                    {from} &rarr; {to}
                  </label>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeSet.type === 'case_modification' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Case Modification</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div className="space-y-2">
              <textarea
                value={activeSet.payloads}
                onChange={(e) => updateActive({ payloads: e.target.value })}
                placeholder="Base wordlist (one per line)"
                className="burp-input w-full text-xs font-mono h-20 resize-none"
              />
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Modification</label>
                <select
                  value={activeSet.caseModification}
                  onChange={(e) => updateActive({ caseModification: e.target.value as 'none' | 'lower' | 'upper' | 'proper' | 'toggle' })}
                  className="burp-input text-xs w-48"
                >
                  <option value="none">No change</option>
                  <option value="lower">to lower case</option>
                  <option value="upper">TO UPPER CASE</option>
                  <option value="proper">To Proper Case</option>
                  <option value="toggle">tO tOGGLE cASE</option>
                </select>
              </div>
            </div>
          </div>
        )}

        {activeSet.type === 'runtime_file' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Runtime File</h3>
              <span className="text-xs text-burp-text-muted">
                {activeSet.payloadFile ? `${activeSet.payloadFile.line_count.toLocaleString()} lines (${(activeSet.payloadFile.size_bytes / 1024 / 1024).toFixed(1)} MB)` : 'No file selected'}
              </span>
            </div>
            <p className="text-xs text-burp-text-muted mb-3">
              Reads payloads from a file on disk at runtime — the file is streamed line-by-line by the Go backend,
              never loaded into browser memory. Use this for large wordlists (rockyou, SecLists, etc.).
            </p>
            <div className="flex items-center gap-2 mb-3">
              <button
                onClick={async () => {
                  try {
                    const w = window as unknown as { go: { main: { App: { SelectPayloadFile: () => Promise<{ path: string; line_count: number; size_bytes: number; preview: string[] }> } } } }
                    const info = await w.go.main.App.SelectPayloadFile()
                    if (info && info.path) {
                      updateActive({ payloadFile: info })
                    }
                  } catch (e) {
                    console.error('Failed to select file:', e)
                  }
                }}
                className="burp-btn-accent text-xs py-1.5 flex items-center gap-1.5"
              >
                Select File
              </button>
              {activeSet.payloadFile && (
                <span className="text-xs font-mono text-burp-text truncate flex-1" title={activeSet.payloadFile.path}>
                  {activeSet.payloadFile.path}
                </span>
              )}
            </div>
            {activeSet.payloadFile && activeSet.payloadFile.preview.length > 0 && (
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Preview (first 10 lines)</label>
                <div className="bg-burp-bg border border-burp-border rounded p-2 text-xs font-mono text-burp-text max-h-32 overflow-y-auto">
                  {activeSet.payloadFile.preview.map((line, i) => (
                    <div key={i} className="py-0.5 text-[11px]">
                      <span className="text-burp-text-muted w-8 inline-block text-right mr-2">{i + 1}</span>
                      {line}
                    </div>
                  ))}
                  {activeSet.payloadFile.line_count > 10 && (
                    <div className="py-0.5 text-[11px] text-burp-text-muted italic">
                      ... and {(activeSet.payloadFile.line_count - 10).toLocaleString()} more lines
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {activeSet.type === 'character_frobber' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Character Frobber</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Base value</label>
              <input
                type="text"
                value={activeSet.frobberBaseValue}
                onChange={(e) => updateActive({ frobberBaseValue: e.target.value })}
                className="burp-input w-full text-xs font-mono"
                placeholder="Enter base string to frob"
              />
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              For each character position, generates a payload where that character is incremented by one. Useful for testing parser edge cases and off-by-one vulnerabilities.
            </p>
          </div>
        )}

        {activeSet.type === 'bit_flipper' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Bit Flipper</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Input format</label>
                <select
                  value={activeSet.bitFlipperFormat}
                  onChange={(e) => updateActive({ bitFlipperFormat: e.target.value as 'ascii' | 'hex' })}
                  className="burp-input text-xs w-36"
                >
                  <option value="ascii">ASCII / Raw</option>
                  <option value="hex">Hex</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Base value</label>
                <input
                  type="text"
                  value={activeSet.bitFlipperBaseValue}
                  onChange={(e) => updateActive({ bitFlipperBaseValue: e.target.value })}
                  className="burp-input w-full text-xs font-mono"
                  placeholder={activeSet.bitFlipperFormat === 'hex' ? 'deadbeef' : 'test'}
                />
              </div>
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              Flips each bit in the input one at a time. For N bytes, generates N&times;8 payloads. Effective for testing deserialization, cryptographic, and binary parsing logic.
            </p>
          </div>
        )}

        {activeSet.type === 'custom_iterator' && (() => {
          const positions = activeSet.iteratorPositions
          const addPosition = () => updateActive({ iteratorPositions: [...positions, { items: '', separator: ':' }] })
          const removePosition = (idx: number) => updateActive({ iteratorPositions: positions.filter((_, i) => i !== idx) })
          const updatePosition = (idx: number, updates: Partial<IteratorPosition>) => {
            const next = [...positions]
            next[idx] = { ...next[idx], ...updates }
            updateActive({ iteratorPositions: next })
          }
          return (
            <div>
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-burp-text-bright">Custom Iterator</h3>
                <span className="text-xs text-burp-text-muted">{payloadCount > 100000 ? `${payloadCount.toLocaleString()} (capped)` : `${payloadCount.toLocaleString()} payloads`}</span>
              </div>
              <div className="space-y-3">
                {positions.map((pos, idx) => (
                  <div key={idx} className="bg-burp-bg/50 rounded border border-burp-border/50 p-2 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold text-burp-text-bright">Position {idx + 1}</span>
                      <div className="flex items-center gap-2">
                        {idx > 0 && (
                          <div className="flex items-center gap-1">
                            <label className="text-[10px] text-burp-text-muted">Separator</label>
                            <input
                              type="text"
                              value={pos.separator}
                              onChange={(e) => updatePosition(idx, { separator: e.target.value })}
                              className="burp-input text-xs font-mono w-16 text-center"
                              placeholder=":"
                            />
                          </div>
                        )}
                        {positions.length > 1 && (
                          <button onClick={() => removePosition(idx)} className="text-burp-text-muted hover:text-burp-method-delete">
                            <X size={12} />
                          </button>
                        )}
                      </div>
                    </div>
                    <textarea
                      value={pos.items}
                      onChange={(e) => updatePosition(idx, { items: e.target.value })}
                      placeholder="Items (one per line)"
                      className="burp-input w-full text-xs font-mono h-16 resize-none"
                    />
                    <span className="text-[10px] text-burp-text-muted">{pos.items.split('\n').filter(Boolean).length} items</span>
                  </div>
                ))}
              </div>
              <button onClick={addPosition} className="burp-btn text-xs py-1 mt-2 flex items-center gap-1">
                <Plus size={12} /> Add Position
              </button>
              <p className="text-[10px] text-burp-text-muted mt-2">
                Generates all combinations across positions. Each position contributes its items joined by the separator to the next position.
              </p>
            </div>
          )
        })()}

        {activeSet.type === 'ecb_block_shuffler' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">ECB Block Shuffler</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount > 0 ? `${payloadCount.toLocaleString()} permutations` : 'Invalid input'}</span>
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Block size (bytes)</label>
                <select
                  value={activeSet.ecbBlockSize}
                  onChange={(e) => updateActive({ ecbBlockSize: Number(e.target.value) })}
                  className="burp-input text-xs w-24"
                >
                  <option value={8}>8</option>
                  <option value={16}>16</option>
                  <option value={32}>32</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Ciphertext (hex)</label>
                <textarea
                  value={activeSet.ecbBaseValue}
                  onChange={(e) => updateActive({ ecbBaseValue: e.target.value })}
                  className="burp-input w-full text-xs font-mono h-20 resize-none"
                  placeholder="Paste hex-encoded ciphertext..."
                />
              </div>
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              Splits hex ciphertext into blocks and generates all permutations. ECB mode encrypts each block independently — shuffling blocks can reveal structure in encrypted data. Max 10 blocks.
            </p>
          </div>
        )}

        {activeSet.type === 'extension_generated' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Extension-generated</h3>
              <span className="text-xs text-burp-text-muted">dynamic</span>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Generator script (JavaScript)</label>
              <textarea
                value={activeSet.extensionScript}
                onChange={(e) => updateActive({ extensionScript: e.target.value })}
                className="burp-input w-full text-xs font-mono h-40 resize-y"
                placeholder={'// Return an array of payload strings\nfunction generate() {\n  return ["payload1", "payload2"];\n}'}
                spellCheck={false}
              />
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              Define a <code className="text-burp-accent">generate()</code> function that returns an array of payloads. The script runs in an isolated worker with no access to the app or the network, and is stopped if it takes longer than {GENERATOR_TIMEOUT_MS / 1000} seconds.
            </p>
            {(() => {
              if (!activeSet.extensionScript.trim()) return null
              const res = generator.result
              if (!res) return <p className="text-xs text-burp-text-muted mt-1">Running…</p>
              return res.error
                ? <p className="text-xs text-burp-method-delete mt-1 font-mono break-all">{res.error}</p>
                : <p className="text-xs text-burp-text-muted mt-1">{res.payloads.length.toLocaleString()} payloads{res.payloads.length > 0 ? ` — first: ${res.payloads[0].slice(0, 60)}` : ''}</p>
            })()}
          </div>
        )}

        {activeSet.type === 'copy_other_payload' && (
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-burp-text-bright">Copy Other Payload</h3>
              <span className="text-xs text-burp-text-muted">mirrors set {activeSet.copyFromSet + 1}</span>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Copy from payload set</label>
              <select
                value={activeSet.copyFromSet}
                onChange={(e) => updateActive({ copyFromSet: Number(e.target.value) })}
                className="burp-input text-xs w-24"
              >
                {payloadSets.map((_, i) => (
                  <option key={i} value={i} disabled={i === activeIdx}>Set {i + 1}</option>
                ))}
              </select>
            </div>
            <p className="text-[10px] text-burp-text-muted mt-2">
              Copies the payload value from the specified position in Pitchfork/Cluster Bomb attacks. Useful when the same value must appear in multiple positions.
            </p>
          </div>
        )}

        {activeSet.type === 'illegal_unicode' && (() => {
          const ALL_UNICODE_ENCODINGS = [
            { value: 'overlong_utf8_2', label: 'Overlong UTF-8 (2-byte)' },
            { value: 'overlong_utf8_3', label: 'Overlong UTF-8 (3-byte)' },
            { value: 'overlong_utf8_4', label: 'Overlong UTF-8 (4-byte)' },
            { value: 'utf7', label: 'UTF-7' },
            { value: 'double_url', label: 'Double URL-encode' },
            { value: 'utf16_le', label: 'UTF-16 LE' },
            { value: 'utf16_be', label: 'UTF-16 BE' },
            { value: 'hex_entities', label: 'Hex HTML entities' },
            { value: 'decimal_entities', label: 'Decimal HTML entities' },
          ]
          return (
            <div>
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-burp-text-bright">Illegal Unicode</h3>
                <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
              </div>
              <div className="space-y-3">
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Base payloads (one per line)</label>
                  <textarea
                    value={activeSet.unicodeBasePayloads}
                    onChange={(e) => updateActive({ unicodeBasePayloads: e.target.value })}
                    className="burp-input w-full text-xs font-mono h-20 resize-none"
                    placeholder={'<script>alert(1)</script>\n../../../etc/passwd'}
                  />
                </div>
                <div>
                  <label className="block text-xs text-burp-text-muted mb-1">Encoding variants</label>
                  <div className="grid grid-cols-3 gap-1">
                    {ALL_UNICODE_ENCODINGS.map(enc => (
                      <label key={enc.value} className="flex items-center gap-1 text-xs text-burp-text cursor-pointer">
                        <input
                          type="checkbox"
                          checked={activeSet.unicodeEncodings.includes(enc.value)}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...activeSet.unicodeEncodings, enc.value]
                              : activeSet.unicodeEncodings.filter(v => v !== enc.value)
                            updateActive({ unicodeEncodings: next })
                          }}
                          className="accent-burp-accent"
                        />
                        {enc.label}
                      </label>
                    ))}
                  </div>
                </div>
              </div>
              <p className="text-[10px] text-burp-text-muted mt-2">
                Generates payloads using non-standard Unicode encodings to bypass WAF and input validation filters. Each base payload is re-encoded in every selected variant.
              </p>
            </div>
          )
        })()}
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Processing</h3>
        <div className="space-y-2">
          {activeSet.processingRules.map((rule, ruleIdx) => (
            <div key={ruleIdx} className="flex items-start gap-2 p-2 bg-burp-bg/50 rounded border border-burp-border/50">
              <select
                value={rule.type}
                onChange={(e) => {
                  const newType = e.target.value as ProcessingRuleConfig['type']
                  const defaults: Record<string, string> = {
                    prefix: '', suffix: '', match_replace: '', encode: 'base64',
                    decode: 'base64', hash: 'md5', skip_if_matches: '', url_encode: '',
                  }
                  updateProcessingRule(ruleIdx, { type: newType, value: defaults[newType] || '', matchPattern: '' })
                }}
                className="burp-input text-xs shrink-0 w-36"
              >
                {RULE_TYPES.map((rt) => (
                  <option key={rt.value} value={rt.value}>{rt.label}</option>
                ))}
              </select>

              <div className="flex-1 flex items-center gap-2 min-w-0">
                {(rule.type === 'prefix' || rule.type === 'suffix') && (
                  <input
                    type="text"
                    value={rule.value}
                    onChange={(e) => updateProcessingRule(ruleIdx, { value: e.target.value })}
                    className="burp-input text-xs flex-1"
                    placeholder={rule.type === 'prefix' ? 'Prefix text...' : 'Suffix text...'}
                  />
                )}

                {rule.type === 'match_replace' && (
                  <>
                    <input
                      type="text"
                      value={rule.matchPattern || ''}
                      onChange={(e) => updateProcessingRule(ruleIdx, { matchPattern: e.target.value })}
                      className="burp-input text-xs flex-1"
                      placeholder="Match pattern..."
                    />
                    <input
                      type="text"
                      value={rule.value}
                      onChange={(e) => updateProcessingRule(ruleIdx, { value: e.target.value })}
                      className="burp-input text-xs flex-1"
                      placeholder="Replace with..."
                    />
                  </>
                )}

                {(rule.type === 'encode' || rule.type === 'decode') && (
                  <select
                    value={rule.value}
                    onChange={(e) => updateProcessingRule(ruleIdx, { value: e.target.value })}
                    className="burp-input text-xs flex-1"
                  >
                    {ENCODE_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>{opt}</option>
                    ))}
                  </select>
                )}

                {rule.type === 'hash' && (
                  <select
                    value={rule.value}
                    onChange={(e) => updateProcessingRule(ruleIdx, { value: e.target.value })}
                    className="burp-input text-xs flex-1"
                  >
                    {HASH_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>{opt}</option>
                    ))}
                  </select>
                )}

                {rule.type === 'skip_if_matches' && (
                  <input
                    type="text"
                    value={rule.value}
                    onChange={(e) => updateProcessingRule(ruleIdx, { value: e.target.value })}
                    className="burp-input text-xs flex-1 font-mono"
                    placeholder="Regex pattern..."
                  />
                )}

                {rule.type === 'url_encode' && (
                  <span className="text-xs text-burp-text-muted">All special characters</span>
                )}
              </div>

              <button
                onClick={() => removeProcessingRule(ruleIdx)}
                className="text-burp-text-muted hover:text-burp-method-delete transition-colors shrink-0 p-0.5"
              >
                <X size={14} />
              </button>
            </div>
          ))}
        </div>

        <button onClick={addProcessingRule} className="burp-btn text-xs py-1 mt-2 flex items-center gap-1">
          <Plus size={12} />
          Add Rule
        </button>

        <div className="mt-3 pt-3 border-t border-burp-border/30 space-y-2">
          <label className="text-xs text-burp-text-muted">Quick shortcuts</label>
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

        <div className="mt-4">
          <h4 className="text-xs font-semibold text-burp-text-bright mb-2">Processed Payload Preview</h4>
          <div className="bg-burp-bg border border-burp-border rounded p-2 text-xs font-mono text-burp-text max-h-24 overflow-y-auto">
            {previewPayloads.length === 0 ? (
              <span className="text-burp-text-muted">Add payloads and processing rules to see preview</span>
            ) : (
              previewPayloads.map((p, i) => <div key={i} className="py-0.5">{p}</div>)
            )}
          </div>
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

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Grep &mdash; Extract</h3>
        <p className="text-[10px] text-burp-text-muted mb-2">
          Extract values from responses. Each extract appears as a column in the results table.
        </p>
        <div className="space-y-2">
          {activeSet.grepExtracts.map((extract, idx) => (
            <div key={idx} className="flex items-start gap-2 p-2 bg-burp-bg/50 rounded border border-burp-border/50">
              <div className="flex-1 grid grid-cols-4 gap-2 min-w-0">
                <input
                  type="text"
                  value={extract.name}
                  onChange={(e) => updateGrepExtract(idx, { name: e.target.value })}
                  className="burp-input text-xs"
                  placeholder="Column name..."
                />
                <input
                  type="text"
                  value={extract.pattern}
                  onChange={(e) => updateGrepExtract(idx, { pattern: e.target.value })}
                  className="burp-input text-xs font-mono col-span-2"
                  placeholder={extract.isRegex ? 'Regex pattern...' : 'String to find...'}
                />
                <div className="flex items-center gap-2">
                  <label className="flex items-center gap-1 text-[10px] text-burp-text-muted cursor-pointer whitespace-nowrap">
                    <input
                      type="checkbox"
                      checked={extract.isRegex}
                      onChange={(e) => updateGrepExtract(idx, { isRegex: e.target.checked })}
                      className="accent-burp-accent"
                    />
                    Regex
                  </label>
                  {extract.isRegex && (
                    <input
                      type="number"
                      min={0}
                      value={extract.group}
                      onChange={(e) => updateGrepExtract(idx, { group: Number(e.target.value) })}
                      className="burp-input text-xs w-12"
                      title="Capture group number"
                    />
                  )}
                </div>
              </div>
              <button
                onClick={() => removeGrepExtract(idx)}
                className="text-burp-text-muted hover:text-burp-method-delete transition-colors shrink-0 p-0.5"
              >
                <X size={14} />
              </button>
            </div>
          ))}
        </div>
        <button onClick={addGrepExtract} className="burp-btn text-xs py-1 mt-2 flex items-center gap-1">
          <Plus size={12} />
          Add Extract
        </button>
      </section>
    </div>
  )
}
