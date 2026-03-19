import { create } from 'zustand'
import { proxy } from '../../wailsjs/go/models'
import { StartIntruderAttack, StopIntruderAttack } from '../../wailsjs/go/main/App'
import { isWailsReady } from './wailsEnv'

export interface IntruderResult {
  index: number
  payload: string
  status: number
  error: string
  length: number
  duration_ms: number
  request?: string
  response?: string
  grep_matches?: Record<string, boolean>
  extracts?: Record<string, string>
}

export interface ProcessingRuleConfig {
  type: 'prefix' | 'suffix' | 'match_replace' | 'encode' | 'decode' | 'hash' | 'skip_if_matches' | 'url_encode'
  value: string
  matchPattern?: string
}

export interface GrepExtractConfig {
  name: string
  pattern: string
  isRegex: boolean
  group: number
}

export interface PayloadFileInfo {
  path: string
  line_count: number
  size_bytes: number
  preview: string[]
}

export interface PayloadSet {
  payloads: string
  type: 'list' | 'numbers' | 'dates' | 'bruteforce' | 'usernames' | 'null_payloads' | 'recursive_grep' | 'char_substitution' | 'case_modification' | 'runtime_file'
  payloadFile: PayloadFileInfo | null
  numberFrom: number
  numberTo: number
  numberStep: number
  numberFormat: 'decimal' | 'hex' | 'octal'
  numberMinLength: number
  dateFrom: string
  dateTo: string
  dateStep: number
  dateFormat: string
  bruteCharset: string
  bruteMinLength: number
  bruteMaxLength: number
  usernameFirst: string
  usernameLast: string
  nullCount: number
  urlEncode: boolean
  base64Encode: boolean
  recursiveGrepPattern: string
  charSubstitutions: Record<string, string>
  caseModification: 'none' | 'lower' | 'upper' | 'proper' | 'toggle'
  processingRules: ProcessingRuleConfig[]
  grepExtracts: GrepExtractConfig[]
}

interface IntruderStore {
  template: string
  payloadSets: PayloadSet[]
  activePayloadSetIndex: number
  attackType: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  concurrency: number
  grepMatch: string
  requestGroup: string[]
  attackId: string | null
  isRunning: boolean
  results: IntruderResult[]
  selectedResult: IntruderResult | null
  progress: number
  total: number
  error: string | null
  activeTab: 'positions' | 'payloads' | 'options' | 'results' | 'turbo'

  setTemplate: (template: string) => void
  setAttackType: (type: IntruderStore['attackType']) => void
  setConcurrency: (n: number) => void
  setGrepMatch: (grepMatch: string) => void
  setRequestGroup: (group: string[]) => void

  setActivePayloadSetIndex: (index: number) => void
  updatePayloadSet: (index: number, updates: Partial<PayloadSet>) => void
  syncPayloadSetCount: (positionCount: number) => void

  addResult: (result: IntruderResult) => void
  setSelectedResult: (result: IntruderResult | null) => void
  setActiveTab: (tab: IntruderStore['activeTab']) => void
  setError: (error: string | null) => void
  setIsRunning: (running: boolean) => void
  incrementProgress: () => void

  startAttack: () => Promise<void>
  stopAttack: () => Promise<void>

  saveAttack: (name: string) => void
  loadAttack: (name: string) => void
  listSavedAttacks: () => string[]
  deleteSavedAttack: (name: string) => void
}

const defaultPayloadSet = (): PayloadSet => ({
  payloads: 'admin\nroot\ntest\npassword\n123456\nguest',
  type: 'list',
  payloadFile: null,
  numberFrom: 1,
  numberTo: 100,
  numberStep: 1,
  numberFormat: 'decimal',
  numberMinLength: 0,
  dateFrom: '2024-01-01',
  dateTo: '2024-12-31',
  dateStep: 1,
  dateFormat: '2006-01-02',
  bruteCharset: 'abcdefghijklmnopqrstuvwxyz',
  bruteMinLength: 1,
  bruteMaxLength: 3,
  usernameFirst: '',
  usernameLast: '',
  nullCount: 10,
  urlEncode: false,
  base64Encode: false,
  recursiveGrepPattern: '',
  charSubstitutions: {},
  caseModification: 'none',
  processingRules: [],
  grepExtracts: [],
})

function formatGoDate(date: Date, fmt: string): string {
  const y = date.getFullYear()
  const m = date.getMonth() + 1
  const d = date.getDate()
  const tokens: [string, string][] = [
    ['2006', String(y)],
    ['01', String(m).padStart(2, '0')],
    ['02', String(d).padStart(2, '0')],
  ]
  let result = fmt
  const placeholders: string[] = []
  for (let i = 0; i < tokens.length; i++) {
    const ph = `\x00${i}\x00`
    placeholders.push(ph)
    result = result.replace(tokens[i][0], ph)
  }
  for (let i = 0; i < tokens.length; i++) {
    result = result.replace(placeholders[i], tokens[i][1])
  }
  return result
}

function generateCombinations(chars: string[], targetLen: number, current: string, results: string[], maxResults: number): void {
  if (results.length >= maxResults) return
  if (current.length === targetLen) {
    results.push(current)
    return
  }
  for (const c of chars) {
    if (results.length >= maxResults) return
    generateCombinations(chars, targetLen, current + c, results, maxResults)
  }
}

function generateUsernameVariants(first: string, last: string): string[] {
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

function buildPayloadList(set: PayloadSet): string[] {
  switch (set.type) {
    case 'runtime_file':
      return []
    case 'list':
      return set.payloads.split('\n').map((p) => p.trim()).filter(Boolean)
    case 'numbers': {
      const list: string[] = []
      if (set.numberStep <= 0) return list
      for (let i = set.numberFrom; i <= set.numberTo; i += set.numberStep) {
        let val: string
        if (set.numberFormat === 'hex') val = i.toString(16)
        else if (set.numberFormat === 'octal') val = i.toString(8)
        else val = String(i)
        if (set.numberMinLength > 0) val = val.padStart(set.numberMinLength, '0')
        list.push(val)
      }
      return list
    }
    case 'dates': {
      const list: string[] = []
      const from = new Date(set.dateFrom + 'T00:00:00')
      const to = new Date(set.dateTo + 'T00:00:00')
      if (isNaN(from.getTime()) || isNaN(to.getTime())) return list
      const stepMs = Math.max(1, set.dateStep) * 86400000
      for (let t = from.getTime(); t <= to.getTime(); t += stepMs) {
        list.push(formatGoDate(new Date(t), set.dateFormat))
      }
      return list
    }
    case 'bruteforce': {
      const list: string[] = []
      const chars = set.bruteCharset.split('')
      if (chars.length === 0) return list
      const maxResults = 100000
      for (let len = set.bruteMinLength; len <= set.bruteMaxLength; len++) {
        generateCombinations(chars, len, '', list, maxResults)
        if (list.length >= maxResults) break
      }
      return list
    }
    case 'usernames':
      return generateUsernameVariants(set.usernameFirst, set.usernameLast)
    case 'null_payloads':
      return Array(Math.max(0, set.nullCount)).fill('')
    case 'recursive_grep':
      return []
    case 'char_substitution': {
      const baseList = set.payloads.split('\n').map(p => p.trim()).filter(Boolean)
      const subs = Object.entries(set.charSubstitutions)
      if (subs.length === 0) return baseList
      const expanded: string[] = []
      for (const word of baseList) {
        expanded.push(word)
        let modified = word
        for (const [from, to] of subs) {
          modified = modified.split(from).join(to)
        }
        if (modified !== word) expanded.push(modified)
      }
      return expanded
    }
    case 'case_modification': {
      const baseList2 = set.payloads.split('\n').map(p => p.trim()).filter(Boolean)
      return baseList2.map(p => {
        switch (set.caseModification) {
          case 'lower': return p.toLowerCase()
          case 'upper': return p.toUpperCase()
          case 'proper': return p.replace(/\b\w/g, c => c.toUpperCase())
          case 'toggle': return Array.from(p).map(c => c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase()).join('')
          default: return p
        }
      })
    }
  }
}

function buildProcessor(set: PayloadSet): proxy.PayloadProcessor | undefined {
  const rules: proxy.ProcessingRule[] = []
  for (const rule of set.processingRules) {
    if (rule.type === 'match_replace') {
      rules.push(new proxy.ProcessingRule({ type: rule.type, value: JSON.stringify({ match: rule.matchPattern || '', replace: rule.value }) }))
    } else {
      rules.push(new proxy.ProcessingRule({ type: rule.type, value: rule.value }))
    }
  }
  if (set.urlEncode) {
    rules.push(new proxy.ProcessingRule({ type: 'url_encode', value: '' }))
  }
  if (set.base64Encode) {
    rules.push(new proxy.ProcessingRule({ type: 'encode', value: 'base64' }))
  }
  if (rules.length === 0) return undefined
  return new proxy.PayloadProcessor({ rules })
}

export const useIntruderStore = create<IntruderStore>((set, get) => ({
  template: 'GET /§path§ HTTP/1.1\r\nHost: §host§\r\nUser-Agent: PROTEUS/1.0\r\n\r\n',
  payloadSets: [defaultPayloadSet()],
  activePayloadSetIndex: 0,
  attackType: 'sniper',
  concurrency: 10,
  grepMatch: '',
  requestGroup: [],
  attackId: null,
  isRunning: false,
  results: [],
  selectedResult: null,
  progress: 0,
  total: 0,
  error: null,
  activeTab: 'positions',

  setTemplate: (template) => set({ template }),
  setAttackType: (type) => set({ attackType: type }),
  setConcurrency: (n) => set({ concurrency: n }),
  setGrepMatch: (grepMatch) => set({ grepMatch }),
  setRequestGroup: (group) => set({ requestGroup: group }),
  setActivePayloadSetIndex: (index) => set({ activePayloadSetIndex: index }),

  updatePayloadSet: (index, updates) =>
    set((state) => {
      const sets = [...state.payloadSets]
      if (index < sets.length) {
        sets[index] = { ...sets[index], ...updates }
      }
      return { payloadSets: sets }
    }),

  syncPayloadSetCount: (positionCount) =>
    set((state) => {
      const needed = Math.max(1, positionCount)
      const sets = [...state.payloadSets]
      while (sets.length < needed) {
        sets.push(defaultPayloadSet())
      }
      const activeIdx = Math.min(state.activePayloadSetIndex, needed - 1)
      return { payloadSets: sets.slice(0, needed), activePayloadSetIndex: activeIdx }
    }),

  addResult: (result) =>
    set((state) => ({
      results: [...state.results, result],
      progress: state.progress + 1,
    })),
  setSelectedResult: (result) => set({ selectedResult: result }),
  setActiveTab: (tab) => set({ activeTab: tab }),
  setError: (error) => set({ error }),
  setIsRunning: (running) => set({ isRunning: running, attackId: running ? get().attackId : null }),
  incrementProgress: () => set((state) => ({ progress: state.progress + 1 })),

  startAttack: async () => {
    if (!isWailsReady()) return
    const state = get()

    const useMultiSet = state.attackType === 'pitchfork' || state.attackType === 'cluster_bomb'

    const payloadSets: string[][] = []
    const processors: (proxy.PayloadProcessor | undefined)[] = []

    if (useMultiSet) {
      for (const ps of state.payloadSets) {
        payloadSets.push(buildPayloadList(ps))
        processors.push(buildProcessor(ps))
      }
    } else {
      const ps = state.payloadSets[0] || defaultPayloadSet()
      payloadSets.push(buildPayloadList(ps))
      processors.push(buildProcessor(ps))
    }

    const grepMatches: proxy.GrepMatch[] = []
    if (state.grepMatch.trim()) {
      for (const line of state.grepMatch.split('\n')) {
        const trimmed = line.trim()
        if (trimmed) {
          grepMatches.push(new proxy.GrepMatch({ pattern: trimmed, is_regex: false }))
        }
      }
    }

    const totalPayloads = payloadSets.reduce((sum, s) => sum + s.length, 0)

    const allExtracts: { name: string; pattern: string; is_regex: boolean; group: number }[] = []
    for (const ps of state.payloadSets) {
      for (const ge of ps.grepExtracts) {
        if (ge.name && ge.pattern) {
          allExtracts.push({ name: ge.name, pattern: ge.pattern, is_regex: ge.isRegex, group: ge.group })
        }
      }
    }

    const payloadFiles: string[] = []
    for (const ps of state.payloadSets) {
      if (ps.type === 'runtime_file' && ps.payloadFile) {
        payloadFiles.push(ps.payloadFile.path)
      }
    }

    const cfg = new proxy.IntruderConfig({
      template: state.template,
      payloads: payloadSets[0] || [],
      payload_sets: useMultiSet ? payloadSets : undefined,
      payload_files: payloadFiles.length > 0 ? payloadFiles : undefined,
      attack_type: state.attackType,
      concurrency: state.concurrency,
      processor: processors[0],
      processors: useMultiSet ? processors.filter((p): p is proxy.PayloadProcessor => p !== undefined) : undefined,
      grep_matches: grepMatches.length > 0 ? grepMatches : undefined,
      request_group: state.requestGroup.length > 0 ? state.requestGroup : undefined,
    })

    if (allExtracts.length > 0) {
      Object.assign(cfg, { grep_extracts: allExtracts })
    }

    try {
      set({ isRunning: true, results: [], progress: 0, total: totalPayloads, error: null, activeTab: 'results' })
      const attackId = await StartIntruderAttack(cfg)
      set({ attackId })
    } catch (e) {
      set({ isRunning: false, error: String(e) })
    }
  },

  stopAttack: async () => {
    if (!isWailsReady()) return
    const { attackId } = get()
    if (!attackId) return
    try {
      await StopIntruderAttack(attackId)
      set({ isRunning: false })
    } catch (e) {
      set({ error: String(e), isRunning: false })
    }
  },

  saveAttack: (name) => {
    const state = get()
    const config = {
      template: state.template,
      attackType: state.attackType,
      payloadSets: state.payloadSets,
      grepMatch: state.grepMatch,
      concurrency: state.concurrency,
    }
    const saved = JSON.parse(localStorage.getItem('proteus-saved-attacks') || '{}') as Record<string, typeof config>
    saved[name] = config
    localStorage.setItem('proteus-saved-attacks', JSON.stringify(saved))
  },
  loadAttack: (name) => {
    const saved = JSON.parse(localStorage.getItem('proteus-saved-attacks') || '{}') as Record<string, {
      template: string
      attackType: IntruderStore['attackType']
      payloadSets: PayloadSet[]
      grepMatch: string
      concurrency: number
    }>
    if (saved[name]) set(saved[name])
  },
  listSavedAttacks: () => Object.keys(JSON.parse(localStorage.getItem('proteus-saved-attacks') || '{}') as Record<string, unknown>),
  deleteSavedAttack: (name) => {
    const saved = JSON.parse(localStorage.getItem('proteus-saved-attacks') || '{}') as Record<string, unknown>
    delete saved[name]
    localStorage.setItem('proteus-saved-attacks', JSON.stringify(saved))
  },
}))
