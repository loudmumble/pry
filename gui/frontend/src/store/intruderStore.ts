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

export interface GrepMatchConfig {
  id: string
  pattern: string
  isRegex: boolean
  enabled: boolean
}

export interface CustomHeader {
  id: string
  name: string
  value: string
  enabled: boolean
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
  scheme: 'http' | 'https'
  payloadSets: PayloadSet[]
  activePayloadSetIndex: number
  attackType: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  concurrency: number
  throttleMs: number
  timeout: number
  followRedirects: boolean
  maxRedirects: number
  grepMatch: string
  grepMatchLines: GrepMatchConfig[]
  grepExtracts: GrepExtractConfig[]
  customHeaders: CustomHeader[]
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
  setScheme: (scheme: 'http' | 'https') => void
  /** Set template from an external request (e.g., "Send to Intruder") and auto-detect positions. */
  setTemplateFromRequest: (rawRequest: string, scheme?: 'http' | 'https') => void
  setAttackType: (type: IntruderStore['attackType']) => void
  setConcurrency: (n: number) => void
  setThrottleMs: (ms: number) => void
  setTimeout: (ms: number) => void
  setFollowRedirects: (v: boolean) => void
  setMaxRedirects: (n: number) => void
  setGrepMatch: (grepMatch: string) => void
  setGrepMatchLines: (lines: GrepMatchConfig[]) => void
  setGrepExtracts: (extracts: GrepExtractConfig[]) => void
  setCustomHeaders: (headers: CustomHeader[]) => void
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

/**
 * Auto-detect and mark injectable positions in a raw HTTP request.
 * Marks: query string params, URL-encoded POST body params, JSON values (leaf strings),
 * Cookie header values. Uses §value§ notation.
 */
export function autoMarkPositions(raw: string): string {
  const lines = raw.split(/\r?\n/)
  const headerEnd = lines.findIndex((l) => l.trim() === '')
  const headerLines = headerEnd >= 0 ? lines.slice(0, headerEnd) : lines
  const bodyLines = headerEnd >= 0 ? lines.slice(headerEnd + 1) : []
  const body = bodyLines.join('\n')

  let requestLine = headerLines[0] || ''

  // Mark query string parameters in the request line
  const qIdx = requestLine.indexOf('?')
  if (qIdx !== -1) {
    const beforeQ = requestLine.substring(0, qIdx + 1)
    const afterQ = requestLine.substring(qIdx + 1)
    const spaceIdx = afterQ.indexOf(' ')
    const queryStr = spaceIdx !== -1 ? afterQ.substring(0, spaceIdx) : afterQ
    const rest = spaceIdx !== -1 ? afterQ.substring(spaceIdx) : ''
    const markedQuery = queryStr.replace(/=([^&\s]+)/g, '=§$1§')
    requestLine = beforeQ + markedQuery + rest
  }

  const processedHeaders = headerLines.slice(1).map((line) => {
    // Mark Cookie header values
    if (/^cookie:/i.test(line)) {
      return line.replace(/=([^;]+)/g, '=§$1§')
    }
    return line
  })

  let markedBody = body
  if (body.trim()) {
    const ct = headerLines.find((l) => /^content-type:/i.test(l)) || ''
    if (/application\/x-www-form-urlencoded/i.test(ct)) {
      markedBody = body.replace(/=([^&\r\n]+)/g, '=§$1§')
    } else if (/application\/json/i.test(ct)) {
      // Mark JSON string values only
      markedBody = body.replace(/"([^"]+)"\s*:\s*"([^"]+)"/g, '"$1": "§$2§"')
    } else if (body.includes('=') && !body.includes('{')) {
      // Heuristic: looks like form data even without Content-Type
      markedBody = body.replace(/=([^&\r\n]+)/g, '=§$1§')
    }
  }

  const rebuiltLines = [requestLine, ...processedHeaders]
  const rebuiltHeaders = rebuiltLines.join('\r\n')
  if (markedBody.trim()) {
    return rebuiltHeaders + '\r\n\r\n' + markedBody
  }
  return rebuiltHeaders + '\r\n\r\n'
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

const DEFAULT_TEMPLATE = [
  'GET / HTTP/1.1',
  'Host: example.com',
  'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36',
  'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
  'Accept-Language: en-US,en;q=0.5',
  'Accept-Encoding: gzip, deflate',
  'Connection: close',
  '',
  '',
].join('\r\n')

export const useIntruderStore = create<IntruderStore>((set, get) => ({
  template: DEFAULT_TEMPLATE,
  scheme: 'https',
  payloadSets: [defaultPayloadSet()],
  activePayloadSetIndex: 0,
  attackType: 'sniper',
  concurrency: 10,
  throttleMs: 0,
  timeout: 30000,
  followRedirects: true,
  maxRedirects: 10,
  grepMatch: '',
  grepMatchLines: [],
  grepExtracts: [],
  customHeaders: [],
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
  setScheme: (scheme) => set({ scheme }),
  setTemplateFromRequest: (rawRequest, scheme) => {
    // Mark injectable parameters automatically using heuristics:
    // query params, POST body params, cookie values, common header values.
    const marked = autoMarkPositions(rawRequest)
    const count = (marked.match(/§/g) || []).length / 2
    const state = get()
    const needed = Math.max(1, count)
    const sets = [...state.payloadSets]
    while (sets.length < needed) sets.push(defaultPayloadSet())
    const update: Partial<IntruderStore> = { template: marked, payloadSets: sets.slice(0, needed), activePayloadSetIndex: 0 }
    if (scheme) update.scheme = scheme
    set(update as IntruderStore)
  },
  setAttackType: (type) => set({ attackType: type }),
  setConcurrency: (n) => set({ concurrency: n }),
  setThrottleMs: (ms) => set({ throttleMs: ms }),
  setTimeout: (ms) => set({ timeout: ms }),
  setFollowRedirects: (v) => set({ followRedirects: v }),
  setMaxRedirects: (n) => set({ maxRedirects: n }),
  setGrepMatch: (grepMatch) => set({ grepMatch }),
  setGrepMatchLines: (lines) => set({ grepMatchLines: lines }),
  setGrepExtracts: (extracts) => set({ grepExtracts: extracts }),
  setCustomHeaders: (headers) => set({ customHeaders: headers }),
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
    // Structured grep match lines (from Options tab)
    for (const gm of state.grepMatchLines) {
      if (gm.enabled && gm.pattern.trim()) {
        grepMatches.push(new proxy.GrepMatch({ pattern: gm.pattern.trim(), is_regex: gm.isRegex }))
      }
    }
    // Legacy plain-text grep match field
    if (state.grepMatch.trim() && grepMatches.length === 0) {
      for (const line of state.grepMatch.split('\n')) {
        const trimmed = line.trim()
        if (trimmed) {
          grepMatches.push(new proxy.GrepMatch({ pattern: trimmed, is_regex: false }))
        }
      }
    }

    const totalPayloads = payloadSets.reduce((sum, s) => sum + s.length, 0)

    const allExtracts: { name: string; pattern: string; is_regex: boolean; group: number }[] = []
    // Store-level grep extracts (from Options tab)
    for (const ge of state.grepExtracts) {
      if (ge.name && ge.pattern) {
        allExtracts.push({ name: ge.name, pattern: ge.pattern, is_regex: ge.isRegex, group: ge.group })
      }
    }
    // Per-payload-set grep extracts (legacy)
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
    if (state.scheme) {
      Object.assign(cfg, { scheme: state.scheme })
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
      scheme: state.scheme,
      attackType: state.attackType,
      payloadSets: state.payloadSets,
      grepMatch: state.grepMatch,
      grepMatchLines: state.grepMatchLines,
      grepExtracts: state.grepExtracts,
      customHeaders: state.customHeaders,
      concurrency: state.concurrency,
      throttleMs: state.throttleMs,
      timeout: state.timeout,
      followRedirects: state.followRedirects,
      maxRedirects: state.maxRedirects,
      requestGroup: state.requestGroup,
    }
    const saved = JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, typeof config>
    saved[name] = config
    localStorage.setItem('pry-saved-attacks', JSON.stringify(saved))
  },
  loadAttack: (name) => {
    type SavedConfig = {
      template?: string
      scheme?: 'http' | 'https'
      attackType?: IntruderStore['attackType']
      payloadSets?: PayloadSet[]
      grepMatch?: string
      grepMatchLines?: GrepMatchConfig[]
      grepExtracts?: GrepExtractConfig[]
      customHeaders?: CustomHeader[]
      concurrency?: number
      throttleMs?: number
      timeout?: number
      followRedirects?: boolean
      maxRedirects?: number
      requestGroup?: string[]
    }
    const saved = JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, SavedConfig>
    const cfg = saved[name]
    if (!cfg) return
    set({
      ...(cfg.template !== undefined && { template: cfg.template }),
      ...(cfg.scheme !== undefined && { scheme: cfg.scheme }),
      ...(cfg.attackType !== undefined && { attackType: cfg.attackType }),
      ...(cfg.payloadSets !== undefined && { payloadSets: cfg.payloadSets }),
      ...(cfg.grepMatch !== undefined && { grepMatch: cfg.grepMatch }),
      ...(cfg.grepMatchLines !== undefined && { grepMatchLines: cfg.grepMatchLines }),
      ...(cfg.grepExtracts !== undefined && { grepExtracts: cfg.grepExtracts }),
      ...(cfg.customHeaders !== undefined && { customHeaders: cfg.customHeaders }),
      ...(cfg.concurrency !== undefined && { concurrency: cfg.concurrency }),
      ...(cfg.throttleMs !== undefined && { throttleMs: cfg.throttleMs }),
      ...(cfg.timeout !== undefined && { timeout: cfg.timeout }),
      ...(cfg.followRedirects !== undefined && { followRedirects: cfg.followRedirects }),
      ...(cfg.maxRedirects !== undefined && { maxRedirects: cfg.maxRedirects }),
      ...(cfg.requestGroup !== undefined && { requestGroup: cfg.requestGroup }),
    })
  },
  listSavedAttacks: () => Object.keys(JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, unknown>),
  deleteSavedAttack: (name) => {
    const saved = JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, unknown>
    delete saved[name]
    localStorage.setItem('pry-saved-attacks', JSON.stringify(saved))
  },
}))
