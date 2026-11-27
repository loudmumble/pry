import { MAX_GENERATED_PAYLOADS, payloadLines, numberRange } from '../utils/payloadGen'
import { runGeneratorScript, cachedGeneratorResult } from '../utils/sandbox'
import { useToastStore } from './toastStore'
import { create } from 'zustand'
import { proxy } from '../../wailsjs/go/models'
import { StartIntruderAttack, StopIntruderAttack, GetIntruderResult, CleanupIntruderResults } from '../../wailsjs/go/main/App'
import { isWailsReady } from './wailsEnv'

export interface IntruderResult {
  id: number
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
  useOffsets: boolean
  startOffset: number
  endOffset: number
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

export type PayloadType =
  | 'list' | 'numbers' | 'dates' | 'bruteforce' | 'usernames'
  | 'null_payloads' | 'recursive_grep' | 'char_substitution'
  | 'case_modification' | 'runtime_file'
  | 'character_frobber' | 'bit_flipper' | 'custom_iterator'
  | 'ecb_block_shuffler' | 'extension_generated' | 'copy_other_payload'
  | 'illegal_unicode'

export interface IteratorPosition {
  items: string
  separator: string
}

export interface PayloadSet {
  payloads: string
  type: PayloadType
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
  /** Payload for the first request, before any response exists to extract from. */
  recursiveGrepInitial: string
  /** Capture group to take as the next payload (0 = whole match). */
  recursiveGrepGroup: number
  /** Stop after this many requests. */
  recursiveGrepMaxRequests: number
  charSubstitutions: Record<string, string>
  caseModification: 'none' | 'lower' | 'upper' | 'proper' | 'toggle'
  processingRules: ProcessingRuleConfig[]
  grepExtracts: GrepExtractConfig[]
  // Character Frobber
  frobberBaseValue: string
  // Bit Flipper
  bitFlipperBaseValue: string
  bitFlipperFormat: 'ascii' | 'hex'
  // Custom Iterator
  iteratorPositions: IteratorPosition[]
  // ECB Block Shuffler
  ecbBaseValue: string
  ecbBlockSize: number
  // Extension-generated
  extensionScript: string
  // Copy Other Payload
  copyFromSet: number
  // Illegal Unicode
  unicodeBasePayloads: string
  unicodeEncodings: string[]
}

interface IntruderStore {
  template: string
  scheme: 'http' | 'https'
  targetHost: string  // TCP connection target — independent of Host header in template
  targetPort: number
  payloadSets: PayloadSet[]
  activePayloadSetIndex: number
  attackType: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  concurrency: number
  rawMode: boolean
  throttleMs: number
  timeout: number
  followRedirects: boolean
  maxRedirects: number
  // Resource Pool
  resourcePoolEnabled: boolean
  resourcePoolMaxConcurrency: number
  resourcePoolRequestDelay: number
  resourcePoolDelayIncrement: number
  resourcePoolRandomDelay: boolean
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
  activeTab: 'positions' | 'payloads' | 'options' | 'results' | 'turbo' | 'ws'

  setTemplate: (template: string) => void
  setTemplatePath: (path: string) => void
  setScheme: (scheme: 'http' | 'https') => void
  setTargetHost: (host: string) => void
  setTargetPort: (port: number) => void
  setTemplateFromRequest: (rawRequest: string, scheme?: 'http' | 'https') => void
  setAttackType: (type: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb') => void
  setConcurrency: (n: number) => void
  setRawMode: (b: boolean) => void
  setThrottleMs: (ms: number) => void
  setTimeout: (ms: number) => void
  setFollowRedirects: (v: boolean) => void
  setMaxRedirects: (n: number) => void
  setResourcePoolEnabled: (v: boolean) => void
  setResourcePoolMaxConcurrency: (n: number) => void
  setResourcePoolRequestDelay: (n: number) => void
  setResourcePoolDelayIncrement: (n: number) => void
  setResourcePoolRandomDelay: (v: boolean) => void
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
  fetchResultDetail: (attackId: string, resultId: number) => Promise<void>
  setActiveTab: (tab: 'positions' | 'payloads' | 'options' | 'results' | 'turbo' | 'ws') => void
  setError: (error: string | null) => void
  setIsRunning: (running: boolean) => void
  incrementProgress: () => void
  startAttack: () => Promise<void>
  stopAttack: () => Promise<void>
  saveAttack: (name: string) => void
  loadAttack: (name: string) => void
  listSavedAttacks: () => Promise<string[]>
  deleteSavedAttack: (name: string) => void
  loadAttacksFromProject: () => Promise<void>
  loadResultsFromProject: (attackId: string) => Promise<void>
}

type AttackType = 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'

interface IntruderAttackConfig {
  template: string
  attack_type: AttackType
}

interface IntruderGoApp {
  LoadIntruderAttacks?: () => Promise<Record<string, IntruderAttackConfig>>
  LoadIntruderResults?: (attackId: string) => Promise<IntruderResult[]>
}

function getIntruderGoApp(): IntruderGoApp {
  if (typeof window === 'undefined') return {}
  const w = window as unknown as { go?: { main?: { App?: unknown } } }
  return (w.go?.main?.App ?? {}) as IntruderGoApp
}

const defaultPayloadSet = (): PayloadSet => ({
  payloads: '',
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
  recursiveGrepInitial: '',
  recursiveGrepGroup: 1,
  recursiveGrepMaxRequests: 100,
  charSubstitutions: {},
  caseModification: 'none',
  processingRules: [],
  grepExtracts: [],
  // Character Frobber
  frobberBaseValue: '',
  // Bit Flipper
  bitFlipperBaseValue: '',
  bitFlipperFormat: 'ascii',
  // Custom Iterator
  iteratorPositions: [{ items: '', separator: '' }],
  // ECB Block Shuffler
  ecbBaseValue: '',
  ecbBlockSize: 16,
  // Extension-generated
  extensionScript: '',
  // Copy Other Payload
  copyFromSet: 0,
  // Illegal Unicode
  unicodeBasePayloads: '',
  unicodeEncodings: ['overlong_utf8_2', 'overlong_utf8_3', 'utf7', 'double_url'],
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

function generateCharacterFrobber(base: string): string[] {
  if (!base) return []
  const results: string[] = []
  for (let i = 0; i < base.length; i++) {
    const chars = base.split('')
    chars[i] = String.fromCharCode(base.charCodeAt(i) + 1)
    results.push(chars.join(''))
  }
  return results
}

function generateBitFlipper(base: string, format: 'ascii' | 'hex'): string[] {
  let bytes: number[]
  if (format === 'hex') {
    const hex = base.replace(/\s/g, '')
    bytes = []
    for (let i = 0; i < hex.length; i += 2) {
      bytes.push(parseInt(hex.substring(i, i + 2), 16) || 0)
    }
  } else {
    bytes = Array.from(base).map(c => c.charCodeAt(0))
  }
  if (bytes.length === 0) return []
  const results: string[] = []
  for (let byteIdx = 0; byteIdx < bytes.length; byteIdx++) {
    for (let bit = 0; bit < 8; bit++) {
      const flipped = [...bytes]
      flipped[byteIdx] = flipped[byteIdx] ^ (1 << bit)
      if (format === 'hex') {
        results.push(flipped.map(b => b.toString(16).padStart(2, '0')).join(''))
      } else {
        results.push(flipped.map(b => String.fromCharCode(b)).join(''))
      }
    }
  }
  return results
}

function generateCustomIterator(positions: IteratorPosition[]): string[] {
  if (positions.length === 0) return []
  const lists = positions.map(p => p.items.split('\n').map(s => s.trim()).filter(Boolean))
  if (lists.some(l => l.length === 0)) return []

  const results: string[] = []
  const maxResults = 100000

  function combine(depth: number, current: string) {
    if (results.length >= maxResults) return
    if (depth === lists.length) {
      results.push(current)
      return
    }
    const sep = depth > 0 ? positions[depth].separator : ''
    for (const item of lists[depth]) {
      if (results.length >= maxResults) return
      combine(depth + 1, depth === 0 ? item : current + sep + item)
    }
  }
  combine(0, '')
  return results
}

function generateEcbBlockShuffler(baseHex: string, blockSize: number): string[] {
  const hex = baseHex.replace(/\s/g, '')
  const bytesPerBlock = blockSize
  const charsPerBlock = bytesPerBlock * 2
  if (hex.length === 0 || hex.length % charsPerBlock !== 0) return []

  const blocks: string[] = []
  for (let i = 0; i < hex.length; i += charsPerBlock) {
    blocks.push(hex.substring(i, i + charsPerBlock))
  }
  if (blocks.length < 2 || blocks.length > 10) return blocks.length < 2 ? [] : [hex]

  const results: string[] = []
  const maxResults = 10000

  function permute(arr: string[], start: number) {
    if (results.length >= maxResults) return
    if (start === arr.length) {
      results.push(arr.join(''))
      return
    }
    for (let i = start; i < arr.length; i++) {
      if (results.length >= maxResults) return
      ;[arr[start], arr[i]] = [arr[i], arr[start]]
      permute([...arr], start + 1)
    }
  }
  permute(blocks, 0)
  return results
}

function generateIllegalUnicode(basePayloads: string, encodings: string[]): string[] {
  const bases = basePayloads.split('\n').map(s => s.trim()).filter(Boolean)
  if (bases.length === 0 || encodings.length === 0) return []
  const results: string[] = []

  for (const base of bases) {
    for (const enc of encodings) {
      switch (enc) {
        case 'overlong_utf8_2':
          // 2-byte overlong encoding of ASCII chars
          results.push(Array.from(base).map(c => {
            const cp = c.charCodeAt(0)
            if (cp < 0x80) return String.fromCharCode(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F))
            return c
          }).join(''))
          break
        case 'overlong_utf8_3':
          // 3-byte overlong encoding of ASCII chars
          results.push(Array.from(base).map(c => {
            const cp = c.charCodeAt(0)
            if (cp < 0x80) return String.fromCharCode(0xE0, 0x80 | (cp >> 6), 0x80 | (cp & 0x3F))
            return c
          }).join(''))
          break
        case 'overlong_utf8_4':
          // 4-byte overlong encoding
          results.push(Array.from(base).map(c => {
            const cp = c.charCodeAt(0)
            if (cp < 0x80) return String.fromCharCode(0xF0, 0x80, 0x80 | (cp >> 6), 0x80 | (cp & 0x3F))
            return c
          }).join(''))
          break
        case 'utf7':
          // UTF-7 encoding: +<base64>-
          results.push('+' + btoa(Array.from(base).map(c => String.fromCharCode(0, c.charCodeAt(0))).join('')) + '-')
          break
        case 'double_url':
          results.push(Array.from(base).map(c => '%25' + c.charCodeAt(0).toString(16).padStart(2, '0')).join(''))
          break
        case 'utf16_le':
          results.push(Array.from(base).map(c => {
            const cp = c.charCodeAt(0)
            return String.fromCharCode(cp & 0xFF, (cp >> 8) & 0xFF)
          }).join(''))
          break
        case 'utf16_be':
          results.push(Array.from(base).map(c => {
            const cp = c.charCodeAt(0)
            return String.fromCharCode((cp >> 8) & 0xFF, cp & 0xFF)
          }).join(''))
          break
        case 'hex_entities':
          results.push(Array.from(base).map(c => '&#x' + c.charCodeAt(0).toString(16) + ';').join(''))
          break
        case 'decimal_entities':
          results.push(Array.from(base).map(c => '&#' + c.charCodeAt(0) + ';').join(''))
          break
      }
    }
  }
  return results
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

export { MAX_GENERATED_PAYLOADS, payloadLines }

export function buildPayloadList(set: PayloadSet): string[] {
  switch (set.type) {
    case 'runtime_file':
      return []
    case 'list':
      return payloadLines(set.payloads)
    case 'numbers':
      return numberRange(set.numberFrom, set.numberTo, set.numberStep, set.numberFormat, set.numberMinLength)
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
      const baseList = payloadLines(set.payloads)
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
      const baseList2 = payloadLines(set.payloads)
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
    case 'character_frobber':
      return generateCharacterFrobber(set.frobberBaseValue)
    case 'bit_flipper':
      return generateBitFlipper(set.bitFlipperBaseValue, set.bitFlipperFormat)
    case 'custom_iterator':
      return generateCustomIterator(set.iteratorPositions)
    case 'ecb_block_shuffler':
      return generateEcbBlockShuffler(set.ecbBaseValue, set.ecbBlockSize)
    case 'extension_generated':
      // The script runs in the sandbox worker; startAttack awaits it first.
      return cachedGeneratorResult(set.extensionScript)?.payloads ?? []
    case 'copy_other_payload':
      return [] // Resolved at attack time via resolveCopyPayload
    case 'illegal_unicode':
      return generateIllegalUnicode(set.unicodeBasePayloads, set.unicodeEncodings)
    default:
      return []
  }
}

/**
 * Auto-detect and mark injectable positions in a raw HTTP request.
 * Marks: query string params, URL-encoded POST body params, JSON values (leaf strings),
 * Cookie header values. Uses §value§ notation.
 */
export function autoMarkPositions(raw: string): string {
  const headerEndRN = raw.indexOf('\r\n\r\n')
  const headerEndN = raw.indexOf('\n\n')
  let boundaryIdx = -1
  let bodyStart = -1
  if (headerEndRN !== -1 && (headerEndN === -1 || headerEndRN < headerEndN)) {
    boundaryIdx = headerEndRN
    bodyStart = headerEndRN + 4
  } else if (headerEndN !== -1) {
    boundaryIdx = headerEndN
    bodyStart = headerEndN + 2
  }

  const headerRaw = boundaryIdx !== -1 ? raw.substring(0, boundaryIdx) : raw
  const body = bodyStart !== -1 ? raw.substring(bodyStart) : ''
  const headerLines = headerRaw.split(/\r?\n/)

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
  targetHost: 'example.com',
  targetPort: 443,
  payloadSets: [defaultPayloadSet()],
  activePayloadSetIndex: 0,
  attackType: 'sniper',
  concurrency: 10,
  rawMode: true,
  throttleMs: 0,
  timeout: 30000,
  followRedirects: true,
  maxRedirects: 10,
  resourcePoolEnabled: false,
  resourcePoolMaxConcurrency: 10,
  resourcePoolRequestDelay: 0,
  resourcePoolDelayIncrement: 0,
  resourcePoolRandomDelay: false,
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

  setTemplate: (template: string) => set({ template }),
  setTemplatePath: (newPath: string) => set((state) => {
    const firstLineEnd = state.template.indexOf('\n')
    const firstLine = firstLineEnd === -1 ? state.template : state.template.substring(0, firstLineEnd)
    const rest = firstLineEnd === -1 ? '' : state.template.substring(firstLineEnd)
    const parts = firstLine.split(' ')
    if (parts.length >= 2) {
      parts[1] = newPath
      return { template: parts.join(' ') + rest }
    }
    return { template: state.template }
  }),
  setScheme: (scheme: 'http' | 'https') => set({ scheme }),
  setTargetHost: (host: string) => set({ targetHost: host }),
  setTargetPort: (port: number) => set({ targetPort: port }),
  setTemplateFromRequest: (rawRequest: string, scheme?: 'http' | 'https') => {
    const count = (rawRequest.match(/§/g) || []).length / 2
    const state = get()
    const needed = Math.max(1, count)
    const sets = [...state.payloadSets]
    while (sets.length < needed) sets.push(defaultPayloadSet())
    const update: Partial<IntruderStore> = { template: rawRequest, payloadSets: sets.slice(0, needed), activePayloadSetIndex: 0 }
    if (scheme) update.scheme = scheme
    // Extract target host from Host header for the TCP target (user can change independently later)
    const hostMatch = rawRequest.match(/Host:\s*([^\r\n]+)/i)
    if (hostMatch) {
      const hostVal = hostMatch[1].trim()
      const colonIdx = hostVal.lastIndexOf(':')
      if (colonIdx > 0 && /^\d+$/.test(hostVal.slice(colonIdx + 1))) {
        update.targetHost = hostVal.slice(0, colonIdx)
        update.targetPort = parseInt(hostVal.slice(colonIdx + 1))
      } else {
        update.targetHost = hostVal
        update.targetPort = scheme === 'https' ? 443 : 80
      }
    }
    set(update as IntruderStore)
  },
  setAttackType: (type: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb') => set({ attackType: type }),
  setConcurrency: (n: number) => set({ concurrency: n }),
  setRawMode: (b: boolean) => set({ rawMode: b }),
  setThrottleMs: (ms: number) => set({ throttleMs: ms }),
  setTimeout: (ms: number) => set({ timeout: ms }),
  setFollowRedirects: (v: boolean) => set({ followRedirects: v }),
  setMaxRedirects: (n: number) => set({ maxRedirects: n }),
  setResourcePoolEnabled: (v: boolean) => set({ resourcePoolEnabled: v }),
  setResourcePoolMaxConcurrency: (n: number) => set({ resourcePoolMaxConcurrency: n }),
  setResourcePoolRequestDelay: (n: number) => set({ resourcePoolRequestDelay: n }),
  setResourcePoolDelayIncrement: (n: number) => set({ resourcePoolDelayIncrement: n }),
  setResourcePoolRandomDelay: (v: boolean) => set({ resourcePoolRandomDelay: v }),
  setGrepMatch: (grepMatch: string) => set({ grepMatch }),
  setGrepMatchLines: (lines: GrepMatchConfig[]) => set({ grepMatchLines: lines }),
  setGrepExtracts: (extracts: GrepExtractConfig[]) => set({ grepExtracts: extracts }),
  setCustomHeaders: (headers: CustomHeader[]) => set({ customHeaders: headers }),
  setRequestGroup: (group: string[]) => set({ requestGroup: group }),
  setActivePayloadSetIndex: (index: number) => set({ activePayloadSetIndex: index }),

  updatePayloadSet: (index: number, updates: Partial<PayloadSet>) =>
    set((state) => {
      const sets = [...state.payloadSets]
      if (index < sets.length) {
        sets[index] = { ...sets[index], ...updates }
      }
      return { payloadSets: sets }
    }),

  syncPayloadSetCount: (positionCount: number) =>
    set((state) => {
      const needed = Math.max(1, positionCount)
      const sets = [...state.payloadSets]
      while (sets.length < needed) {
        sets.push(defaultPayloadSet())
      }
      const activeIdx = Math.min(state.activePayloadSetIndex, needed - 1)
      return { payloadSets: sets.slice(0, needed), activePayloadSetIndex: activeIdx }
    }),

  addResult: (result: IntruderResult) =>
    set((state) => ({
      results: [...state.results, result],
      progress: state.progress + 1,
    })),
  setSelectedResult: (result: IntruderResult | null) => set({ selectedResult: result }),
  fetchResultDetail: async (attackId: string, resultId: number) => {
    if (!isWailsReady()) return
    try {
      const full = await GetIntruderResult(attackId, resultId)
      // Always resolve to a defined request so the detail pane never spins
      // forever — when a row's full detail was evicted (FIFO retention cap on
      // very large attacks), show an explanatory note instead.
      const request = full?.request ??
        '(Request/response detail was not retained — this attack exceeded the in-memory retention limit. Re-run a smaller attack to inspect every row.)'
      const response = full?.response ?? ''
      set((state) => ({
        selectedResult: state.selectedResult?.id === resultId
          ? { ...state.selectedResult, request, response }
          : state.selectedResult,
        results: state.results.map((r) =>
          r.id === resultId ? { ...r, request, response } : r
        ),
      }))
    } catch (e) {
      console.error('[intruder] GetIntruderResult failed:', e)
    }
  },
  setActiveTab: (tab) => set({ activeTab: tab }),
  setError: (error: string | null) => set({ error }),
  // Keep attackId after completion so result rows remain addressable for
  // on-demand request/response detail fetch. It is replaced when a new attack
  // starts (startAttack) — nulling it here previously broke post-run detail.
  setIsRunning: (running: boolean) => set({ isRunning: running }),
  incrementProgress: () => set((state) => ({ progress: state.progress + 1 })),

  startAttack: async () => {
    if (!isWailsReady()) return
    const state = get()

    const useMultiSet = state.attackType === 'pitchfork' || state.attackType === 'cluster_bomb'

    const payloadSets: string[][] = []
    const processors: (proxy.PayloadProcessor | undefined)[] = []

    // Generator scripts run in the sandbox worker; wait for them before the
    // lists are built.
    const scripted = (useMultiSet ? state.payloadSets : state.payloadSets.slice(0, 1))
      .filter((ps) => ps.type === 'extension_generated')
    const scriptResults = new Map<string, { payloads: string[]; error: string | null }>()
    for (const ps of scripted) {
      scriptResults.set(ps.extensionScript, await runGeneratorScript(ps.extensionScript))
    }

    if (useMultiSet) {
      // First pass: build all non-copy payload sets
      for (const ps of state.payloadSets) {
        payloadSets.push(ps.type === 'copy_other_payload' ? [] : buildPayloadList(ps))
        processors.push(buildProcessor(ps))
      }
      // Second pass: resolve copy_other_payload references
      for (let i = 0; i < state.payloadSets.length; i++) {
        const ps = state.payloadSets[i]
        if (ps.type === 'copy_other_payload') {
          const srcIdx = ps.copyFromSet
          if (srcIdx >= 0 && srcIdx < payloadSets.length && srcIdx !== i) {
            payloadSets[i] = [...payloadSets[srcIdx]]
          }
        }
      }
    } else {
      const ps = state.payloadSets[0] || defaultPayloadSet()
      payloadSets.push(buildPayloadList(ps))
      processors.push(buildProcessor(ps))
    }

    // Refuse to start an attack that cannot send anything, and say why.
    const usedSets = useMultiSet ? state.payloadSets : state.payloadSets.slice(0, 1)
    for (let i = 0; i < usedSets.length; i++) {
      const ps = usedSets[i]
      let problem = ''
      if (ps.type === 'recursive_grep') {
        if (!ps.recursiveGrepPattern.trim()) problem = 'needs an extract pattern'
        else { try { new RegExp(ps.recursiveGrepPattern) } catch { problem = 'has an invalid extract pattern' } }
      } else if (ps.type === 'runtime_file') {
        if (!ps.payloadFile) problem = 'has no file selected'
      } else if (ps.type === 'extension_generated') {
        const res = scriptResults.get(ps.extensionScript) ?? { payloads: [], error: 'script did not run' }
        if (res.error) problem = `script failed: ${res.error}`
        else if (res.payloads.length === 0) problem = 'script returned no payloads'
      } else if (ps.type === 'copy_other_payload') {
        if (ps.copyFromSet === i || ps.copyFromSet < 0 || ps.copyFromSet >= usedSets.length) problem = 'copies a set that does not exist'
      } else if ((payloadSets[i] || []).length === 0) {
        problem = 'has no payloads'
      }
      if (problem) {
        const message = `Payload set ${i + 1} ${problem}`
        set({ error: message, activeTab: 'payloads', activePayloadSetIndex: i })
        useToastStore.getState().addToast(`Attack not started: ${message}`, 'error')
        return
      }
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

    const positions = (state.template.match(/§/g) || []).length / 2

    let totalRequests: number
    if (state.attackType === 'sniper') {
      totalRequests = positions * (payloadSets[0]?.length || 0)
    } else if (state.attackType === 'cluster_bomb') {
      totalRequests = payloadSets.reduce((product, s) => product * Math.max(1, s.length), 1)
    } else if (state.attackType === 'pitchfork') {
      totalRequests = payloadSets.length > 0 ? Math.min(...payloadSets.map(s => s.length)) : 0
    } else {
      totalRequests = payloadSets[0]?.length || 0
    }
    if (state.requestGroup.length > 0) {
      totalRequests *= (1 + state.requestGroup.length)
    }

    const allExtracts: { name: string; pattern: string; is_regex: boolean; group: number; use_offsets?: boolean; start_offset?: number; end_offset?: number }[] = []
    // Store-level grep extracts (from Options tab)
    for (const ge of state.grepExtracts) {
      if (ge.name && (ge.pattern || ge.useOffsets)) {
        allExtracts.push({ name: ge.name, pattern: ge.pattern, is_regex: ge.isRegex, group: ge.group, use_offsets: ge.useOffsets, start_offset: ge.startOffset, end_offset: ge.endOffset })
      }
    }
    // Per-payload-set grep extracts (legacy)
    for (const ps of state.payloadSets) {
      for (const ge of ps.grepExtracts) {
        if (ge.name && (ge.pattern || ge.useOffsets)) {
          allExtracts.push({ name: ge.name, pattern: ge.pattern, is_regex: ge.isRegex, group: ge.group, use_offsets: ge.useOffsets, start_offset: ge.startOffset, end_offset: ge.endOffset })
        }
      }
    }

    // Files are read by the backend. payloadFileSets says which payload set each
    // file belongs to, so a file-backed set keeps its position.
    const payloadFiles: string[] = []
    const payloadFileSets: number[] = []
    usedSets.forEach((ps, i) => {
      if (ps.type === 'runtime_file' && ps.payloadFile) {
        payloadFiles.push(ps.payloadFile.path)
        payloadFileSets.push(i)
      }
    })

    const effectiveConcurrency = state.resourcePoolEnabled ? state.resourcePoolMaxConcurrency : state.concurrency

    const cfg = new proxy.IntruderConfig({
      template: state.template,
      payloads: payloadSets[0] || [],
      payload_sets: useMultiSet ? payloadSets : undefined,
      payload_files: payloadFiles.length > 0 ? payloadFiles : undefined,
      attack_type: state.attackType,
      concurrency: effectiveConcurrency,
      processor: processors[0],
      // One entry per payload set, in order. A set without rules gets an empty
      // processor: dropping it shifted every later set's rules onto the wrong
      // set, and the backend falls back to set 1's rules for a missing entry.
      processors: useMultiSet ? processors.map((p) => p ?? new proxy.PayloadProcessor({ rules: [] })) : undefined,
      grep_matches: grepMatches.length > 0 ? grepMatches : undefined,
      request_group: state.requestGroup.length > 0 ? state.requestGroup : undefined,
      request_delay: state.resourcePoolEnabled ? state.resourcePoolRequestDelay : state.throttleMs,
      delay_increment: state.resourcePoolEnabled ? state.resourcePoolDelayIncrement : 0,
      random_jitter: state.resourcePoolEnabled ? state.resourcePoolRandomDelay : false,
      timeout: state.timeout,
      follow_redirects: state.followRedirects,
      max_redirects: state.maxRedirects,
      custom_headers: Object.fromEntries(
        state.customHeaders.filter(h => h.enabled && h.name).map(h => [h.name, h.value])
      ),
      raw_mode: state.rawMode,
    })

    if (allExtracts.length > 0) {
      Object.assign(cfg, { grep_extracts: allExtracts })
    }
    if (payloadFileSets.length > 0) {
      Object.assign(cfg, { payload_file_sets: payloadFileSets })
    }
    if (state.scheme) {
      Object.assign(cfg, { scheme: state.scheme })
    }
    // Target host override: routes TCP to this host, independent of Host header
    if (state.targetHost) {
      const portSuffix = state.targetPort && state.targetPort !== (state.scheme === 'https' ? 443 : 80)
        ? `:${state.targetPort}` : ''
      Object.assign(cfg, { target_host: state.targetHost + portSuffix })
    }

    // Wire recursive grep: pass pattern to backend for sequential extraction
    const rgSet = usedSets.find(ps => ps.type === 'recursive_grep')
    if (rgSet && rgSet.recursiveGrepPattern.trim()) {
      Object.assign(cfg, {
        recursive_grep: {
          pattern: rgSet.recursiveGrepPattern.trim(),
          initial_value: rgSet.recursiveGrepInitial ?? '',
          max_requests: Math.max(1, rgSet.recursiveGrepMaxRequests || 100),
          group: Math.max(0, rgSet.recursiveGrepGroup ?? 1),
        },
      })
    }

    try {
      // Free the previous attack's server-side detail map before starting a new
      // one — prevents unbounded memory growth across repeated attacks.
      const prevAttackId = get().attackId
      if (prevAttackId) {
        void CleanupIntruderResults(prevAttackId)
      }
      set({ isRunning: true, results: [], progress: 0, total: totalRequests || 100, error: null, activeTab: 'results' })
      const attackId = await StartIntruderAttack(cfg)
      set({ attackId })
    } catch (e) {
      // Nothing in the Intruder UI displayed this error, so a refused attack
      // (no § positions, unreadable payload file…) just looked like no results.
      set({ isRunning: false, error: String(e), activeTab: 'positions' })
      useToastStore.getState().addToast(`Attack not started: ${e}`, 'error')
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

  saveAttack: (name: string) => {
    const state = get()
    const config = {
      template: state.template,
      scheme: state.scheme,
      // The connection target and send mode are part of the attack too; without
      // them a loaded config was sent to whatever target was set before.
      targetHost: state.targetHost,
      targetPort: state.targetPort,
      rawMode: state.rawMode,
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
      resourcePoolEnabled: state.resourcePoolEnabled,
      resourcePoolMaxConcurrency: state.resourcePoolMaxConcurrency,
      resourcePoolRequestDelay: state.resourcePoolRequestDelay,
      resourcePoolDelayIncrement: state.resourcePoolDelayIncrement,
      resourcePoolRandomDelay: state.resourcePoolRandomDelay,
    }
    const saved = JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, typeof config>
    saved[name] = config
    localStorage.setItem('pry-saved-attacks', JSON.stringify(saved))
  },
  loadAttack: (name: string) => {
    type SavedConfig = {
      template?: string
      scheme?: 'http' | 'https'
      targetHost?: string
      targetPort?: number
      rawMode?: boolean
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
      resourcePoolEnabled?: boolean
      resourcePoolMaxConcurrency?: number
      resourcePoolRequestDelay?: number
      resourcePoolDelayIncrement?: number
      resourcePoolRandomDelay?: boolean
    }
    const saved = JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, SavedConfig>
    const cfg = saved[name]
    if (!cfg) return
    set({
      ...(cfg.template !== undefined && { template: cfg.template }),
      ...(cfg.scheme !== undefined && { scheme: cfg.scheme }),
      ...(cfg.attackType !== undefined && { attackType: cfg.attackType }),
      ...(cfg.targetHost !== undefined && { targetHost: cfg.targetHost }),
      ...(cfg.targetPort !== undefined && { targetPort: cfg.targetPort }),
      ...(cfg.rawMode !== undefined && { rawMode: cfg.rawMode }),
      // Fill in fields added since the config was saved.
      ...(cfg.payloadSets !== undefined && {
        payloadSets: cfg.payloadSets.map((ps) => ({ ...defaultPayloadSet(), ...ps })),
        activePayloadSetIndex: 0,
      }),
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
      ...(cfg.resourcePoolEnabled !== undefined && { resourcePoolEnabled: cfg.resourcePoolEnabled }),
      ...(cfg.resourcePoolMaxConcurrency !== undefined && { resourcePoolMaxConcurrency: cfg.resourcePoolMaxConcurrency }),
      ...(cfg.resourcePoolRequestDelay !== undefined && { resourcePoolRequestDelay: cfg.resourcePoolRequestDelay }),
      ...(cfg.resourcePoolDelayIncrement !== undefined && { resourcePoolDelayIncrement: cfg.resourcePoolDelayIncrement }),
      ...(cfg.resourcePoolRandomDelay !== undefined && { resourcePoolRandomDelay: cfg.resourcePoolRandomDelay }),
    })
  },
  listSavedAttacks: async () => Object.keys(JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, unknown>),
  deleteSavedAttack: (name: string) => {
    const saved = JSON.parse(localStorage.getItem('pry-saved-attacks') || '{}') as Record<string, unknown>
    delete saved[name]
    localStorage.setItem('pry-saved-attacks', JSON.stringify(saved))
  },

  loadAttacksFromProject: async () => {
    if (!isWailsReady()) return
    const app = getIntruderGoApp()
    if (!app.LoadIntruderAttacks) return

    try {
      const attacks = await app.LoadIntruderAttacks()
      // For now, if there's any attack, we just pick the latest one to show
      const ids = Object.keys(attacks)
      if (ids.length > 0) {
        const latestId = ids[ids.length - 1]
        const cfg = attacks[latestId]
        // Map backend config back to store state (this is a bit manual)
        set({
          attackId: latestId,
          template: cfg.template,
          attackType: cfg.attack_type,
          isRunning: false, // Assume not running unless we had a way to track
        })
        // Also load results for this attack
        await get().loadResultsFromProject(latestId)
      }
    } catch (e) {
      console.error('[intruder] LoadIntruderAttacks failed:', e)
    }
  },

  loadResultsFromProject: async (attackId: string) => {
    if (!isWailsReady()) return
    const app = getIntruderGoApp()
    if (!app.LoadIntruderResults) return

    try {
      const results = await app.LoadIntruderResults(attackId)
      set({ results: results || [], progress: results?.length || 0 })
    } catch (e) {
      console.error('[intruder] LoadIntruderResults failed:', e)
    }
  },
}))
