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

export interface PayloadSet {
  payloads: string
  type: 'list' | 'numbers'
  numberFrom: number
  numberTo: number
  numberStep: number
  urlEncode: boolean
  base64Encode: boolean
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
  activeTab: 'positions' | 'payloads' | 'options' | 'results'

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
}

const defaultPayloadSet = (): PayloadSet => ({
  payloads: 'admin\nroot\ntest\npassword\n123456\nguest',
  type: 'list',
  numberFrom: 1,
  numberTo: 100,
  numberStep: 1,
  urlEncode: false,
  base64Encode: false,
})

function buildPayloadList(set: PayloadSet): string[] {
  if (set.type === 'numbers') {
    const list: string[] = []
    for (let i = set.numberFrom; i <= set.numberTo; i += set.numberStep) {
      list.push(String(i))
    }
    return list
  }
  return set.payloads.split('\n').map((p) => p.trim()).filter(Boolean)
}

function buildProcessor(set: PayloadSet): proxy.PayloadProcessor | undefined {
  const rules: proxy.ProcessingRule[] = []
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

    const cfg = new proxy.IntruderConfig({
      template: state.template,
      payloads: payloadSets[0] || [],
      payload_sets: useMultiSet ? payloadSets : undefined,
      attack_type: state.attackType,
      concurrency: state.concurrency,
      processor: processors[0],
      processors: useMultiSet ? processors.filter((p): p is proxy.PayloadProcessor => p !== undefined) : undefined,
      grep_matches: grepMatches.length > 0 ? grepMatches : undefined,
      request_group: state.requestGroup.length > 0 ? state.requestGroup : undefined,
    })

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
}))
