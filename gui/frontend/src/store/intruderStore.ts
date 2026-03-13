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
}

interface IntruderStore {
  template: string
  payloads: string
  attackType: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'
  concurrency: number
  attackId: string | null
  isRunning: boolean
  results: IntruderResult[]
  selectedResult: IntruderResult | null
  progress: number
  total: number
  error: string | null
  activeTab: 'positions' | 'payloads' | 'results'

  setTemplate: (template: string) => void
  setPayloads: (payloads: string) => void
  setAttackType: (type: IntruderStore['attackType']) => void
  setConcurrency: (n: number) => void
  addResult: (result: IntruderResult) => void
  setSelectedResult: (result: IntruderResult | null) => void
  setActiveTab: (tab: IntruderStore['activeTab']) => void
  setError: (error: string | null) => void
  setIsRunning: (running: boolean) => void
  incrementProgress: () => void

  startAttack: () => Promise<void>
  stopAttack: () => Promise<void>
}

export const useIntruderStore = create<IntruderStore>((set, get) => ({
  template: 'GET /§path§ HTTP/1.1\r\nHost: §host§\r\nUser-Agent: PROTEUS/1.0\r\n\r\n',
  payloads: 'admin\nroot\ntest\npassword\n123456\nguest',
  attackType: 'sniper',
  concurrency: 10,
  attackId: null,
  isRunning: false,
  results: [],
  selectedResult: null,
  progress: 0,
  total: 0,
  error: null,
  activeTab: 'positions',

  setTemplate: (template) => set({ template }),
  setPayloads: (payloads) => set({ payloads }),
  setAttackType: (type) => set({ attackType: type }),
  setConcurrency: (n) => set({ concurrency: n }),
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
    const payloadList = state.payloads
      .split('\n')
      .map((p) => p.trim())
      .filter(Boolean)

    const cfg = new proxy.IntruderConfig({
      template: state.template,
      payloads: payloadList,
      attack_type: state.attackType,
      concurrency: state.concurrency,
    })

    try {
      set({ isRunning: true, results: [], progress: 0, total: payloadList.length, error: null, activeTab: 'results' })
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
