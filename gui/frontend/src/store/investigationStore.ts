import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface InvestigationStep {
  step_num: number
  action: string
  input?: string
  output?: string
  error?: string
}

export interface InvestigationResult {
  status: 'running' | 'done' | 'stopped' | 'error'
  steps: InvestigationStep[]
  summary?: string
  error?: string
}

interface InvestigationGoApp {
  AiInvestigate?: (findingJSON: string, provider: string, model: string) => Promise<void>
  AiInvestigateStop?: () => Promise<void>
  AiInvestigateStatus?: () => Promise<string>
}

function getGoApp(): InvestigationGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as InvestigationGoApp
}

type WailsRuntime = {
  EventsOn: (event: string, callback: (...args: unknown[]) => void) => () => void
}

function getWailsRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined' || !('runtime' in window)) return null
  return (window as unknown as { runtime: WailsRuntime }).runtime
}

interface InvestigationStore {
  // State
  running: boolean
  steps: InvestigationStep[]
  thinkingBuffer: string
  summary: string | null
  error: string | null
  findingContext: string | null

  // Actions
  startInvestigation: (findingJSON: string, provider: string, model: string) => Promise<void>
  stopInvestigation: () => void
  clearInvestigation: () => void
  subscribe: () => () => void
}

export const useInvestigationStore = create<InvestigationStore>((set) => ({
  running: false,
  steps: [],
  thinkingBuffer: '',
  summary: null,
  error: null,
  findingContext: null,

  startInvestigation: async (findingJSON, provider, model) => {
    const app = getGoApp()
    if (!app.AiInvestigate) {
      set({ error: 'Investigation backend not available' })
      return
    }

    set({
      running: true,
      steps: [],
      thinkingBuffer: '',
      summary: null,
      error: null,
      findingContext: findingJSON,
    })

    try {
      await app.AiInvestigate(findingJSON, provider, model)
    } catch (err) {
      set({
        error: err instanceof Error ? err.message : 'Failed to start investigation',
        running: false,
      })
    }
  },

  stopInvestigation: () => {
    const app = getGoApp()
    app.AiInvestigateStop?.()
    set({ running: false })
  },

  clearInvestigation: () => {
    set({
      running: false,
      steps: [],
      thinkingBuffer: '',
      summary: null,
      error: null,
      findingContext: null,
    })
  },

  subscribe: () => {
    const rt = getWailsRuntime()
    if (!rt) return () => {}

    const unsubs: (() => void)[] = []

    unsubs.push(
      rt.EventsOn('ai:investigate:step', (...args: unknown[]) => {
        const step = args[0] as InvestigationStep | null
        if (!step) return
        set((s) => ({
          steps: [...s.steps, step],
          thinkingBuffer: '', // Clear thinking buffer when a step completes
        }))
      })
    )

    unsubs.push(
      rt.EventsOn('ai:investigate:thinking', (...args: unknown[]) => {
        const chunk = args[0] as { content?: string; done?: boolean; error?: string } | null
        if (!chunk) return
        if (chunk.error) {
          set({ error: chunk.error, running: false })
          return
        }
        if (chunk.done) {
          // Thinking for this step is done; buffer will be cleared on next step
          return
        }
        if (chunk.content) {
          set((s) => ({ thinkingBuffer: s.thinkingBuffer + chunk.content }))
        }
      })
    )

    unsubs.push(
      rt.EventsOn('ai:investigate:done', (...args: unknown[]) => {
        const result = args[0] as InvestigationResult | null
        if (!result) return
        set({
          running: false,
          summary: result.summary || null,
          error: result.error || null,
        })
      })
    )

    return () => unsubs.forEach((fn) => fn())
  },
}))
