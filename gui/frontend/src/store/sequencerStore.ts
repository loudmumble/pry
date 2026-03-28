import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface FIPSTestResult {
  name: string
  passed: boolean
  description: string
}

export interface CharPosition {
  position: number
  chars: Record<string, number>
  entropy: number
}

export interface BitPosition {
  position: number
  ones: number
  zeros: number
  bias: number
}

export interface SequencerResult {
  score: number
  token_count: number
  token_length: number
  fips_results: FIPSTestResult[]
  compression_ratio: number
  autocorrelation: number
  char_analysis: CharPosition[]
  bit_analysis: BitPosition[]
}

interface SequencerGoApp {
  SequencerAnalyze?: (tokens: string[]) => Promise<SequencerResult>
  SequencerCapture?: (url: string, location: string, count: number) => Promise<void>
}

function getGoApp(): SequencerGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as SequencerGoApp
}

function getWailsRuntime(): { EventsOn: (event: string, callback: (...data: unknown[]) => void) => void; EventsOff: (...events: string[]) => void } | null {
  const rt = (window as unknown as { runtime?: { EventsOn: (event: string, callback: (...data: unknown[]) => void) => void; EventsOff: (...events: string[]) => void } }).runtime
  if (!rt?.EventsOn) return null
  return rt
}

interface SequencerStore {
  tokens: string[]
  result: SequencerResult | null
  loading: boolean
  error: string | null

  setTokens: (tokens: string[]) => void
  setResult: (result: SequencerResult | null) => void
  setError: (error: string | null) => void
  clearTokens: () => void

  analyzeTokens: (tokens: string[]) => Promise<void>
  captureTokens: (url: string, location: string, count: number) => Promise<void>
  subscribeCaptureEvents: () => () => void
}

export const useSequencerStore = create<SequencerStore>((set, get) => ({
  tokens: [],
  result: null,
  loading: false,
  error: null,

  setTokens: (tokens) => set({ tokens }),
  setResult: (result) => set({ result }),
  setError: (error) => set({ error }),
  clearTokens: () => set({ tokens: [], result: null, error: null }),

  analyzeTokens: async (tokens) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.SequencerAnalyze) {
        set({ error: 'SequencerAnalyze not available', loading: false })
        return
      }
      const result = await app.SequencerAnalyze(tokens)
      set({ result, tokens, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  captureTokens: async (url, location, count) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null, tokens: [] })
      const app = getGoApp()
      if (!app.SequencerCapture) {
        set({ error: 'SequencerCapture not available', loading: false })
        return
      }
      await app.SequencerCapture(url, location, count)
      // Tokens arrive via events — loading cleared by subscribeCaptureEvents
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  subscribeCaptureEvents: () => {
    const rt = getWailsRuntime()
    if (!rt) return () => {}

    const tokenHandler = (token: unknown) => {
      const state = get()
      set({ tokens: [...state.tokens, String(token)] })
    }

    const doneHandler = (tokens: unknown) => {
      const arr = Array.isArray(tokens) ? tokens.map(String) : []
      set({ tokens: arr, loading: false })
    }

    rt.EventsOn('sequencer:capture:token', tokenHandler)
    rt.EventsOn('sequencer:capture:done', doneHandler)

    return () => {
      rt.EventsOff('sequencer:capture:token', 'sequencer:capture:done')
    }
  },
}))
