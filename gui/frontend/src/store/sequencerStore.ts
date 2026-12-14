import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface FIPSTestResult {
  name: string
  passed: boolean
  value: number
  min: number
  max: number
  details: string
}

export interface FIPSResult {
  monobit_test: FIPSTestResult
  poker_test: FIPSTestResult
  runs_test: FIPSTestResult
  long_runs_test: FIPSTestResult
  all_passed: boolean
}

export interface CharPosition {
  position: number
  char_count: Record<string, number>
  entropy: number
  max_bits: number
}

export interface BitPosition {
  position: number
  one_count: number
  zero_count: number
  bias: number
}

export interface MonteCarloResult {
  name: string
  points: number
  pi_estimate: number
  error_pct: number
  tolerance: number
  passed: boolean
  details: string
}

export interface SequencerResult {
  overall_score: number
  overall_rating: string
  token_count: number
  token_length: number
  /** Shorter tokens left-padded with '0' to token_length. */
  padded_tokens?: number
  fips_results: FIPSResult
  compression_ratio: number
  autocorrelation: number
  monte_carlo: MonteCarloResult
  char_analysis: CharPosition[]
  bit_analysis: BitPosition[]
  effective_entropy_bits: number
  unique_tokens: number
  predictability: { pattern: string; confidence: number; next_tokens: string[] | null; explanation: string } | null
  verdict?: string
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

function getWailsRuntime(): { EventsOn: (event: string, callback: (...data: unknown[]) => void) => () => void; EventsOff: (...events: string[]) => void } | null {
  const rt = (window as unknown as { runtime?: { EventsOn: (event: string, callback: (...data: unknown[]) => void) => () => void; EventsOff: (...events: string[]) => void } }).runtime
  if (!rt?.EventsOn) return null
  return rt
}

interface SequencerStore {
  tokens: string[]
  result: SequencerResult | null
  loading: boolean
  error: string | null

  // Persistent UI state so switching tabs never loses Send-to-Sequencer targets
  mode: 'manual' | 'capture'
  manualInput: string
  captureUrl: string
  captureLocation: string
  captureLocationName: string
  captureCount: number

  setMode: (mode: 'manual' | 'capture') => void
  setManualInput: (manualInput: string) => void
  setCaptureUrl: (captureUrl: string) => void
  setCaptureLocation: (captureLocation: string) => void
  setCaptureLocationName: (captureLocationName: string) => void
  setCaptureCount: (captureCount: number) => void

  setTokens: (tokens: string[]) => void
  /** A request sent from a context menu, to capture tokens from live. */
  pendingCapture: { url: string; location: string; name: string } | null
  setPendingCapture: (p: { url: string; location: string; name: string } | null) => void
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

  mode: 'manual',
  manualInput: '',
  captureUrl: '',
  captureLocation: 'cookie',
  captureLocationName: 'session',
  captureCount: 100,

  setMode: (mode) => set({ mode }),
  setManualInput: (manualInput) => set({ manualInput }),
  setCaptureUrl: (captureUrl) => set({ captureUrl }),
  setCaptureLocation: (captureLocation) => set({ captureLocation }),
  setCaptureLocationName: (captureLocationName) => set({ captureLocationName }),
  setCaptureCount: (captureCount) => set({ captureCount }),

  setTokens: (tokens) => set({ tokens }),
  pendingCapture: null,
  setPendingCapture: (pendingCapture) =>
    set((s) =>
      pendingCapture
        ? {
            pendingCapture,
            mode: 'capture',
            captureUrl: pendingCapture.url,
            captureLocation: pendingCapture.location,
            captureLocationName: pendingCapture.name,
          }
        : { pendingCapture: null, mode: s.mode },
    ),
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

    const unsubToken = rt.EventsOn('sequencer:capture:token', tokenHandler)
    const unsubDone = rt.EventsOn('sequencer:capture:done', doneHandler)

    return () => {
      unsubToken()
      unsubDone()
    }
  },
}))
