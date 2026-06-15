import { create } from 'zustand'

export interface WSIntruderResult {
  index: number
  payload: string
  response: string   // decoded from bytes
  duration: number   // nanoseconds from Go
  close_code?: number
  error?: string
}

interface WSIntruderStore {
  targetURL: string
  messageTemplate: string
  payloads: string
  marker: string
  readTimeoutSec: number
  reuseConnection: boolean
  running: boolean
  done: boolean
  results: WSIntruderResult[]
  error: string | null

  setTargetURL: (v: string) => void
  setMessageTemplate: (v: string) => void
  setPayloads: (v: string) => void
  setMarker: (v: string) => void
  setReadTimeoutSec: (v: number) => void
  setReuseConnection: (v: boolean) => void
  setRunning: (v: boolean) => void
  addResult: (r: WSIntruderResult) => void
  clearResults: () => void
  setError: (e: string | null) => void
}

export const useWSIntruderStore = create<WSIntruderStore>()((set) => ({
  targetURL: '',
  messageTemplate: '',
  payloads: '',
  marker: '§',
  readTimeoutSec: 5,
  reuseConnection: false,
  running: false,
  done: false,
  results: [],
  error: null,

  setTargetURL: (v) => set({ targetURL: v }),
  setMessageTemplate: (v) => set({ messageTemplate: v }),
  setPayloads: (v) => set({ payloads: v }),
  setMarker: (v) => set({ marker: v }),
  setReadTimeoutSec: (v) => set({ readTimeoutSec: v }),
  setReuseConnection: (v) => set({ reuseConnection: v }),
  setRunning: (v) => set({ running: v, ...(v ? { done: false, error: null } : {}) }),
  addResult: (r) => set((s) => ({ results: [...s.results, r] })),
  clearResults: () => set({ results: [], done: false, error: null }),
  setError: (e) => set({ error: e }),
}))
