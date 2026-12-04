import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface ReconLiveHost {
  url: string
  status_code: number
  title: string
  technologies: string[]
  server: string
}

export interface ReconResult {
  subdomains: string[]
  live_hosts: ReconLiveHost[]
  duration_ms: number
  error?: string
}

interface ReconGoApp {
  ReconStart?: (domain: string, subdomainEnum: boolean, techDetect: boolean, concurrency: number) => Promise<void>
  ReconStop?: () => Promise<void>
}

function getApp(): ReconGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as ReconGoApp
}

type WailsRuntime = {
  EventsOn: (event: string, cb: (...args: unknown[]) => void) => () => void
}

function getRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined' || !('runtime' in window)) return null
  return (window as unknown as { runtime?: WailsRuntime }).runtime ?? null
}

interface ReconStore {
  running: boolean
  domain: string
  result: ReconResult | null
  subdomains: string[]

  setDomain: (d: string) => void
  startRecon: (domain: string, subdomainEnum: boolean, techDetect: boolean, concurrency: number) => Promise<void>
  stopRecon: () => Promise<void>
  subscribe: () => () => void
}

export const useReconStore = create<ReconStore>((set) => ({
  running: false,
  domain: '',
  result: null,
  subdomains: [],

  setDomain: (d) => set({ domain: d }),

  startRecon: async (domain, subdomainEnum, techDetect, concurrency) => {
    const app = getApp()
    if (!app.ReconStart) return
    set({ running: true, result: null, subdomains: [], domain })
    try {
      await app.ReconStart(domain, subdomainEnum, techDetect, concurrency)
    } catch {
      set({ running: false })
    }
  },

  stopRecon: async () => {
    const app = getApp()
    try {
      if (app.ReconStop) await app.ReconStop()
    } finally {
      set({ running: false })
    }
  },

  subscribe: () => {
    const rt = getRuntime()
    if (!rt) return () => {}
    const unsubs: (() => void)[] = []
    unsubs.push(rt.EventsOn('recon:subdomain', (data: unknown) => {
      const sub = data as string
      if (sub) set((s) => ({ subdomains: [...s.subdomains, sub] }))
    }))
    unsubs.push(rt.EventsOn('recon:done', (data: unknown) => {
      const result = data as ReconResult | { error: string }
      if ('error' in result) {
        set({ running: false, result: { subdomains: [], live_hosts: [], duration_ms: 0, error: result.error } })
      } else {
        set({ running: false, result: result as ReconResult })
      }
    }))
    return () => unsubs.forEach((fn) => fn())
  },
}))
