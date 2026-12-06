import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

interface ScopeStore {
  includeRules: string[]
  excludeRules: string[]
  enforced: boolean
  loading: boolean

  setIncludeRules: (rules: string[]) => void
  setExcludeRules: (rules: string[]) => void

  /** Fetch current scope patterns from backend */
  fetchScope: () => Promise<void>

  /** Push include rules to backend */
  applyScope: () => Promise<void>

  /** Toggle scope enforcement */
  setEnforced: (enforced: boolean) => Promise<void>

  /** Test whether a URL is in scope */
  testScope: (url: string) => Promise<boolean>

  /** Add a host pattern to include rules (extracts host from URL) */
  addToScope: (url: string) => void

  /** Add a host pattern to exclude rules (extracts host from URL) */
  excludeFromScope: (url: string) => void

  /** Extract host pattern from a URL string */
  extractHostPattern: (url: string) => string
}

function extractHostPatternFromUrl(url: string): string {
  try {
    const parsed = new URL(url)
    return parsed.hostname.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  } catch {
    // Fallback: try to extract host from raw string
    const hostMatch = url.match(/^https?:\/\/([^/:]+)/)
    if (hostMatch) {
      return hostMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    }
    return url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  }
}

async function callBackend<T>(method: string, ...args: unknown[]): Promise<T> {
  if (!isWailsReady()) throw new Error('Wails runtime not available')
  const w = window as unknown as { go: { main: { App: Record<string, (...a: unknown[]) => Promise<T>> } } }
  return w.go.main.App[method](...args)
}

export const useScopeStore = create<ScopeStore>((set, get) => ({
  includeRules: [],
  excludeRules: [],
  enforced: false,
  loading: false,

  setIncludeRules: (rules) => set({ includeRules: rules }),
  setExcludeRules: (rules) => set({ excludeRules: rules }),

  fetchScope: async () => {
    set({ loading: true })
    try {
      const [patterns, excludes, enforced] = await Promise.all([
        callBackend<string[]>('GetScopePatterns').catch(() => []),
        callBackend<string[]>('GetScopeExcludePatterns').catch(() => []),
        callBackend<boolean>('GetScopeEnforced').catch(() => false),
      ])
      set({
        includeRules: patterns || [],
        excludeRules: excludes || [],
        enforced: Boolean(enforced),
        loading: false,
      })
    } catch {
      set({ loading: false })
    }
  },

  applyScope: async () => {
    const { includeRules, excludeRules } = get()
    try {
      await callBackend<void>('SetScopePatterns', includeRules.filter(Boolean))
      await callBackend<void>('SetScopeExcludePatterns', excludeRules.filter(Boolean))
    } catch {
    }
  },

  setEnforced: async (enforced) => {
    set({ enforced })
    try {
      await callBackend<void>('SetScopeEnforced', enforced)
    } catch {
      // silently fail
    }
  },

  testScope: async (url) => {
    try {
      return await callBackend<boolean>('TestScope', url)
    } catch {
      return false
    }
  },

  extractHostPattern: (url) => extractHostPatternFromUrl(url),

  addToScope: (url) => {
    const hostPattern = extractHostPatternFromUrl(url)
    const rule = `^https?://${hostPattern}/`
    set((state) => {
      const existing = state.includeRules
      if (existing.includes(rule)) return state
      return { includeRules: [...existing, rule] }
    })
    // Auto-apply to backend
    const { includeRules } = get()
    void callBackend<void>('SetScopePatterns', includeRules.filter(Boolean)).catch(() => {})
  },

  excludeFromScope: (url) => {
    const hostPattern = extractHostPatternFromUrl(url)
    const rule = `^https?://${hostPattern}/`
    set((state) => {
      const existing = state.excludeRules
      if (existing.includes(rule)) return state
      return { excludeRules: [...existing, rule] }
    })
    // Auto-apply to backend (mirrors addToScope behaviour)
    const { excludeRules } = get()
    void callBackend<void>('SetScopeExcludePatterns', excludeRules.filter(Boolean)).catch(() => {})
  },
}))
