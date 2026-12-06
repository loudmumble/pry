import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

interface ScopeStore {
  includeRules: string[]
  excludeRules: string[]
  enforced: boolean
  loading: boolean
  error: string | null
  includeLoaded: boolean
  excludeLoaded: boolean
  includeDirty: boolean
  excludeDirty: boolean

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
  error: null,
  includeLoaded: false,
  excludeLoaded: false,
  includeDirty: false,
  excludeDirty: false,

  setIncludeRules: (rules) => set({ includeRules: rules, includeDirty: true }),
  setExcludeRules: (rules) => set({ excludeRules: rules, excludeDirty: true }),

  fetchScope: async () => {
    set({ loading: true, error: null })
    const [incRes, excRes, enfRes] = await Promise.allSettled([
      callBackend<string[]>('GetScopePatterns'),
      callBackend<string[]>('GetScopeExcludePatterns'),
      callBackend<boolean>('GetScopeEnforced'),
    ])
    const failures: string[] = []
    set((state) => {
      const next: Partial<ScopeStore> = { loading: false }
      if (incRes.status === 'fulfilled') {
        next.includeRules = incRes.value || []
        next.includeLoaded = true
        next.includeDirty = false
      } else {
        failures.push(`include patterns: ${incRes.reason}`)
      }
      if (excRes.status === 'fulfilled') {
        next.excludeRules = excRes.value || []
        next.excludeLoaded = true
        next.excludeDirty = false
      } else {
        failures.push(`exclude patterns: ${excRes.reason}`)
      }
      if (enfRes.status === 'fulfilled') {
        next.enforced = Boolean(enfRes.value)
      } else {
        failures.push(`scope enforcement: ${enfRes.reason}`)
      }
      if (failures.length > 0) {
        next.error = `Failed to load scope (${failures.join('; ')})`
      }
      return { ...state, ...next }
    })
  },

  applyScope: async () => {
    const { includeRules, excludeRules, includeLoaded, excludeLoaded, includeDirty, excludeDirty } = get()
    try {
      if (includeLoaded || includeDirty) {
        await callBackend<void>('SetScopePatterns', includeRules.filter(Boolean))
        set({ includeDirty: false })
      }
      if (excludeLoaded || excludeDirty) {
        await callBackend<void>('SetScopeExcludePatterns', excludeRules.filter(Boolean))
        set({ excludeDirty: false })
      }
    } catch (e) {
      set({ error: `Failed to apply scope: ${e}` })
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
      return { includeRules: [...existing, rule], includeDirty: true }
    })
    // Auto-apply to backend
    const { includeRules } = get()
    void callBackend<void>('SetScopePatterns', includeRules.filter(Boolean))
      .then(() => set({ includeDirty: false }))
      .catch((e) => set({ error: `Failed to save include scope: ${e}` }))
  },

  excludeFromScope: (url) => {
    const hostPattern = extractHostPatternFromUrl(url)
    const rule = `^https?://${hostPattern}/`
    set((state) => {
      const existing = state.excludeRules
      if (existing.includes(rule)) return state
      return { excludeRules: [...existing, rule], excludeDirty: true }
    })
    // Auto-apply to backend (mirrors addToScope behaviour)
    const { excludeRules } = get()
    void callBackend<void>('SetScopeExcludePatterns', excludeRules.filter(Boolean))
      .then(() => set({ excludeDirty: false }))
      .catch((e) => set({ error: `Failed to save exclude scope: ${e}` }))
  },
}))
