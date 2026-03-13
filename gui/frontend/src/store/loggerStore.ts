import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface LogEntry {
  id: string
  timestamp: string
  tool: string
  method: string
  url: string
  status: number
  length: number
  duration_ms: number
}

export interface LogFilter {
  tool: string
  method: string
  url_pattern: string
  min_status: number
  max_status: number
}

interface LoggerGoApp {
  LoggerGetEntries?: (limit: number, offset: number) => Promise<LogEntry[]>
  LoggerSetFilter?: (filter: LogFilter) => Promise<void>
  LoggerSearch?: (query: string) => Promise<LogEntry[]>
  LoggerExport?: (format: string) => Promise<string>
  LoggerClear?: () => Promise<void>
  LoggerCount?: () => Promise<number>
}

function getGoApp(): LoggerGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as LoggerGoApp
}

const defaultFilter: LogFilter = {
  tool: 'all',
  method: '',
  url_pattern: '',
  min_status: 0,
  max_status: 0,
}

interface LoggerStore {
  entries: LogEntry[]
  filter: LogFilter
  count: number
  loading: boolean
  error: string | null

  setEntries: (entries: LogEntry[]) => void
  setFilter: (filter: Partial<LogFilter>) => void
  setCount: (count: number) => void
  setError: (error: string | null) => void

  fetchEntries: (limit?: number, offset?: number) => Promise<void>
  applyFilter: (filter: Partial<LogFilter>) => Promise<void>
  search: (query: string) => Promise<void>
  exportLog: (format: string) => Promise<string>
  clearLog: () => Promise<void>
  fetchCount: () => Promise<void>
}

export const useLoggerStore = create<LoggerStore>((set, get) => ({
  entries: [],
  filter: defaultFilter,
  count: 0,
  loading: false,
  error: null,

  setEntries: (entries) => set({ entries: entries || [] }),
  setFilter: (filter) =>
    set((state) => ({ filter: { ...state.filter, ...filter } })),
  setCount: (count) => set({ count }),
  setError: (error) => set({ error }),

  fetchEntries: async (limit = 200, offset = 0) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.LoggerGetEntries) {
        set({ loading: false })
        return
      }
      const entries = await app.LoggerGetEntries(limit, offset)
      set({ entries: entries || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  applyFilter: async (filter) => {
    const newFilter = { ...get().filter, ...filter }
    set({ filter: newFilter })
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (app.LoggerSetFilter) {
        await app.LoggerSetFilter(newFilter)
      }
      if (app.LoggerGetEntries) {
        const entries = await app.LoggerGetEntries(200, 0)
        set({ entries: entries || [], loading: false })
      } else {
        set({ loading: false })
      }
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  search: async (query) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.LoggerSearch) {
        set({ loading: false })
        return
      }
      const entries = await app.LoggerSearch(query)
      set({ entries: entries || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  exportLog: async (format) => {
    if (!isWailsReady()) return ''
    try {
      const app = getGoApp()
      if (!app.LoggerExport) return ''
      return await app.LoggerExport(format)
    } catch (e) {
      set({ error: String(e) })
      return ''
    }
  },

  clearLog: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (app.LoggerClear) {
        await app.LoggerClear()
      }
      set({ entries: [], count: 0, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  fetchCount: async () => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (!app.LoggerCount) return
      const count = await app.LoggerCount()
      set({ count })
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
