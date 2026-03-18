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
  // Full request/response data
  req_headers?: Record<string, string[]>
  resp_headers?: Record<string, string[]>
  req_body?: string  // base64-encoded bytes from Go
  resp_body?: string // base64-encoded bytes from Go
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

export function decodeBody(b64: string | undefined): string {
  if (!b64) return ''
  try {
    const binaryStr = atob(b64)
    const bytes = new Uint8Array(binaryStr.length)
    for (let i = 0; i < binaryStr.length; i++) {
      bytes[i] = binaryStr.charCodeAt(i)
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  } catch {
    return b64
  }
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

  /** Subscribe to real-time logger:entry events. Call once from UI root. */
  subscribeRealtime: () => () => void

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

  /**
   * Subscribe to real-time Wails logger:entry events.
   * On each event, prepend the new entry to the list and increment count.
   * Returns an unsubscribe function to call on component unmount.
   */
  subscribeRealtime: () => {
    if (!isWailsReady()) return () => {}

    // Wails runtime is available on window.runtime
    const rt = (window as unknown as { runtime?: { EventsOn: (event: string, callback: (data: unknown) => void) => void; EventsOff: (...events: string[]) => void } }).runtime
    if (!rt?.EventsOn) return () => {}

    const handler = (data: unknown) => {
      const entry = data as LogEntry
      if (!entry?.id) return
      set((state) => ({
        entries: [entry, ...state.entries].slice(0, 5000), // cap at 5000
        count: state.count + 1,
      }))
    }

    rt.EventsOn('logger:entry', handler)
    return () => {
      rt.EventsOff('logger:entry')
    }
  },

  fetchEntries: async (limit = 500, offset = 0) => {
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
        const entries = await app.LoggerGetEntries(500, 0)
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
