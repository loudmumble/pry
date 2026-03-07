import { create } from 'zustand'
import { main, proxy } from '../../wailsjs/go/models'
import {
  GetProxyStatus,
  GetHistory,
  GetInterceptQueue,
  StartProxy,
  StopProxy,
  ForwardRequest,
  DropRequest,
  ClearHistory,
  SearchHistory,
  SetInterceptEnabled,
} from '../../wailsjs/go/main/App'

interface ProxyStore {
  status: main.ProxyStatus
  history: proxy.RequestEntry[]
  interceptQueue: main.InterceptQueueItem[]
  selectedEntry: proxy.RequestEntry | null
  filter: main.HistorySearchFilter
  loading: boolean
  error: string | null

  // Actions
  setStatus: (status: main.ProxyStatus) => void
  addHistoryEntry: (entry: proxy.RequestEntry) => void
  setHistory: (entries: proxy.RequestEntry[]) => void
  setInterceptQueue: (queue: main.InterceptQueueItem[]) => void
  addToQueue: (item: main.InterceptQueueItem) => void
  removeFromQueue: (id: string) => void
  setSelectedEntry: (entry: proxy.RequestEntry | null) => void
  setFilter: (filter: Partial<main.HistorySearchFilter>) => void
  setError: (error: string | null) => void

  // Async actions
  fetchStatus: () => Promise<void>
  fetchHistory: () => Promise<void>
  fetchQueue: () => Promise<void>
  startProxy: (addr: string, port: number) => Promise<void>
  stopProxy: () => Promise<void>
  forwardRequest: (id: string) => Promise<void>
  dropRequest: (id: string) => Promise<void>
  clearHistory: () => Promise<void>
  searchHistory: () => Promise<void>
  setInterceptEnabled: (enabled: boolean) => Promise<void>
}

const defaultStatus: main.ProxyStatus = {
  running: false,
  port: 8080,
  addr: '127.0.0.1',
  intercept_enabled: false,
  request_count: 0,
}

const defaultFilter: main.HistorySearchFilter = {
  query: '',
  method: '',
  host: '',
  min_status: 0,
  max_status: 0,
  body: '',
}

export const useProxyStore = create<ProxyStore>((set, get) => ({
  status: defaultStatus,
  history: [],
  interceptQueue: [],
  selectedEntry: null,
  filter: defaultFilter,
  loading: false,
  error: null,

  setStatus: (status) => { if (status) set({ status }) },
  addHistoryEntry: (entry) =>
    set((state) => ({ history: [entry, ...(state.history || [])].slice(0, 5000) })),
  setHistory: (entries) => set({ history: entries || [] }),
  setInterceptQueue: (queue) => set({ interceptQueue: queue || [] }),
  addToQueue: (item) =>
    set((state) => ({ interceptQueue: [...state.interceptQueue, item] })),
  removeFromQueue: (id) =>
    set((state) => ({
      interceptQueue: state.interceptQueue.filter((i) => i.id !== id),
    })),
  setSelectedEntry: (entry) => set({ selectedEntry: entry }),
  setFilter: (filter) =>
    set((state) => ({ filter: { ...state.filter, ...filter } })),
  setError: (error) => set({ error }),

  fetchStatus: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      const status = await GetProxyStatus()
      if (status) set({ status })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchHistory: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      set({ loading: true })
      const history = await GetHistory(200, 0)
      set({ history: history || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  fetchQueue: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      const queue = await GetInterceptQueue()
      set({ interceptQueue: queue || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  startProxy: async (addr, port) => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      set({ loading: true, error: null })
      await StartProxy(addr, port, '')
      const status = await GetProxyStatus()
      if (status) set({ status, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  stopProxy: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      set({ loading: true, error: null })
      await StopProxy()
      const status = await GetProxyStatus()
      if (status) set({ status, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  forwardRequest: async (id) => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      await ForwardRequest(id)
      get().removeFromQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  dropRequest: async (id) => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      await DropRequest(id)
      get().removeFromQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  clearHistory: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      await ClearHistory()
      set({ history: [], selectedEntry: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  searchHistory: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      set({ loading: true })
      const filter = get().filter
      const results = await SearchHistory(filter)
      set({ history: results || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  setInterceptEnabled: async (enabled) => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      await SetInterceptEnabled(enabled)
      set((state) => ({
        status: { ...state.status, intercept_enabled: enabled },
      }))
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
