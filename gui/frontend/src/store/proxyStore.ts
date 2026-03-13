import { create } from 'zustand'
import { main, proxy } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import {
  GetProxyStatus,
  GetHistory,
  GetInterceptQueue,
  GetResponseInterceptQueue,
  GetResponseInterceptEnabled,
  StartProxy,
  StopProxy,
  ForwardRequest,
  DropRequest,
  ForwardResponse,
  DropResponse,
  ModifyAndForwardResponse,
  ClearHistory,
  SearchHistory,
  SetInterceptEnabled,
  SetResponseInterceptEnabled,
} from '../../wailsjs/go/main/App'

interface ProxyStore {
  status: main.ProxyStatus
  history: proxy.RequestEntry[]
  interceptQueue: main.InterceptQueueItem[]
  responseInterceptQueue: main.ResponseInterceptQueueItem[]
  responseInterceptEnabled: boolean
  selectedEntry: proxy.RequestEntry | null
  filter: main.HistorySearchFilter
  loading: boolean
  error: string | null

  setStatus: (status: main.ProxyStatus) => void
  addHistoryEntry: (entry: proxy.RequestEntry) => void
  setHistory: (entries: proxy.RequestEntry[]) => void
  setInterceptQueue: (queue: main.InterceptQueueItem[]) => void
  addToQueue: (item: main.InterceptQueueItem) => void
  removeFromQueue: (id: string) => void
  setResponseInterceptQueue: (queue: main.ResponseInterceptQueueItem[]) => void
  addToResponseQueue: (item: main.ResponseInterceptQueueItem) => void
  removeFromResponseQueue: (id: string) => void
  setSelectedEntry: (entry: proxy.RequestEntry | null) => void
  setFilter: (filter: Partial<main.HistorySearchFilter>) => void
  setError: (error: string | null) => void

  fetchStatus: () => Promise<void>
  fetchHistory: () => Promise<void>
  fetchQueue: () => Promise<void>
  fetchResponseQueue: () => Promise<void>
  fetchResponseInterceptEnabled: () => Promise<void>
  startProxy: (addr: string, port: number) => Promise<void>
  stopProxy: () => Promise<void>
  forwardRequest: (id: string) => Promise<void>
  dropRequest: (id: string) => Promise<void>
  forwardResponse: (id: string) => Promise<void>
  dropResponse: (id: string) => Promise<void>
  modifyAndForwardResponse: (id: string, rawResponse: string) => Promise<void>
  clearHistory: () => Promise<void>
  searchHistory: () => Promise<void>
  setInterceptEnabled: (enabled: boolean) => Promise<void>
  setResponseInterceptEnabled: (enabled: boolean) => Promise<void>
}

// Pre-fetch fallback; overwritten by fetchStatus() which reads backend-defined defaults
const defaultStatus = new main.ProxyStatus({
  running: false,
  port: 8888,
  addr: '127.0.0.1',
  intercept_enabled: false,
  request_count: 0,
})

const defaultFilter = new main.HistorySearchFilter({
  query: '',
  method: '',
  host: '',
  min_status: 0,
  max_status: 0,
  body: '',
})

export const useProxyStore = create<ProxyStore>((set, get) => ({
  status: defaultStatus,
  history: [],
  interceptQueue: [],
  responseInterceptQueue: [],
  responseInterceptEnabled: false,
  selectedEntry: null,
  filter: defaultFilter,
  loading: false,
  error: null,

  setStatus: (status) => { if (status) set({ status }) },
  addHistoryEntry: (entry) =>
    set((state) => ({ history: [...(state.history || []), entry].slice(-5000) })),
  setHistory: (entries) => set({ history: entries || [] }),
  setInterceptQueue: (queue) => set({ interceptQueue: queue || [] }),
  addToQueue: (item) =>
    set((state) => ({ interceptQueue: [...state.interceptQueue, item] })),
  removeFromQueue: (id) =>
    set((state) => ({
      interceptQueue: state.interceptQueue.filter((i) => i.id !== id),
    })),
  setResponseInterceptQueue: (queue) => set({ responseInterceptQueue: queue || [] }),
  addToResponseQueue: (item) =>
    set((state) => ({ responseInterceptQueue: [...state.responseInterceptQueue, item] })),
  removeFromResponseQueue: (id) =>
    set((state) => ({
      responseInterceptQueue: state.responseInterceptQueue.filter((i) => i.id !== id),
    })),
  setSelectedEntry: (entry) => set({ selectedEntry: entry }),
  setFilter: (filter) =>
    set((state) => ({ filter: { ...state.filter, ...filter } })),
  setError: (error) => set({ error }),

  fetchStatus: async () => {
    if (!isWailsReady()) return
    try {
      const status = await GetProxyStatus()
      if (status) set({ status })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchHistory: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true })
      const history = await GetHistory(200, 0)
      set({ history: (history || []).reverse(), loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  fetchQueue: async () => {
    if (!isWailsReady()) return
    try {
      const queue = await GetInterceptQueue()
      set({ interceptQueue: queue || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchResponseQueue: async () => {
    if (!isWailsReady()) return
    try {
      const queue = await GetResponseInterceptQueue()
      set({ responseInterceptQueue: queue || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchResponseInterceptEnabled: async () => {
    if (!isWailsReady()) return
    try {
      const enabled = await GetResponseInterceptEnabled()
      set({ responseInterceptEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  startProxy: async (addr, port) => {
    if (!isWailsReady()) return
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
    if (!isWailsReady()) return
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
    if (!isWailsReady()) return
    try {
      await ForwardRequest(id)
      get().removeFromQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  dropRequest: async (id) => {
    if (!isWailsReady()) return
    try {
      await DropRequest(id)
      get().removeFromQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  forwardResponse: async (id) => {
    if (!isWailsReady()) return
    try {
      await ForwardResponse(id)
      get().removeFromResponseQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  dropResponse: async (id) => {
    if (!isWailsReady()) return
    try {
      await DropResponse(id)
      get().removeFromResponseQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  modifyAndForwardResponse: async (id, rawResponse) => {
    if (!isWailsReady()) return
    try {
      await ModifyAndForwardResponse(id, rawResponse)
      get().removeFromResponseQueue(id)
    } catch (e) {
      set({ error: String(e) })
    }
  },

  clearHistory: async () => {
    if (!isWailsReady()) return
    try {
      await ClearHistory()
      set({ history: [], selectedEntry: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  searchHistory: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true })
      const filter = get().filter
      const results = await SearchHistory(filter)
      set({ history: (results || []).reverse(), loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  setInterceptEnabled: async (enabled) => {
    if (!isWailsReady()) return
    try {
      await SetInterceptEnabled(enabled)
      set((state) => ({
        status: { ...state.status, intercept_enabled: enabled },
      }))
    } catch (e) {
      set({ error: String(e) })
    }
  },

  setResponseInterceptEnabled: async (enabled) => {
    if (!isWailsReady()) return
    try {
      await SetResponseInterceptEnabled(enabled)
      set({ responseInterceptEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
