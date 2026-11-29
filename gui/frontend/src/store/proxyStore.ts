import { create } from 'zustand'
import { main, proxy } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import { bodyToBytes } from '../utils/decodeBody'
import {
  GetProxyStatus,
  GetHistory,
  GetEntry,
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

/**
 * Go sends []byte bodies as base64. Decode them once, on arrival, into real
 * bytes (a Uint8Array, which satisfies the generated number[] type for reading).
 * Views then decode text, hex and length from the same bytes; keeping bodies as
 * guessed-at strings used to leave short bodies as base64 on screen and
 * double-decode bodies that happened to look like base64.
 */
export function normalizeEntry(entry: proxy.RequestEntry): proxy.RequestEntry {
  entry.request_body = bodyToBytes(entry.request_body, 'base64') as unknown as number[]
  entry.response_body = bodyToBytes(entry.response_body, 'base64') as unknown as number[]
  return entry
}

/**
 * History list entries carry at most 64 KiB of each body (the backend's
 * historyListBodyLimit); these flags say when one was cut.
 */
interface ListFlags {
  request_body_truncated?: boolean
  response_body_truncated?: boolean
  request_body_size?: number
  response_body_size?: number
}

export function isTruncated(entry: proxy.RequestEntry | null | undefined): boolean {
  const f = entry as (proxy.RequestEntry & ListFlags) | null | undefined
  return !!f && (!!f.request_body_truncated || !!f.response_body_truncated)
}

/** The whole entry, bodies included. Returns the entry as given when it is already whole or cannot be fetched. */
export async function loadFullEntry(entry: proxy.RequestEntry): Promise<proxy.RequestEntry> {
  if (!isTruncated(entry) || !isWailsReady()) return entry
  try {
    const full = await GetEntry(entry.id)
    return full ? normalizeEntry(full) : entry
  } catch {
    return entry
  }
}

type HistoryListFn = (limit: number, offset: number) => Promise<proxy.RequestEntry[]>

/** GetHistoryList (bodies capped) when the backend has it, else GetHistory. */
function historyPage(limit: number, offset: number): Promise<proxy.RequestEntry[]> {
  const list = (window as unknown as { go?: { main?: { App?: { GetHistoryList?: HistoryListFn } } } }).go?.main?.App?.GetHistoryList
  return list ? list(limit, offset) : GetHistory(limit, offset)
}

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
  annotations: Record<string, { highlight?: string; comment?: string }>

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
  setAnnotation: (entryId: string, highlight?: string, comment?: string) => void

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
  annotations: {},

  setStatus: (status) => { if (status) set({ status }) },
  addHistoryEntry: (entry) =>
    set((state) => ({ history: [...(state.history || []), entry].slice(-5000) })),
  setHistory: (entries) => set({ history: entries || [] }),
  setInterceptQueue: (queue) => set({ interceptQueue: queue || [] }),
  addToQueue: (item) => {
    if (item.entry) item.entry = normalizeEntry(item.entry)
    set((state) => ({ interceptQueue: [...state.interceptQueue, item] }))
  },
  removeFromQueue: (id) =>
    set((state) => ({
      interceptQueue: state.interceptQueue.filter((i) => i.id !== id),
    })),
  setResponseInterceptQueue: (queue) => set({ responseInterceptQueue: queue || [] }),
  addToResponseQueue: (item) => {
    if (item.entry) item.entry = normalizeEntry(item.entry)
    set((state) => ({ responseInterceptQueue: [...state.responseInterceptQueue, item] }))
  },
  removeFromResponseQueue: (id) =>
    set((state) => ({
      responseInterceptQueue: state.responseInterceptQueue.filter((i) => i.id !== id),
    })),
  setSelectedEntry: (entry) => {
    set({ selectedEntry: entry })
    // List entries may hold cut-down bodies; swap in the whole entry.
    if (entry && isTruncated(entry)) {
      void loadFullEntry(entry).then((full) => {
        if (full !== entry && get().selectedEntry?.id === entry.id) set({ selectedEntry: full })
      })
    }
  },
  setFilter: (filter) =>
    set((state) => ({ filter: { ...state.filter, ...filter } })),
  setError: (error) => set({ error }),
  // highlight/comment: undefined leaves the value as it is, '' clears it.
  // The change is saved to the history database, so it survives a restart
  // and protects the entry from history retention pruning.
  setAnnotation: (entryId, highlight, comment) => {
    const current = get().annotations[entryId] || {}
    set({
      annotations: {
        ...get().annotations,
        [entryId]: {
          highlight: highlight !== undefined ? highlight : current.highlight,
          comment: comment !== undefined ? comment : current.comment,
        },
      },
    })
    const app = (window as unknown as { go?: { main?: { App?: {
      SetHistoryHighlight?: (id: string, color: string) => Promise<void>
      SetHistoryComment?: (id: string, comment: string) => Promise<void>
    } } } }).go?.main?.App
    if (highlight !== undefined) void app?.SetHistoryHighlight?.(entryId, highlight).catch((e: unknown) => set({ error: String(e) }))
    if (comment !== undefined) void app?.SetHistoryComment?.(entryId, comment).catch((e: unknown) => set({ error: String(e) }))
  },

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
      const history = await historyPage(200, 0)
      set({ history: (history || []).map(normalizeEntry).reverse(), loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  fetchQueue: async () => {
    if (!isWailsReady()) return
    try {
      const queue = await GetInterceptQueue()
      const normalized = (queue || []).map((item) => {
        if (item.entry) item.entry = normalizeEntry(item.entry)
        return item
      })
      set({ interceptQueue: normalized })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchResponseQueue: async () => {
    if (!isWailsReady()) return
    try {
      const queue = await GetResponseInterceptQueue()
      const normalized = (queue || []).map((item) => {
        if (item.entry) item.entry = normalizeEntry(item.entry)
        return item
      })
      set({ responseInterceptQueue: normalized })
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
      set({ history: (results || []).map(normalizeEntry).reverse(), loading: false })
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
