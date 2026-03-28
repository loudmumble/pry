import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import { main, proxy } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'

/**
 * Decode a body value that may be:
 *   - a base64 string (from Go Wails API: []byte → JSON → base64)
 *   - a plain string (from proxy:request real-time event: string([]byte))
 *   - a number[] (legacy Wails model type annotation)
 *
 * Always returns a UTF-8 string suitable for display.
 */
export function decodeGoBody(body: unknown): string {
  if (!body) return ''
  if (Array.isArray(body)) {
    if (body.length === 0) return ''
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(body as number[]))
  }
  if (typeof body === 'string') {
    // Attempt base64 decode first — Wails always base64-encodes []byte via encoding/json.
    // If the string is valid base64 AND decoding yields printable UTF-8, use decoded form.
    // Fall back to the raw string (real-time event bodies are plain UTF-8 strings).
    try {
      const binaryStr = atob(body)
      const bytes = new Uint8Array(binaryStr.length)
      for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i)
      const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
      // Heuristic: if base64 decoding produces a longer or structurally different result
      // that starts with a printable char, prefer decoded. Otherwise keep original.
      // A plain-text string will also decode "successfully" but the result will be garbage
      // unless it happens to be valid base64. We check: if the decoded length differs
      // or the decoded string starts with a printable char (HTML, JSON, etc) use it.
      if (decoded.length !== body.length || decoded !== body) {
        return decoded
      }
    } catch {
      // Not valid base64 — return as-is
    }
    return body
  }
  return ''
}

/** Normalize a RequestEntry from the Wails API so bodies are always decoded strings. */
function normalizeEntry(entry: proxy.RequestEntry): proxy.RequestEntry {
  entry.request_body = decodeGoBody(entry.request_body) as unknown as number[]
  entry.response_body = decodeGoBody(entry.response_body) as unknown as number[]
  return entry
}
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

export interface InterceptRule {
  id: string
  enabled: boolean
  matchType: 'url' | 'method' | 'host' | 'path' | 'mime' | 'extension' | 'status'
  condition: 'matches' | 'not_matches'
  value: string
  isRegex: boolean
}

export interface UpstreamProxy {
  enabled: boolean
  host: string
  port: number
  type: 'HTTP' | 'SOCKS4' | 'SOCKS5'
}

const defaultInterceptRules: InterceptRule[] = [
  { id: '1', enabled: true, matchType: 'url', condition: 'matches', value: '.*', isRegex: true },
  { id: '2', enabled: true, matchType: 'extension', condition: 'not_matches', value: 'css|js|png|jpg|gif|ico|svg|woff|woff2|ttf|eot', isRegex: true },
]

const defaultResponseModifications: Record<string, boolean> = {
  unhideHiddenFields: true,
  highlightUnhiddenFields: true,
  enableDisabledFields: true,
  removeMaxlength: true,
  removeFormValidation: true,
  removeAllJavascript: false,
  removeObjectTags: false,
  convertHttpsToHttp: false,
  removeSecureCookieFlag: false,
}

const defaultUpstreamProxy: UpstreamProxy = {
  enabled: false,
  host: '',
  port: 8080,
  type: 'HTTP',
}

interface PersistedProxyState {
  interceptRules: InterceptRule[]
  responseModifications: Record<string, boolean>
  upstreamProxy: UpstreamProxy
  http2Enabled: boolean
}

interface PersistedProxyActions {
  addInterceptRule: (rule: InterceptRule) => void
  removeInterceptRule: (id: string) => void
  toggleInterceptRule: (id: string) => void
  updateInterceptRule: (id: string, updates: Partial<InterceptRule>) => void
  setResponseModification: (key: string, enabled: boolean) => void
  setUpstreamProxy: (updates: Partial<UpstreamProxy>) => void
  setHttp2Enabled: (enabled: boolean) => void
}

export const useProxyOptionsStore = create<PersistedProxyState & PersistedProxyActions>()(
  persist(
    (set) => ({
      interceptRules: defaultInterceptRules,
      responseModifications: defaultResponseModifications,
      upstreamProxy: defaultUpstreamProxy,
      http2Enabled: false,

      addInterceptRule: (rule) =>
        set((state) => ({ interceptRules: [...state.interceptRules, rule] })),
      removeInterceptRule: (id) =>
        set((state) => ({ interceptRules: state.interceptRules.filter((r) => r.id !== id) })),
      toggleInterceptRule: (id) =>
        set((state) => ({
          interceptRules: state.interceptRules.map((r) =>
            r.id === id ? { ...r, enabled: !r.enabled } : r
          ),
        })),
      updateInterceptRule: (id, updates) =>
        set((state) => ({
          interceptRules: state.interceptRules.map((r) =>
            r.id === id ? { ...r, ...updates } : r
          ),
        })),
      setResponseModification: (key, enabled) =>
        set((state) => ({
          responseModifications: { ...state.responseModifications, [key]: enabled },
        })),
      setUpstreamProxy: (updates) =>
        set((state) => ({
          upstreamProxy: { ...state.upstreamProxy, ...updates },
        })),
      setHttp2Enabled: (enabled) => set({ http2Enabled: enabled }),
    }),
    { name: 'pry-proxy-options' }
  )
)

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
  port: 8080,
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
  setSelectedEntry: (entry) => set({ selectedEntry: entry }),
  setFilter: (filter) =>
    set((state) => ({ filter: { ...state.filter, ...filter } })),
  setError: (error) => set({ error }),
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
      const history = await GetHistory(200, 0)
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
