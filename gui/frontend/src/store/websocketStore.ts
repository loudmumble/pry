import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'
import { encodePayload, normalizeFrame, parseHeaderLines, toWsUrl, type PayloadMode, type WSFrame } from '../utils/wsFrames'

export type { WSFrame }

interface WebSocketGoApp {
  WSSetInterceptEnabled?: (enabled: boolean) => Promise<void>
  WSGetFrames?: (limit: number, offset: number) => Promise<unknown[]>
  WSClearFrames?: () => Promise<void>
  // Added with the WebSocket repeater and frame interception; absent from
  // builds made before them.
  WSInterceptDecide?: (frameId: string, action: string, payload: string, isBase64: boolean, modified: boolean) => Promise<void>
  WSRepeaterOpen?: (url: string, headers: Record<string, string>) => Promise<string>
  WSRepeaterSend?: (sessionId: string, opcode: number, payload: string, isBase64: boolean) => Promise<void>
  WSRepeaterClose?: (sessionId: string) => Promise<void>
}

const NEEDS_REBUILD = 'This needs a rebuilt application (run ./install.sh or wails build)'

function getGoApp(): WebSocketGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as WebSocketGoApp
}

interface WailsRuntime {
  EventsOn: (event: string, callback: (...args: unknown[]) => void) => () => void
}

function getRuntime(): WailsRuntime | null {
  const rt = (window as unknown as { runtime?: WailsRuntime }).runtime
  return rt && typeof rt.EventsOn === 'function' ? rt : null
}

export interface WSSession {
  id: string
  url: string
  open: boolean
  /** Why the session ended, once it has. */
  reason: string
  frames: WSFrame[]
}

/** Frames kept per repeater session. */
const SESSION_FRAME_LIMIT = 2000

interface WebSocketStore {
  frames: WSFrame[]
  /** Frames the proxy is holding for a decision, oldest first. */
  held: WSFrame[]
  interceptEnabled: boolean
  selectedFrame: WSFrame | null
  loading: boolean
  error: string | null

  sessions: WSSession[]
  activeSessionId: string | null
  connecting: boolean

  setSelectedFrame: (frame: WSFrame | null) => void
  toggleIntercept: (enabled: boolean) => Promise<void>
  fetchFrames: (limit?: number, offset?: number) => Promise<void>
  clearFrames: () => Promise<void>
  /** Forward (optionally with an edited payload) or drop a held frame. */
  decide: (frameId: string, action: 'forward' | 'drop', edited?: { input: string; mode: PayloadMode }) => Promise<string | null>

  openSession: (url: string, headerText: string) => Promise<string | null>
  sendFrame: (sessionId: string, opcode: number, input: string, mode: PayloadMode) => Promise<string | null>
  closeSession: (sessionId: string) => Promise<void>
  removeSession: (sessionId: string) => void
  setActiveSession: (sessionId: string | null) => void

  /** Listens for backend events. Safe to call more than once. */
  subscribe: () => void
}

let subscribed = false

export const useWebSocketStore = create<WebSocketStore>((set, get) => ({
  frames: [],
  held: [],
  interceptEnabled: false,
  selectedFrame: null,
  loading: false,
  error: null,
  sessions: [],
  activeSessionId: null,
  connecting: false,

  setSelectedFrame: (frame) => set({ selectedFrame: frame }),

  toggleIntercept: async (enabled) => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (!app.WSSetInterceptEnabled) {
        set({ error: NEEDS_REBUILD })
        return
      }
      get().subscribe()
      await app.WSSetInterceptEnabled(enabled)
      // Turning interception off releases whatever was held.
      set(enabled ? { interceptEnabled: true, error: null } : { interceptEnabled: false, held: [], error: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchFrames: async (limit = 1000, offset = 0) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.WSGetFrames) {
        set({ error: NEEDS_REBUILD, loading: false })
        return
      }
      const frames = ((await app.WSGetFrames(limit, offset)) || []).map(normalizeFrame)
      const selected = get().selectedFrame
      set({
        frames,
        loading: false,
        selectedFrame: selected ? frames.find((f) => f.id === selected.id) ?? null : null,
      })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  clearFrames: async () => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (!app.WSClearFrames) {
        set({ error: NEEDS_REBUILD })
        return
      }
      await app.WSClearFrames()
      set({ frames: [], selectedFrame: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  decide: async (frameId, action, edited) => {
    const app = getGoApp()
    if (!app.WSInterceptDecide) return NEEDS_REBUILD
    let payload = ''
    let isBase64 = false
    if (edited) {
      const enc = encodePayload(edited.input, edited.mode)
      if ('error' in enc) return enc.error
      payload = enc.payload
      isBase64 = enc.isBase64
    }
    try {
      await app.WSInterceptDecide(frameId, action, payload, isBase64, !!edited)
    } catch (e) {
      // A frame that timed out or was released is gone either way.
      set((s) => ({ held: s.held.filter((f) => f.id !== frameId) }))
      return String(e)
    }
    set((s) => ({ held: s.held.filter((f) => f.id !== frameId) }))
    void get().fetchFrames()
    return null
  },

  openSession: async (url, headerText) => {
    const app = getGoApp()
    if (!app.WSRepeaterOpen) return NEEDS_REBUILD
    const target = toWsUrl(url)
    if (!/^wss?:\/\/[^/\s]+/i.test(target)) return 'Enter a ws:// or wss:// URL'
    const parsed = parseHeaderLines(headerText)
    if ('error' in parsed) return parsed.error
    get().subscribe()
    set({ connecting: true })
    try {
      const id = await app.WSRepeaterOpen(target, parsed.headers)
      set((s) => ({
        // Frames can arrive before this promise resolves; keep them.
        sessions: s.sessions.some((x) => x.id === id)
          ? s.sessions.map((x) => (x.id === id ? { ...x, url: target } : x))
          : [...s.sessions, { id, url: target, open: true, reason: '', frames: [] }],
        activeSessionId: id,
        connecting: false,
      }))
      return null
    } catch (e) {
      set({ connecting: false })
      return String(e)
    }
  },

  sendFrame: async (sessionId, opcode, input, mode) => {
    const app = getGoApp()
    if (!app.WSRepeaterSend) return NEEDS_REBUILD
    const enc = encodePayload(input, mode)
    if ('error' in enc) return enc.error
    try {
      await app.WSRepeaterSend(sessionId, opcode, enc.payload, enc.isBase64)
      return null
    } catch (e) {
      return String(e)
    }
  },

  closeSession: async (sessionId) => {
    try {
      await getGoApp().WSRepeaterClose?.(sessionId)
    } catch {
      // Already closed.
    }
  },

  removeSession: (sessionId) => {
    void get().closeSession(sessionId)
    set((s) => {
      const sessions = s.sessions.filter((x) => x.id !== sessionId)
      return {
        sessions,
        activeSessionId: s.activeSessionId === sessionId ? sessions[sessions.length - 1]?.id ?? null : s.activeSessionId,
      }
    })
  },

  setActiveSession: (sessionId) => set({ activeSessionId: sessionId }),

  subscribe: () => {
    if (subscribed) return
    const rt = getRuntime()
    if (!rt) return
    subscribed = true

    rt.EventsOn('ws:intercepted', (data: unknown) => {
      const frame = normalizeFrame(data)
      set((s) => (s.held.some((f) => f.id === frame.id) ? s : { held: [...s.held, frame] }))
    })
    rt.EventsOn('ws:released', (data: unknown) => {
      set((s) => ({ held: s.held.filter((f) => f.id !== data) }))
    })
    rt.EventsOn('wsrepeater:frame', (data: unknown) => {
      const sessionId = String((data as { session_id?: string } | null)?.session_id ?? '')
      if (!sessionId) return
      const frame = normalizeFrame(data)
      set((s) => {
        const known = s.sessions.some((x) => x.id === sessionId)
        const sessions = known ? s.sessions : [...s.sessions, { id: sessionId, url: '', open: true, reason: '', frames: [] }]
        return {
          sessions: sessions.map((x) =>
            x.id === sessionId ? { ...x, frames: [...x.frames, frame].slice(-SESSION_FRAME_LIMIT) } : x),
        }
      })
    })
    rt.EventsOn('wsrepeater:closed', (data: unknown) => {
      const d = (data ?? {}) as { session_id?: string; reason?: string }
      set((s) => ({
        sessions: s.sessions.map((x) => (x.id === d.session_id ? { ...x, open: false, reason: d.reason || 'closed' } : x)),
      }))
    })
  },
}))
