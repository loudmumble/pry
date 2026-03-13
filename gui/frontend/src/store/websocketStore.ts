import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface WSFrame {
  ID: string
  Direction: string
  Opcode: number
  Payload: number[]
  Timestamp: string
  Masked: boolean
  Modified: boolean
}

interface WebSocketGoApp {
  WSSetInterceptEnabled?: (enabled: boolean) => Promise<void>
  WSGetFrames?: (limit: number, offset: number) => Promise<WSFrame[]>
  WSClearFrames?: () => Promise<void>
}

function getGoApp(): WebSocketGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as WebSocketGoApp
}

interface WebSocketStore {
  frames: WSFrame[]
  interceptEnabled: boolean
  selectedFrame: WSFrame | null
  loading: boolean
  error: string | null

  setSelectedFrame: (frame: WSFrame | null) => void

  toggleIntercept: (enabled: boolean) => Promise<void>
  fetchFrames: (limit?: number, offset?: number) => Promise<void>
  clearFrames: () => Promise<void>
}

export const useWebSocketStore = create<WebSocketStore>((set) => ({
  frames: [],
  interceptEnabled: false,
  selectedFrame: null,
  loading: false,
  error: null,

  setSelectedFrame: (frame) => set({ selectedFrame: frame }),

  toggleIntercept: async (enabled) => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (!app.WSSetInterceptEnabled) {
        set({ error: 'WSSetInterceptEnabled not available' })
        return
      }
      await app.WSSetInterceptEnabled(enabled)
      set({ interceptEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchFrames: async (limit = 500, offset = 0) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.WSGetFrames) {
        set({ error: 'WSGetFrames not available', loading: false })
        return
      }
      const frames = await app.WSGetFrames(limit, offset)
      set({ frames: frames || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  clearFrames: async () => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (!app.WSClearFrames) {
        set({ error: 'WSClearFrames not available' })
        return
      }
      await app.WSClearFrames()
      set({ frames: [], selectedFrame: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
