import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

interface CollaboratorStatus {
  registered: boolean
  server_url: string
  correlation_id: string
}

interface CollaboratorInteraction {
  protocol: string
  full_id: string
  unique_id: string
  raw_request: string
  raw_response: string
  remote_address: string
  timestamp: string
}

interface CollaboratorGoApp {
  CollaboratorRegister: (serverURL: string) => Promise<void>
  CollaboratorDeregister: () => Promise<void>
  CollaboratorGetStatus: () => Promise<CollaboratorStatus>
  CollaboratorPoll: () => Promise<CollaboratorInteraction[]>
  CollaboratorGeneratePayload: (protocol: string) => Promise<string>
  CollaboratorGenerateAllPayloads: () => Promise<Record<string, string>>
}

function getCollaboratorApp(): CollaboratorGoApp | null {
  if (!isWailsReady()) return null
  const w = window as unknown as { go: { main: { App: CollaboratorGoApp } } }
  return w.go?.main?.App ?? null
}

interface CollaboratorStore {
  status: CollaboratorStatus
  interactions: CollaboratorInteraction[]
  payloads: Record<string, string>
  polling: boolean
  pollIntervalId: ReturnType<typeof setInterval> | null
  error: string | null
  loading: boolean
  selectedInteraction: CollaboratorInteraction | null

  setError: (error: string | null) => void
  setSelectedInteraction: (ix: CollaboratorInteraction | null) => void

  register: (serverURL: string) => Promise<void>
  deregister: () => Promise<void>
  fetchStatus: () => Promise<void>
  poll: () => Promise<void>
  generatePayloads: () => Promise<void>
  startPolling: (intervalMs?: number) => void
  stopPolling: () => void
}

const defaultStatus: CollaboratorStatus = {
  registered: false,
  server_url: '',
  correlation_id: '',
}

export const useCollaboratorStore = create<CollaboratorStore>((set, get) => ({
  status: defaultStatus,
  interactions: [],
  payloads: {},
  polling: false,
  pollIntervalId: null,
  error: null,
  loading: false,
  selectedInteraction: null,

  setError: (error) => set({ error }),
  setSelectedInteraction: (ix) => set({ selectedInteraction: ix }),

  register: async (serverURL) => {
    const app = getCollaboratorApp()
    if (!app) return
    try {
      set({ loading: true, error: null })
      await app.CollaboratorRegister(serverURL)
      const status = await app.CollaboratorGetStatus()
      set({ status, loading: false })
      await get().generatePayloads()
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  deregister: async () => {
    const app = getCollaboratorApp()
    if (!app) return
    try {
      get().stopPolling()
      await app.CollaboratorDeregister()
      set({ status: defaultStatus, interactions: [], payloads: {}, polling: false, error: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchStatus: async () => {
    const app = getCollaboratorApp()
    if (!app) return
    try {
      const status = await app.CollaboratorGetStatus()
      set({ status, error: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  poll: async () => {
    const app = getCollaboratorApp()
    if (!app) return
    try {
      const newInteractions = await app.CollaboratorPoll()
      if (newInteractions && newInteractions.length > 0) {
        set((state) => ({
          interactions: [...state.interactions, ...newInteractions],
          error: null,
        }))
      }
    } catch (e) {
      set({ error: String(e) })
    }
  },

  generatePayloads: async () => {
    const app = getCollaboratorApp()
    if (!app) return
    try {
      const payloads = await app.CollaboratorGenerateAllPayloads()
      set({ payloads: payloads || {}, error: null })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  startPolling: (intervalMs = 5000) => {
    const state = get()
    if (state.pollIntervalId) return
    const id = setInterval(() => {
      get().poll()
    }, intervalMs)
    set({ polling: true, pollIntervalId: id })
    get().poll()
  },

  stopPolling: () => {
    const state = get()
    if (state.pollIntervalId) {
      clearInterval(state.pollIntervalId)
    }
    set({ polling: false, pollIntervalId: null })
  },
}))
