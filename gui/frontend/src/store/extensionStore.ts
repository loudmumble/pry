import { create } from 'zustand'
import { main, marketplace } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import {
  GetExtensions,
  LoadExtension,
  UnloadExtension,
  ToggleExtension,
  GetMarketplace,
  InstallFromMarketplace,
  GetExtensionProfiles,
  ApplyExtensionProfile,
} from '../../wailsjs/go/main/App'

export interface ExtensionLog {
  id: string
  extensionId: string
  message: string
  level: string
  timestamp: Date
}

export interface ExtensionProfile {
  id: string
  name: string
  description: string
  extensions: string[] | null
}

interface ExtensionStore {
  extensions: main.ExtensionInfo[]
  marketplace: marketplace.MarketplaceItem[]
  profiles: ExtensionProfile[]
  activeProfile: string | null
  logs: ExtensionLog[]
  selectedExtension: main.ExtensionInfo | null
  installingId: string | null
  loading: boolean
  error: string | null
  activeTab: 'installed' | 'marketplace' | 'bchecks'

  setExtensions: (extensions: main.ExtensionInfo[]) => void
  setMarketplace: (items: marketplace.MarketplaceItem[]) => void
  addLog: (log: Omit<ExtensionLog, 'id' | 'timestamp'>) => void
  setSelectedExtension: (ext: main.ExtensionInfo | null) => void
  setActiveTab: (tab: ExtensionStore['activeTab']) => void
  setError: (error: string | null) => void

  fetchExtensions: () => Promise<void>
  fetchMarketplace: () => Promise<void>
  fetchProfiles: () => Promise<void>
  applyProfile: (profileId: string) => Promise<void>
  loadExtension: (path: string) => Promise<void>
  unloadExtension: (id: string) => Promise<void>
  toggleExtension: (id: string, enabled: boolean) => Promise<void>
  installFromMarketplace: (id: string) => Promise<void>
}

export const useExtensionStore = create<ExtensionStore>((set) => ({
  extensions: [],
  marketplace: [],
  profiles: [],
  activeProfile: null,
  logs: [],
  selectedExtension: null,
  installingId: null,
  loading: false,
  error: null,
  activeTab: 'installed',

  setExtensions: (extensions) => set({ extensions: extensions || [] }),
  setMarketplace: (items) => set({ marketplace: items || [] }),
  addLog: (log) =>
    set((state) => ({
      logs: [
        ...(state.logs || []),
        { ...log, id: `${Date.now()}-${Math.random()}`, timestamp: new Date() },
      ].slice(-500),
    })),
  setSelectedExtension: (ext) => set({ selectedExtension: ext }),
  setActiveTab: (tab) => set({ activeTab: tab }),
  setError: (error) => set({ error }),

  fetchExtensions: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true })
      const extensions = await GetExtensions()
      set({ extensions: extensions || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  fetchMarketplace: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true })
      const items = await GetMarketplace()
      set({ marketplace: items || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  loadExtension: async (path) => {
    if (!isWailsReady()) return
    try {
      await LoadExtension(path)
      const extensions = await GetExtensions()
      set({ extensions: extensions || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  unloadExtension: async (id) => {
    if (!isWailsReady()) return
    try {
      await UnloadExtension(id)
      set((state) => ({
        extensions: (state.extensions || []).filter((e) => e.id !== id),
      }))
    } catch (e) {
      set({ error: String(e) })
    }
  },

  toggleExtension: async (id, enabled) => {
    if (!isWailsReady()) return
    try {
      await ToggleExtension(id, enabled)
      set((state) => ({
        extensions: (state.extensions || []).map((e) =>
          e.id === id ? { ...e, enabled } : e
        ),
      }))
    } catch (e) {
      set({ error: String(e) })
    }
  },

  installFromMarketplace: async (id) => {
    if (!isWailsReady()) return
    try {
      set({ installingId: id })
      await InstallFromMarketplace(id)
      const extensions = await GetExtensions()
      set({ extensions: extensions || [], installingId: null })
    } catch (e) {
      set({ error: String(e), installingId: null })
    }
  },

  fetchProfiles: async () => {
    if (!isWailsReady()) return
    try {
      const profiles = await GetExtensionProfiles()
      set({ profiles: profiles || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  applyProfile: async (profileId) => {
    if (!isWailsReady()) return
    try {
      await ApplyExtensionProfile(profileId)
      const extensions = await GetExtensions()
      set({ extensions: extensions || [], activeProfile: profileId })
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
