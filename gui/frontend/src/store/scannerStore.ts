import { create } from 'zustand'
import { scanner } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import {
  GetFindings,
  ScanURL,
  GetPassiveScanEnabled,
  SetPassiveScanEnabled,
} from '../../wailsjs/go/main/App'

export interface ScanProfile {
  Name: string
  Description: string
  Checks: string[]
  Concurrency: number
  Timeout: number
}

interface ScannerProfileGoApp {
  GetScanProfiles?: () => Promise<ScanProfile[]>
  ScanWithProfile?: (url: string, profileName: string) => Promise<scanner.Finding[]>
}

function getProfileGoApp(): ScannerProfileGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as ScannerProfileGoApp
}

interface ScannerStore {
  findings: scanner.Finding[]
  passiveScanEnabled: boolean
  selectedFinding: scanner.Finding | null
  scanning: boolean
  error: string | null
  severityFilter: string

  profiles: ScanProfile[]
  selectedProfile: string | null

  addFinding: (finding: scanner.Finding) => void
  setFindings: (findings: scanner.Finding[]) => void
  setSelectedFinding: (finding: scanner.Finding | null) => void
  setSeverityFilter: (filter: string) => void
  setError: (error: string | null) => void
  setSelectedProfile: (name: string | null) => void

  fetchFindings: () => Promise<void>
  scanURL: (url: string) => Promise<void>
  fetchPassiveScanEnabled: () => Promise<void>
  togglePassiveScan: (enabled: boolean) => Promise<void>
  fetchProfiles: () => Promise<void>
  scanWithProfile: (url: string, profileName: string) => Promise<void>
}

export const useScannerStore = create<ScannerStore>((set) => ({
  findings: [],
  passiveScanEnabled: false,
  selectedFinding: null,
  scanning: false,
  error: null,
  severityFilter: 'all',
  profiles: [],
  selectedProfile: null,

  addFinding: (finding) =>
    set((state) => ({ findings: [finding, ...(state.findings || [])] })),
  setFindings: (findings) => set({ findings: findings || [] }),
  setSelectedFinding: (finding) => set({ selectedFinding: finding }),
  setSeverityFilter: (filter) => set({ severityFilter: filter }),
  setError: (error) => set({ error }),
  setSelectedProfile: (name) => set({ selectedProfile: name }),

  fetchFindings: async () => {
    if (!isWailsReady()) return
    try {
      const findings = await GetFindings()
      set({ findings: findings || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  scanURL: async (url) => {
    if (!isWailsReady()) return
    try {
      set({ scanning: true, error: null })
      const findings = (await ScanURL(url)) || []
      set((state) => ({ findings: [...findings, ...(state.findings || [])], scanning: false }))
    } catch (e) {
      set({ error: String(e), scanning: false })
    }
  },

  fetchPassiveScanEnabled: async () => {
    if (!isWailsReady()) return
    try {
      const enabled = await GetPassiveScanEnabled()
      set({ passiveScanEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  togglePassiveScan: async (enabled) => {
    if (!isWailsReady()) return
    try {
      await SetPassiveScanEnabled(enabled)
      set({ passiveScanEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  fetchProfiles: async () => {
    if (!isWailsReady()) return
    try {
      const app = getProfileGoApp()
      if (!app.GetScanProfiles) {
        set({ profiles: [] })
        return
      }
      const profiles = await app.GetScanProfiles()
      set({ profiles: profiles || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  scanWithProfile: async (url, profileName) => {
    if (!isWailsReady()) return
    try {
      set({ scanning: true, error: null })
      const app = getProfileGoApp()
      if (!app.ScanWithProfile) {
        set({ error: 'ScanWithProfile not available', scanning: false })
        return
      }
      const findings = (await app.ScanWithProfile(url, profileName)) || []
      set((state) => ({ findings: [...findings, ...(state.findings || [])], scanning: false }))
    } catch (e) {
      set({ error: String(e), scanning: false })
    }
  },
}))
