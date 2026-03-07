import { create } from 'zustand'
import { scanner } from '../../wailsjs/go/models'
import {
  GetFindings,
  ScanURL,
  GetPassiveScanEnabled,
  SetPassiveScanEnabled,
} from '../../wailsjs/go/main/App'

interface ScannerStore {
  findings: scanner.Finding[]
  passiveScanEnabled: boolean
  selectedFinding: scanner.Finding | null
  scanning: boolean
  error: string | null
  severityFilter: string

  addFinding: (finding: scanner.Finding) => void
  setFindings: (findings: scanner.Finding[]) => void
  setSelectedFinding: (finding: scanner.Finding | null) => void
  setSeverityFilter: (filter: string) => void
  setError: (error: string | null) => void

  fetchFindings: () => Promise<void>
  scanURL: (url: string) => Promise<void>
  fetchPassiveScanEnabled: () => Promise<void>
  togglePassiveScan: (enabled: boolean) => Promise<void>
}

export const useScannerStore = create<ScannerStore>((set) => ({
  findings: [],
  passiveScanEnabled: false,
  selectedFinding: null,
  scanning: false,
  error: null,
  severityFilter: 'all',

  addFinding: (finding) =>
    set((state) => ({ findings: [finding, ...(state.findings || [])] })),
  setFindings: (findings) => set({ findings: findings || [] }),
  setSelectedFinding: (finding) => set({ selectedFinding: finding }),
  setSeverityFilter: (filter) => set({ severityFilter: filter }),
  setError: (error) => set({ error }),

  fetchFindings: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      const findings = await GetFindings()
      set({ findings: findings || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  scanURL: async (url) => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      set({ scanning: true, error: null })
      const findings = (await ScanURL(url)) || []
      set((state) => ({ findings: [...findings, ...(state.findings || [])], scanning: false }))
    } catch (e) {
      set({ error: String(e), scanning: false })
    }
  },

  fetchPassiveScanEnabled: async () => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      const enabled = await GetPassiveScanEnabled()
      set({ passiveScanEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  togglePassiveScan: async (enabled) => {
    if (typeof window === 'undefined' || !(window as any).go) return
    try {
      await SetPassiveScanEnabled(enabled)
      set({ passiveScanEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
