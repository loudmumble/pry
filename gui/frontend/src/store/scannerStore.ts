import { create } from 'zustand'
import { scanner } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import {
  GetFindings,
  ClearFindings as ClearFindingsAPI,
  ScanURL,
  GetPassiveScanEnabled,
  SetPassiveScanEnabled,
  GetAutoFuzzEnabled,
  SetAutoFuzzEnabled,
} from '../../wailsjs/go/main/App'

export interface ScanProfile {
  Name: string
  Description: string
  Checks: string[]
  Concurrency: number
  Timeout: number
}

export interface ScanTask {
  id: string
  targetUrl: string
  profile: string
  status: 'queued' | 'running' | 'paused' | 'complete' | 'failed'
  progress: number
  findingsCount: number
  startTime: number
  endTime?: number
  error?: string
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

/** Module-level map to track progress simulation intervals per scan task */
const progressIntervals = new Map<string, ReturnType<typeof setInterval>>()

interface ScannerStore {
  findings: scanner.Finding[]
  passiveScanEnabled: boolean
  autoFuzzEnabled: boolean
  selectedFinding: scanner.Finding | null
  scanning: boolean
  error: string | null
  severityFilter: string

  // Dismiss tracking
  dismissedIds: Set<string>
  dismissedCheckTypes: Set<string>

  profiles: ScanProfile[]
  selectedProfile: string | null

  scanQueue: ScanTask[]
  discoveryResults: string[]
  discoveryRunning: boolean
  startDiscovery: (domain: string) => Promise<void>
  clearDiscovery: () => void

  addFinding: (finding: scanner.Finding) => void
  setFindings: (findings: scanner.Finding[]) => void
  setSelectedFinding: (finding: scanner.Finding | null) => void
  setSeverityFilter: (filter: string) => void
  setError: (error: string | null) => void
  setSelectedProfile: (name: string | null) => void

  // Dismiss actions
  dismissFinding: (finding: scanner.Finding) => void
  dismissCheckType: (checkName: string) => void
  restoreDismissed: () => void

  addScanTask: (task: ScanTask) => void
  updateScanTask: (id: string, updates: Partial<ScanTask>) => void
  removeScanTask: (id: string) => void
  clearCompletedScans: () => void
  clearFindings: () => Promise<void>
  queueScan: (url: string, profile?: string) => Promise<void>

  fetchFindings: () => Promise<void>
  scanURL: (url: string) => Promise<void>
  fetchPassiveScanEnabled: () => Promise<void>
  togglePassiveScan: (enabled: boolean) => Promise<void>
  fetchAutoFuzzEnabled: () => Promise<void>
  toggleAutoFuzz: (enabled: boolean) => Promise<void>
  fetchProfiles: () => Promise<void>
  scanWithProfile: (url: string, profileName: string) => Promise<void>
}

/** Generate a unique ID for a finding based on its key fields */
function findingId(f: scanner.Finding): string {
  return `${f.check_name}:${f.url}:${f.parameter || ''}:${f.payload || ''}`
}

export const useScannerStore = create<ScannerStore>((set, get) => ({
  findings: [],
  passiveScanEnabled: false,
  autoFuzzEnabled: false,
  dismissedIds: new Set<string>(),
  dismissedCheckTypes: new Set<string>(),
  selectedFinding: null,
  scanning: false,
  error: null,
  severityFilter: 'all',
  profiles: [],
  selectedProfile: null,
  scanQueue: [],
  discoveryResults: [],
  discoveryRunning: false,

  addFinding: (finding) =>
    set((state) => ({ findings: [finding, ...(state.findings || [])] })),
  setFindings: (findings) => set({ findings: findings || [] }),
  setSelectedFinding: (finding) => set({ selectedFinding: finding }),
  setSeverityFilter: (filter) => set({ severityFilter: filter }),
  setError: (error) => set({ error }),
  setSelectedProfile: (name) => set({ selectedProfile: name }),

  addScanTask: (task) =>
    set((state) => ({ scanQueue: [...state.scanQueue, task] })),

  updateScanTask: (id, updates) =>
    set((state) => ({
      scanQueue: state.scanQueue.map((t) =>
        t.id === id ? { ...t, ...updates } : t
      ),
    })),

  removeScanTask: (id) => {
    const existing = progressIntervals.get(id)
    if (existing) {
      clearInterval(existing)
      progressIntervals.delete(id)
    }
    set((state) => ({
      scanQueue: state.scanQueue.filter((t) => t.id !== id),
    }))
  },

  clearCompletedScans: () =>
    set((state) => ({
      scanQueue: state.scanQueue.filter(
        (t) => t.status !== 'complete' && t.status !== 'failed'
      ),
    })),

  dismissFinding: (finding) => {
    const id = findingId(finding)
    set((state) => {
      const next = new Set(state.dismissedIds)
      next.add(id)
      return { dismissedIds: next, selectedFinding: state.selectedFinding === finding ? null : state.selectedFinding }
    })
  },

  dismissCheckType: (checkName) => {
    set((state) => {
      const next = new Set(state.dismissedCheckTypes)
      next.add(checkName)
      return { dismissedCheckTypes: next, selectedFinding: null }
    })
  },

  restoreDismissed: () => {
    set({ dismissedIds: new Set(), dismissedCheckTypes: new Set() })
  },

  clearFindings: async () => {
    if (!isWailsReady()) return
    try {
      await ClearFindingsAPI()
      set({ findings: [], selectedFinding: null, dismissedIds: new Set(), dismissedCheckTypes: new Set() })
    } catch (e) {
      console.error('[pry] ClearFindings failed:', e)
    }
  },

  queueScan: async (url, profile) => {
    if (!isWailsReady()) return
    const id = crypto.randomUUID()
    const task: ScanTask = {
      id,
      targetUrl: url,
      profile: profile || 'default',
      status: 'running',
      progress: 0,
      findingsCount: 0,
      startTime: Date.now(),
    }
    set((state) => ({
      scanQueue: [...state.scanQueue, task],
      scanning: true,
      error: null,
    }))

    const interval = setInterval(() => {
      const current = get().scanQueue.find((t) => t.id === id)
      if (!current || current.status !== 'running') {
        clearInterval(interval)
        progressIntervals.delete(id)
        return
      }
      const increment = Math.random() * 6 + 1
      set((state) => ({
        scanQueue: state.scanQueue.map((t) =>
          t.id === id && t.status === 'running'
            ? { ...t, progress: Math.min(t.progress + increment, 92) }
            : t
        ),
      }))
    }, 600)
    progressIntervals.set(id, interval)

    try {
      let findings: scanner.Finding[] = []
      if (profile) {
        const app = getProfileGoApp()
        if (app.ScanWithProfile) {
          findings = (await app.ScanWithProfile(url, profile)) || []
        }
      } else {
        const result = await ScanURL(url)
        // ScanURL now returns an opID string; findings arrive via scanner:complete event
        findings = Array.isArray(result) ? result : []
      }

      clearInterval(interval)
      progressIntervals.delete(id)

      set((state) => ({
        scanQueue: state.scanQueue.map((t) =>
          t.id === id
            ? {
                ...t,
                status: 'complete' as const,
                progress: 100,
                findingsCount: findings.length,
                endTime: Date.now(),
              }
            : t
        ),
        findings: [...findings, ...(state.findings || [])],
        scanning: state.scanQueue.some(
          (t) => t.id !== id && t.status === 'running'
        ),
      }))
    } catch (e) {
      clearInterval(interval)
      progressIntervals.delete(id)

      set((state) => ({
        scanQueue: state.scanQueue.map((t) =>
          t.id === id
            ? {
                ...t,
                status: 'failed' as const,
                error: String(e),
                endTime: Date.now(),
              }
            : t
        ),
        scanning: state.scanQueue.some(
          (t) => t.id !== id && t.status === 'running'
        ),
        error: String(e),
      }))
    }
  },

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
      const result = await ScanURL(url)
      // ScanURL now returns opID string; findings arrive via scanner:complete/scanner:finding events
      const findings = Array.isArray(result) ? result : []
      if (findings.length > 0) {
        set((state) => ({ findings: [...findings, ...(state.findings || [])], scanning: false }))
      } else {
        set({ scanning: false })
      }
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

  fetchAutoFuzzEnabled: async () => {
    if (!isWailsReady()) return
    try {
      const enabled = await GetAutoFuzzEnabled()
      set({ autoFuzzEnabled: enabled })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  toggleAutoFuzz: async (enabled) => {
    if (!isWailsReady()) return
    try {
      await SetAutoFuzzEnabled(enabled)
      set({ autoFuzzEnabled: enabled })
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

  startDiscovery: async (domain) => {
    if (!isWailsReady()) return
    const app = (window as any).go.main.App
    if (!app.RunSubdomainScan) return
    set({ discoveryRunning: true, discoveryResults: [] })
    try {
      await app.RunSubdomainScan(domain)
    } catch (e) {
      set({ discoveryRunning: false, error: String(e) })
    }
  },

  clearDiscovery: () => set({ discoveryResults: [] }),
}))
