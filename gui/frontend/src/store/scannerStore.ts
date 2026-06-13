import { create } from 'zustand'
import { scanner } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import {
  GetFindings,
  ClearFindings as ClearFindingsAPI,
  ScanURL,
  ScanURLWithConfig,
  GetScanProfiles,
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

export interface QueueScanConfig {
  profile?: string
  concurrency?: number
  timeout_sec?: number
  follow_redirect?: boolean
  max_redirects?: number
  user_agent?: string
  custom_headers?: Record<string, string>
  rate_limit?: number
  verify_tls?: boolean
}

/** Module-level map from opId → taskId for event routing */
const opIdToTaskId = new Map<string, string>()

/** Module-level map to track progress simulation intervals per scan task — ONLY used when no events arrive */
const progressIntervals = new Map<string, ReturnType<typeof setInterval>>()

type WailsRuntime = {
  EventsOn: (event: string, callback: (...args: unknown[]) => void) => () => void
}

function getRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined' || !('runtime' in window)) return null
  return (window as unknown as { runtime: WailsRuntime }).runtime
}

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
  queueScan: (url: string, config?: QueueScanConfig) => Promise<void>

  fetchFindings: () => Promise<void>
  scanURL: (url: string) => Promise<void>
  fetchPassiveScanEnabled: () => Promise<void>
  togglePassiveScan: (enabled: boolean) => Promise<void>
  fetchAutoFuzzEnabled: () => Promise<void>
  toggleAutoFuzz: (enabled: boolean) => Promise<void>
  fetchProfiles: () => Promise<void>
  scanWithProfile: (url: string, profileName: string) => Promise<void>
  subscribe: () => () => void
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

  queueScan: async (url, config) => {
    if (!isWailsReady()) return
    const id = crypto.randomUUID()
    const task: ScanTask = {
      id,
      targetUrl: url,
      profile: config?.profile || 'default',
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

    try {
      let opId: string | undefined
      const hasConfig = config && Object.keys(config).some((k) => config[k as keyof QueueScanConfig] !== undefined)
      const result = hasConfig
        ? await ScanURLWithConfig(url, {
            concurrency: config!.concurrency ?? 4,
            timeout_sec: config!.timeout_sec ?? 10,
            follow_redirect: config!.follow_redirect ?? true,
            max_redirects: config!.max_redirects ?? 5,
            user_agent: config!.user_agent ?? '',
            custom_headers: config!.custom_headers ?? {},
            rate_limit: config!.rate_limit ?? 0,
            verify_tls: config!.verify_tls ?? false,
            profile: config!.profile ?? '',
          })
        : await ScanURL(url)

      if (typeof result === 'string' && result) {
        opId = result
        opIdToTaskId.set(opId, id)
      }

      // Gentle progress ticker that caps at 90% so the bar doesn't stall.
      if (opId) {
        const interval = setInterval(() => {
          const current = get().scanQueue.find((t) => t.id === id)
          if (!current || current.status !== 'running') {
            clearInterval(interval)
            progressIntervals.delete(id)
            return
          }
          set((state) => ({
            scanQueue: state.scanQueue.map((t) =>
              t.id === id && t.status === 'running'
                ? { ...t, progress: Math.min(t.progress + Math.random() * 3 + 0.5, 90) }
                : t
            ),
          }))
        }, 1200)
        progressIntervals.set(id, interval)
      }
    } catch (e) {
      const existing = progressIntervals.get(id)
      if (existing) { clearInterval(existing); progressIntervals.delete(id) }

      set((state) => ({
        scanQueue: state.scanQueue.map((t) =>
          t.id === id
            ? { ...t, status: 'failed' as const, error: String(e), endTime: Date.now() }
            : t
        ),
        scanning: state.scanQueue.some((t) => t.id !== id && t.status === 'running'),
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
      const profiles = await GetScanProfiles()
      set({ profiles: (profiles as unknown as ScanProfile[]) || [] })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  scanWithProfile: async (url, profileName) => {
    await get().queueScan(url, { profile: profileName })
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

  subscribe: () => {
    const rt = getRuntime()
    if (!rt) return () => {}
    const unsubs: (() => void)[] = []

    // Real-time individual findings as they arrive
    unsubs.push(rt.EventsOn('scanner:finding', (data: unknown) => {
      const finding = data as scanner.Finding | null
      if (!finding) return
      set((state) => {
        const existing = state.findings || []
        // De-dupe: the backend also re-sends findings in scanner:complete, and
        // may re-emit. Count/add each finding exactly once.
        if (existing.some((f) => findingId(f) === findingId(finding))) return {}
        return {
          findings: [finding, ...existing],
          scanQueue: state.scanQueue.map((t) =>
            t.status === 'running'
              ? { ...t, findingsCount: t.findingsCount + 1 }
              : t
          ),
        }
      })
    }))

    // Real progress updates keyed by opId
    unsubs.push(rt.EventsOn('scanner:progress', (data: unknown) => {
      const prog = data as { op_id?: string; completed?: number; total?: number } | null
      if (!prog) return
      const taskId = prog.op_id ? opIdToTaskId.get(prog.op_id) : undefined
      set((state) => ({
        scanQueue: state.scanQueue.map((t) => {
          if (taskId && t.id !== taskId) return t
          if (!taskId && t.status !== 'running') return t
          const pct = (prog.total ?? 0) > 0
            ? Math.round(((prog.completed ?? 0) / (prog.total ?? 1)) * 100)
            : t.progress
          // Cancel fake ticker if we're getting real progress
          const interval = progressIntervals.get(t.id)
          if (interval) { clearInterval(interval); progressIntervals.delete(t.id) }
          return { ...t, progress: Math.min(pct, 99) }
        }),
      }))
    }))

    // Scan complete — carries any final findings
    unsubs.push(rt.EventsOn('scanner:complete', (data: unknown) => {
      const result = data as { op_id?: string; findings?: scanner.Finding[] } | null
      if (!result) return
      const taskId = result.op_id ? opIdToTaskId.get(result.op_id) : undefined
      const findings = result.findings || []
      // Clean up opId mapping
      if (result.op_id) opIdToTaskId.delete(result.op_id)

      set((state) => {
        const existing = state.findings || []
        // Only add findings not already streamed via scanner:finding — avoids
        // the double-count/double-render bug where every finding appeared twice.
        const seen = new Set(existing.map(findingId))
        const newOnes = findings.filter((f) => !seen.has(findingId(f)))
        let updatedQueue = state.scanQueue.map((t) => {
          if (taskId && t.id !== taskId) return t
          if (!taskId && t.status !== 'running') return t
          // Cancel fake ticker
          const interval = progressIntervals.get(t.id)
          if (interval) { clearInterval(interval); progressIntervals.delete(t.id) }
          return {
            ...t,
            status: 'complete' as const,
            progress: 100,
            findingsCount: t.findingsCount + newOnes.length,
            endTime: Date.now(),
          }
        })
        return {
          scanQueue: updatedQueue,
          findings: [...newOnes, ...existing],
          scanning: updatedQueue.some((t) => t.status === 'running'),
        }
      })
    }))

    // Discovery results streamed back
    unsubs.push(rt.EventsOn('scanner:subdomain', (data: unknown) => {
      const sub = typeof data === 'string' ? data : String(data ?? '')
      if (!sub) return
      set((state) => ({ discoveryResults: [...state.discoveryResults, sub] }))
    }))

    unsubs.push(rt.EventsOn('scanner:discovery:done', () => {
      set({ discoveryRunning: false })
    }))

    return () => unsubs.forEach((fn) => fn())
  },
}))
