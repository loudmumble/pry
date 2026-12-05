import { create } from 'zustand'
import { scanner } from '../../wailsjs/go/models'
import { isWailsReady } from './wailsEnv'
import {
  GetFindings,
  ClearFindings as ClearFindingsAPI,
  ScanURL,
  ScanURLWithConfig,
  GetPassiveScanEnabled,
  SetPassiveScanEnabled,
  GetAutoFuzzEnabled,
  SetAutoFuzzEnabled,
} from '../../wailsjs/go/main/App'

export interface ScanExtraConfig {
  concurrency?: number
  timeoutSec?: number
  followRedirect?: boolean
  maxRedirects?: number
  userAgent?: string
  customHeaders?: Record<string, string>
  rateLimit?: number
  verifyTls?: boolean
  enabledCategories?: string[]
  extensionsEnabled?: boolean
}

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
  RunSubdomainScan?: (domain: string) => Promise<void>
}

function getProfileGoApp(): ScannerProfileGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as ScannerProfileGoApp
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
  queueScan: (url: string, profile?: string, extraConfig?: ScanExtraConfig) => Promise<void>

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
    set((state) => {
      const existing = state.findings || []
      if (existing.some((f) => findingId(f) === findingId(finding))) return {}
      return { findings: [finding, ...existing] }
    }),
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

  queueScan: async (url, profile, extraConfig) => {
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

    try {
      let opId: string | undefined
      if (profile && !extraConfig) {
        const app = getProfileGoApp()
        if (app.ScanWithProfile) {
          const findings = (await app.ScanWithProfile(url, profile)) || []
          // Profile scan returns findings directly
          set((state) => ({
            scanQueue: state.scanQueue.map((t) =>
              t.id === id
                ? { ...t, status: 'complete' as const, progress: 100, findingsCount: findings.length, endTime: Date.now() }
                : t
            ),
            findings: [...findings, ...(state.findings || [])],
            scanning: state.scanQueue.some((t) => t.id !== id && t.status === 'running'),
          }))
        }
      } else {
        const cfgPayload: Record<string, unknown> = {
          concurrency: extraConfig?.concurrency ?? 4,
          timeout_sec: extraConfig?.timeoutSec ?? 10,
          follow_redirect: extraConfig?.followRedirect ?? true,
          max_redirects: extraConfig?.maxRedirects ?? 5,
          user_agent: extraConfig?.userAgent ?? '',
          custom_headers: extraConfig?.customHeaders ?? {},
          rate_limit: extraConfig?.rateLimit ?? 0,
          verify_tls: extraConfig?.verifyTls ?? false,
          ...(extraConfig?.enabledCategories && extraConfig.enabledCategories.length > 0
            ? { enabled_categories: extraConfig.enabledCategories }
            : {}),
          ...(extraConfig?.extensionsEnabled !== undefined
            ? { extensions_enabled: extraConfig.extensionsEnabled }
            : {}),
          ...(profile ? { profile } : {}),
        }
        const result = extraConfig || profile
          ? await (ScanURLWithConfig as unknown as (u: string, c: Record<string, unknown>) => Promise<string>)(url, cfgPayload)
          : await ScanURL(url)
        // ScanURL/ScanURLWithConfig returns an opID string; findings arrive via scanner:finding / scanner:complete events
        if (typeof result === 'string' && result) {
          opId = result
          opIdToTaskId.set(opId, id)
        } else if (Array.isArray(result) && result.length > 0) {
          // Legacy path: findings returned directly
          const findings = result as scanner.Finding[]
          set((state) => ({
            scanQueue: state.scanQueue.map((t) =>
              t.id === id
                ? { ...t, status: 'complete' as const, progress: 100, findingsCount: findings.length, endTime: Date.now() }
                : t
            ),
            findings: [...findings, ...(state.findings || [])],
            scanning: state.scanQueue.some((t) => t.id !== id && t.status === 'running'),
          }))
        }
        // If opId was registered, events handle the rest. Fall back to a
        // gentle progress ticker that caps at 90% so the bar doesn't stall.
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
      }
    } catch (e) {
      // Clear any pending interval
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
    const app = getProfileGoApp()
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

    // Scan error — mark matching task as failed and surface error message
    unsubs.push(rt.EventsOn('scanner:error', (data: unknown) => {
      const payload = data as { op_id?: string; error?: string } | null
      if (!payload) return
      const taskId = payload.op_id ? opIdToTaskId.get(payload.op_id) : undefined
      if (payload.op_id) opIdToTaskId.delete(payload.op_id)
      const errMsg = payload.error || 'Scan failed'

      set((state) => {
        const updatedQueue = state.scanQueue.map((t) => {
          if (taskId && t.id !== taskId) return t
          if (!taskId && t.status !== 'running') return t
          const interval = progressIntervals.get(t.id)
          if (interval) { clearInterval(interval); progressIntervals.delete(t.id) }
          return {
            ...t,
            status: 'failed' as const,
            error: errMsg,
            endTime: Date.now(),
          }
        })
        return {
          scanQueue: updatedQueue,
          error: errMsg,
          scanning: updatedQueue.some((t) => t.status === 'running'),
        }
      })
    }))

    // scanner:subdomain was removed — subdomains are handled by reconStore via recon:subdomain.

    unsubs.push(rt.EventsOn('scanner:discovery:done', () => {
      set({ discoveryRunning: false })
    }))

    // External tool findings (sqlmap, ghauri, commix, trufflehog, arjun, …)
    unsubs.push(rt.EventsOn('tools:complete', (data: unknown) => {
      const result = data as { op_id?: string; findings?: scanner.Finding[] } | null
      if (!result?.findings?.length) return
      set((state) => {
        const existing = state.findings || []
        const seen = new Set(existing.map(findingId))
        const newOnes = result.findings!.filter((f) => !seen.has(findingId(f)))
        if (!newOnes.length) return {}
        return { findings: [...newOnes, ...existing] }
      })
    }))

    // Engagement analysis findings (comments, scripts, emails, hidden fields, …)
    unsubs.push(rt.EventsOn('engagement:complete', (data: unknown) => {
      type EngagementFinding = { type: string; url: string; evidence: string; context?: string }
      const result = data as { op_id?: string; findings?: EngagementFinding[]; tool_type?: string } | null
      if (!result?.findings?.length) return
      const converted: scanner.Finding[] = result.findings.map((f) =>
        scanner.Finding.createFrom({
          check_name: `engagement:${f.type}`,
          severity: 'Info',
          url: f.url,
          evidence: f.evidence,
          description: f.context ?? f.evidence,
          parameter: '',
          payload: '',
          cvss: 0,
          cve_ids: [],
        })
      )
      set((state) => {
        const existing = state.findings || []
        const seen = new Set(existing.map(findingId))
        const newOnes = converted.filter((f) => !seen.has(findingId(f)))
        if (!newOnes.length) return {}
        return { findings: [...newOnes, ...existing] }
      })
    }))

    return () => unsubs.forEach((fn) => fn())
  },
}))
