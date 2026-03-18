import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export type IssueStatus =
  | 'new'
  | 'confirmed'
  | 'false_positive'
  | 'fixed'
  | 'accepted'
  | 'retest'

export interface Issue {
  id: string
  check_name: string
  severity: string
  confidence: string
  url: string
  parameter: string
  payload: string
  evidence: string
  description: string
  status: IssueStatus
  notes: string
  tags: string[]
  created_at: string
  updated_at: string
  request_id: string
}

export interface IssueFilter {
  severity: string
  status: IssueStatus | ''
  url_pattern: string
  check_name: string
  tag: string
}

interface TrackerGoApp {
  TrackerOpen?: (dbPath: string) => Promise<void>
  TrackerClose?: () => Promise<void>
  TrackerListIssues?: (filter: IssueFilter, limit: number, offset: number) => Promise<Issue[]>
  TrackerUpdateStatus?: (id: string, status: IssueStatus, notes: string) => Promise<void>
  TrackerMarkFalsePositive?: (id: string, reason: string) => Promise<void>
  TrackerCountByStatus?: () => Promise<Record<string, number>>
  TrackerCountBySeverity?: () => Promise<Record<string, number>>
  TrackerSearch?: (query: string) => Promise<Issue[]>
}

function getGoApp(): TrackerGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as TrackerGoApp
}

interface TrackerStore {
  issues: Issue[]
  selectedIssue: Issue | null
  filter: IssueFilter
  countByStatus: Record<string, number>
  countBySeverity: Record<string, number>
  dbPath: string
  dbOpen: boolean
  loading: boolean
  error: string | null

  setSelectedIssue: (issue: Issue | null) => void
  setFilter: (filter: Partial<IssueFilter>) => void
  setDbPath: (path: string) => void

  openDB: (path: string) => Promise<void>
  closeDB: () => Promise<void>
  listIssues: () => Promise<void>
  updateStatus: (id: string, status: IssueStatus, notes: string) => Promise<void>
  markFP: (id: string, reason: string) => Promise<void>
  search: (query: string) => Promise<void>
  refreshCounts: () => Promise<void>
}

const defaultFilter: IssueFilter = {
  severity: '',
  status: '',
  url_pattern: '',
  check_name: '',
  tag: '',
}

export const useTrackerStore = create<TrackerStore>((set, get) => ({
  issues: [],
  selectedIssue: null,
  filter: defaultFilter,
  countByStatus: {},
  countBySeverity: {},
  dbPath: '~/.proteus/tracker.db',
  dbOpen: true,
  loading: false,
  error: null,

  setSelectedIssue: (issue) => set({ selectedIssue: issue }),
  setFilter: (filter) => set((state) => ({ filter: { ...state.filter, ...filter } })),
  setDbPath: (path) => set({ dbPath: path }),

  openDB: async (path) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.TrackerOpen) {
        set({ error: 'TrackerOpen not available', loading: false })
        return
      }
      await app.TrackerOpen(path)
      set({ dbPath: path, dbOpen: true, loading: false })
      await get().listIssues()
      await get().refreshCounts()
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  closeDB: async () => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (!app.TrackerClose) {
        set({ error: 'TrackerClose not available' })
        return
      }
      await app.TrackerClose()
      set({ dbOpen: false, issues: [], countByStatus: {}, countBySeverity: {} })
    } catch (e) {
      set({ error: String(e) })
    }
  },

  listIssues: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.TrackerListIssues) {
        set({ error: 'TrackerListIssues not available', loading: false })
        return
      }
      const filter = get().filter
      const issues = await app.TrackerListIssues(filter, 500, 0)
      set({ issues: issues || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  updateStatus: async (id, status, notes) => {
    if (!isWailsReady()) return
    try {
      set({ error: null })
      const app = getGoApp()
      if (!app.TrackerUpdateStatus) {
        set({ error: 'TrackerUpdateStatus not available' })
        return
      }
      await app.TrackerUpdateStatus(id, status, notes)
      await get().listIssues()
      await get().refreshCounts()
    } catch (e) {
      set({ error: String(e) })
    }
  },

  markFP: async (id, reason) => {
    if (!isWailsReady()) return
    try {
      set({ error: null })
      const app = getGoApp()
      if (!app.TrackerMarkFalsePositive) {
        set({ error: 'TrackerMarkFalsePositive not available' })
        return
      }
      await app.TrackerMarkFalsePositive(id, reason)
      await get().listIssues()
      await get().refreshCounts()
    } catch (e) {
      set({ error: String(e) })
    }
  },

  search: async (query) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.TrackerSearch) {
        set({ error: 'TrackerSearch not available', loading: false })
        return
      }
      const issues = await app.TrackerSearch(query)
      set({ issues: issues || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  refreshCounts: async () => {
    if (!isWailsReady()) return
    try {
      const app = getGoApp()
      if (app.TrackerCountByStatus) {
        const countByStatus = await app.TrackerCountByStatus()
        set({ countByStatus: countByStatus || {} })
      }
      if (app.TrackerCountBySeverity) {
        const countBySeverity = await app.TrackerCountBySeverity()
        set({ countBySeverity: countBySeverity || {} })
      }
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
