import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'
import { scanner } from '../../wailsjs/go/models'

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
  TrackerClear?: () => Promise<void>
  TrackerAddIssue?: (finding: scanner.Finding) => Promise<void>
  TrackerDeleteIssue?: (id: string) => Promise<void>
  TrackerBulkUpdateStatus?: (ids: string[], status: IssueStatus) => Promise<void>
}

function getGoApp(): TrackerGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as TrackerGoApp
}

const PAGE_SIZE = 50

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
  pageSize: number
  offset: number
  hasMore: boolean

  setSelectedIssue: (issue: Issue | null) => void
  setFilter: (filter: Partial<IssueFilter>) => void
  setDbPath: (path: string) => void

  openDB: (path: string) => Promise<void>
  closeDB: () => Promise<void>
  listIssues: () => Promise<void>
  loadMore: () => Promise<void>
  addIssue: (finding: scanner.Finding) => Promise<void>
  updateStatus: (id: string, status: IssueStatus, notes: string) => Promise<void>
  markFP: (id: string, reason: string) => Promise<void>
  search: (query: string) => Promise<void>
  refreshCounts: () => Promise<void>
  bulkUpdateStatus: (ids: string[], status: IssueStatus) => Promise<void>
  bulkDelete: (ids: string[]) => Promise<void>
  clearAll: () => Promise<void>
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
  dbPath: '~/.pry/tracker.db',
  dbOpen: true,
  loading: false,
  error: null,
  pageSize: PAGE_SIZE,
  offset: 0,
  hasMore: false,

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
      set({ dbOpen: false, issues: [], countByStatus: {}, countBySeverity: {}, offset: 0, hasMore: false })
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
      const ps = get().pageSize
      const issues = await app.TrackerListIssues(filter, ps, 0)
      const result = issues || []
      set({ issues: result, loading: false, offset: result.length, hasMore: result.length >= ps })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  loadMore: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.TrackerListIssues) {
        set({ loading: false })
        return
      }
      const { filter, offset, pageSize, issues } = get()
      const more = await app.TrackerListIssues(filter, pageSize, offset)
      const result = more || []
      set({
        issues: [...issues, ...result],
        offset: offset + result.length,
        hasMore: result.length >= pageSize,
        loading: false,
      })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  addIssue: async (finding) => {
    if (!isWailsReady()) return
    try {
      set({ error: null })
      const app = getGoApp()
      if (!app.TrackerAddIssue) {
        set({ error: 'TrackerAddIssue not available' })
        return
      }
      await app.TrackerAddIssue(finding)
      await get().listIssues()
      await get().refreshCounts()
    } catch (e) {
      set({ error: String(e) })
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
      set({ issues: issues || [], loading: false, offset: 0, hasMore: false })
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

  bulkUpdateStatus: async (ids, status) => {
    if (!isWailsReady()) return
    try {
      set({ error: null })
      const app = getGoApp()
      if (app.TrackerBulkUpdateStatus) {
        await app.TrackerBulkUpdateStatus(ids, status)
      } else if (app.TrackerUpdateStatus) {
        for (const id of ids) {
          await app.TrackerUpdateStatus(id, status, '')
        }
      } else {
        set({ error: 'TrackerBulkUpdateStatus not available' })
        return
      }
      await get().listIssues()
      await get().refreshCounts()
    } catch (e) {
      set({ error: String(e) })
    }
  },

  bulkDelete: async (ids) => {
    if (!isWailsReady()) return
    try {
      set({ error: null })
      const app = getGoApp()
      if (!app.TrackerDeleteIssue) {
        set({ error: 'TrackerDeleteIssue not available' })
        return
      }
      for (const id of ids) {
        await app.TrackerDeleteIssue(id)
      }
      await get().listIssues()
      await get().refreshCounts()
    } catch (e) {
      set({ error: String(e) })
    }
  },

  clearAll: async () => {
    if (!isWailsReady()) return
    try {
      set({ error: null })
      const app = getGoApp()
      if (app.TrackerClear) {
        await app.TrackerClear()
      }
      set({ issues: [], selectedIssue: null, countByStatus: {}, countBySeverity: {}, offset: 0, hasMore: false })
    } catch (e) {
      set({ error: String(e) })
    }
  },
}))
