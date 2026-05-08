import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'
import { proxy } from '../../wailsjs/go/models'

export interface ProjectInfo {
  name: string
  path: string
  created: string
  history_count: number
  finding_count: number
  scope_count: number
  rule_count: number
}

interface ProjectGoApp {
  ProjectCreate?: (path: string, name: string) => Promise<void>
  ProjectOpen?: (path: string) => Promise<void>
  ProjectClose?: () => Promise<void>
  ProjectGetInfo?: () => Promise<ProjectInfo>
  ProjectSaveHistory?: () => Promise<void>
  ProjectLoadHistory?: (limit: number, offset: number) => Promise<proxy.RequestEntry[]>
  LoadRepeaterTabs?: () => Promise<any[]>
  LoadIntruderAttacks?: () => Promise<Record<string, any>>
  LoadProjectFindings?: () => Promise<any[]>
}

function getGoApp(): ProjectGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as ProjectGoApp
}

interface ProjectStore {
  projectInfo: ProjectInfo | null
  isOpen: boolean
  loading: boolean
  error: string | null
  historyEntries: proxy.RequestEntry[]

  setProjectInfo: (info: ProjectInfo | null) => void
  setIsOpen: (open: boolean) => void
  setError: (error: string | null) => void

  createProject: (path: string, name: string) => Promise<void>
  openProject: (path: string) => Promise<void>
  closeProject: () => Promise<void>
  getInfo: () => Promise<void>
  saveHistory: () => Promise<void>
  loadHistory: (limit?: number, offset?: number) => Promise<void>
}

export const useProjectStore = create<ProjectStore>((set, get) => ({
  projectInfo: null,
  isOpen: false,
  loading: false,
  error: null,
  historyEntries: [],

  setProjectInfo: (info) => set({ projectInfo: info, isOpen: info !== null }),
  setIsOpen: (open) => set({ isOpen: open }),
  setError: (error) => set({ error }),

  createProject: async (path, name) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.ProjectCreate) {
        set({ error: 'ProjectCreate not available', loading: false })
        return
      }
      await app.ProjectCreate(path, name)
      
      const infoApp = getGoApp()
      if (infoApp.ProjectGetInfo) {
        const info = await infoApp.ProjectGetInfo()
        set({ projectInfo: info, isOpen: true, loading: false })
      } else {
        set({ isOpen: true, loading: false })
      }
      
      const { loadHistory } = get()
      await loadHistory()
      
      const { fetchFindings } = (await import('./scannerStore')).useScannerStore.getState()
      await fetchFindings()
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  openProject: async (path) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.ProjectOpen) {
        set({ error: 'ProjectOpen not available', loading: false })
        return
      }
      await app.ProjectOpen(path)
      
      const infoApp = getGoApp()
      if (infoApp.ProjectGetInfo) {
        const info = await infoApp.ProjectGetInfo()
        set({ projectInfo: info, isOpen: true, loading: false })
      } else {
        set({ isOpen: true, loading: false })
      }
      
      const { loadHistory } = get()
      await loadHistory()

      const scannerStore = (await import('./scannerStore')).useScannerStore.getState()
      await scannerStore.fetchFindings()
      
      const repeaterStore = (await import('./repeaterStore')).useRepeaterStore.getState()
      if ((repeaterStore as any).loadFromProject) {
        await (repeaterStore as any).loadFromProject()
      }

      const intruderStore = (await import('./intruderStore')).useIntruderStore.getState()
      if (intruderStore.loadAttacksFromProject) {
        await intruderStore.loadAttacksFromProject()
      }
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  closeProject: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (app.ProjectClose) {
        await app.ProjectClose()
      }
      set({ projectInfo: null, isOpen: false, historyEntries: [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  getInfo: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.ProjectGetInfo) {
        set({ loading: false })
        return
      }
      const info = await app.ProjectGetInfo()
      set({ projectInfo: info, isOpen: true, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  saveHistory: async () => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (app.ProjectSaveHistory) {
        await app.ProjectSaveHistory()
      }
      set({ loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  loadHistory: async (limit = 100, offset = 0) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.ProjectLoadHistory) {
        set({ loading: false })
        return
      }
      const entries = await app.ProjectLoadHistory(limit, offset)
      set({ historyEntries: entries || [], loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },
}))
