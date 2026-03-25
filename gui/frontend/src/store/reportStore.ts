import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export type ReportFormat = 'html' | 'json' | 'csv'

export interface ReportConfig {
  title: string
  author: string
  target: string
  description: string
  include_evidence: boolean
  include_requests: boolean
  severity_filter: string[]
}

interface ReportGoApp {
  ReportGenerate?: (title: string, author: string, target: string, format: string) => Promise<string>
  ReportGenerateEx?: (configJSON: string, format: string) => Promise<string>
}

function getGoApp(): ReportGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as ReportGoApp
}

interface ReportStore {
  reportContent: string | null
  format: ReportFormat
  loading: boolean
  error: string | null

  setFormat: (format: ReportFormat) => void
  clearReport: () => void
  generateReport: (title: string, author: string, target: string, format: ReportFormat) => Promise<void>
  generateReportEx: (config: ReportConfig, format: ReportFormat) => Promise<void>
}

export const useReportStore = create<ReportStore>((set) => ({
  reportContent: null,
  format: 'html',
  loading: false,
  error: null,

  setFormat: (format) => set({ format }),
  clearReport: () => set({ reportContent: null, error: null }),

  generateReport: async (title, author, target, format) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null, reportContent: null })
      const app = getGoApp()
      if (!app.ReportGenerate) {
        set({ error: 'ReportGenerate not available', loading: false })
        return
      }
      const content = await app.ReportGenerate(title, author, target, format)
      set({ reportContent: content, format, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  generateReportEx: async (config, format) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null, reportContent: null })
      const app = getGoApp()
      if (app.ReportGenerateEx) {
        const content = await app.ReportGenerateEx(JSON.stringify(config), format)
        set({ reportContent: content, format, loading: false })
      } else if (app.ReportGenerate) {
        const content = await app.ReportGenerate(config.title, config.author, config.target, format)
        set({ reportContent: content, format, loading: false })
      } else {
        set({ error: 'Report generation not available', loading: false })
      }
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },
}))
