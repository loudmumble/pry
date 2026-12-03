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
  CIRun?: (targetURL: string, profile: string, crawl: boolean, depth: number, authHeader: string, cookie: string, outputFormat: string, failOn: string, baseline: string) => Promise<CIResult>
}

export interface CIResult {
  crawled_urls: number
  total_findings: number
  duration_ms: number
  findings: Array<{ severity: string; check_name: string; url: string; description: string }>
  crawled_list: string[]
  fail_on?: string
  fail_count?: number
  passed?: boolean
  error?: string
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

  ciRunning: boolean
  ciResult: CIResult | null
  ciError: string | null
  runCI: (targetURL: string, profile: string, crawl: boolean, depth: number, authHeader: string, cookie: string, outputFormat: string, failOn: string, baseline: string) => Promise<void>
  stopCI: () => Promise<void>
  clearCI: () => void
}

export const useReportStore = create<ReportStore>((set) => ({
  reportContent: null,
  format: 'html',
  loading: false,
  error: null,

  ciRunning: false,
  ciResult: null,
  ciError: null,

  setFormat: (format) => set({ format }),
  clearReport: () => set({ reportContent: null, error: null }),
  clearCI: () => set({ ciResult: null, ciError: null }),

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

  runCI: async (targetURL, profile, crawl, depth, authHeader, cookie, outputFormat, failOn, baseline) => {
    if (!isWailsReady()) return
    try {
      set({ ciRunning: true, ciError: null, ciResult: null })
      const app = getGoApp()
      if (!app.CIRun) {
        set({ ciError: 'CI not available', ciRunning: false })
        return
      }
      const result = await app.CIRun(targetURL, profile, crawl, depth, authHeader, cookie, outputFormat, failOn, baseline)
      set({ ciResult: result, ciRunning: false })
    } catch (e) {
      set({ ciError: String(e), ciRunning: false })
    }
  },

  stopCI: async () => {
    const app = getGoApp() as ReportGoApp & { CIStop?: () => Promise<void> }
    try {
      if (app.CIStop) await app.CIStop()
    } finally {
      set({ ciRunning: false })
    }
  },
}))
