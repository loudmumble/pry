import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

export interface FormField {
  name: string
  type: string
  value: string
}

export interface FormInfo {
  action: string
  method: string
  fields: FormField[]
}

export interface CrawlResult {
  URL: string
  StatusCode: number
  ContentType: string
  Title: string
  Depth: number
  Forms: FormInfo[]
  Links: string[]
  ExternalLinks: string[]
}

export interface CrawlLink {
  From: string
  To: string
  Text: string
}

export interface CrawlGraph {
  Pages: CrawlResult[]
  Links: CrawlLink[]
  FormCount: number
  TotalURLs: number
}

interface CrawlerGoApp {
  CrawlerStart?: (
    seeds: string[],
    maxDepth: number,
    maxPages: number,
    concurrency: number,
    scopePatterns: string[],
    excludePatterns: string[]
  ) => Promise<CrawlGraph>
  CrawlerStartHeadless?: (
    seeds: string[],
    maxDepth: number,
    maxPages: number,
    scopePatterns: string[]
  ) => Promise<CrawlGraph>
}

function getGoApp(): CrawlerGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as CrawlerGoApp
}

function getWailsRuntime(): { EventsOn: (event: string, callback: (data: unknown) => void) => void; EventsOff: (...events: string[]) => void } | null {
  const rt = (window as unknown as { runtime?: { EventsOn: (event: string, callback: (data: unknown) => void) => void; EventsOff: (...events: string[]) => void } }).runtime
  if (!rt?.EventsOn) return null
  return rt
}

interface CrawlerStore {
  seeds: string[]
  crawlResult: CrawlGraph | null
  loading: boolean
  error: string | null
  headlessMode: boolean

  setSeeds: (seeds: string[]) => void
  setHeadlessMode: (enabled: boolean) => void
  clearResults: () => void
  startCrawl: (
    seeds: string[],
    maxDepth: number,
    maxPages: number,
    concurrency: number,
    scopePatterns: string[],
    excludePatterns: string[]
  ) => Promise<void>
  startHeadlessCrawl: (
    seeds: string[],
    maxDepth: number,
    maxPages: number,
    scopePatterns: string[]
  ) => Promise<void>
  subscribePageEvents: () => () => void
}

export const useCrawlerStore = create<CrawlerStore>((set, get) => ({
  seeds: [],
  crawlResult: null,
  loading: false,
  error: null,
  headlessMode: false,

  setSeeds: (seeds) => set({ seeds }),
  setHeadlessMode: (enabled) => set({ headlessMode: enabled }),
  clearResults: () => set({ crawlResult: null, error: null }),

  startCrawl: async (seeds, maxDepth, maxPages, concurrency, scopePatterns, excludePatterns) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null })
      const app = getGoApp()
      if (!app.CrawlerStart) {
        set({ error: 'CrawlerStart not available', loading: false })
        return
      }
      const result = await app.CrawlerStart(
        seeds,
        maxDepth,
        maxPages,
        concurrency,
        scopePatterns,
        excludePatterns
      )
      set({ crawlResult: result, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  startHeadlessCrawl: async (seeds, maxDepth, maxPages, scopePatterns) => {
    if (!isWailsReady()) return
    try {
      set({ loading: true, error: null, crawlResult: { Pages: [], Links: [], FormCount: 0, TotalURLs: 0 } })
      const app = getGoApp()
      if (!app.CrawlerStartHeadless) {
        set({ error: 'CrawlerStartHeadless not available', loading: false })
        return
      }
      const result = await app.CrawlerStartHeadless(seeds, maxDepth, maxPages, scopePatterns)
      set({ crawlResult: result, loading: false })
    } catch (e) {
      set({ error: String(e), loading: false })
    }
  },

  subscribePageEvents: () => {
    const rt = getWailsRuntime()
    if (!rt) return () => {}

    const handler = (data: unknown) => {
      const page = data as CrawlResult
      const state = get()
      const current = state.crawlResult ?? { Pages: [], Links: [], FormCount: 0, TotalURLs: 0 }
      set({
        crawlResult: {
          ...current,
          Pages: [...current.Pages, page],
          TotalURLs: current.Pages.length + 1,
          FormCount: current.FormCount + (page.Forms?.length ?? 0),
        },
      })
    }

    rt.EventsOn('crawler:page', handler)
    return () => { rt.EventsOff('crawler:page') }
  },
}))
