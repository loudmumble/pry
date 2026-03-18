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
}

function getGoApp(): CrawlerGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as CrawlerGoApp
}

interface CrawlerStore {
  seeds: string[]
  crawlResult: CrawlGraph | null
  loading: boolean
  error: string | null

  setSeeds: (seeds: string[]) => void
  clearResults: () => void
  startCrawl: (
    seeds: string[],
    maxDepth: number,
    maxPages: number,
    concurrency: number,
    scopePatterns: string[],
    excludePatterns: string[]
  ) => Promise<void>
}

export const useCrawlerStore = create<CrawlerStore>((set) => ({
  seeds: [],
  crawlResult: null,
  loading: false,
  error: null,

  setSeeds: (seeds) => set({ seeds }),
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
}))
