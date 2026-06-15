import { create } from 'zustand'
import { persist } from 'zustand/middleware'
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
  Text?: string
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
  ) => Promise<void>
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

interface CrawlerConfig {
  authHeaders: string
  cookies: string
  respectRobots: boolean
  contentTypeFilter: string[]
  rateLimit: number
}

interface CrawlerStore extends CrawlerConfig {
  seeds: string[]
  crawlResult: CrawlGraph | null
  loading: boolean
  error: string | null
  headlessMode: boolean

  setSeeds: (seeds: string[]) => void
  setHeadlessMode: (enabled: boolean) => void
  setAuthHeaders: (v: string) => void
  setCookies: (v: string) => void
  setRespectRobots: (v: boolean) => void
  setContentTypeFilter: (v: string[]) => void
  setRateLimit: (v: number) => void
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

export const useCrawlerStore = create<CrawlerStore>()(
  persist(
    (set, get) => ({
      seeds: [],
      crawlResult: null,
      loading: false,
      error: null,
      headlessMode: false,
      authHeaders: '',
      cookies: '',
      respectRobots: true,
      contentTypeFilter: [],
      rateLimit: 0,

      setSeeds: (seeds) => set({ seeds }),
      setHeadlessMode: (enabled) => set({ headlessMode: enabled }),
      setAuthHeaders: (v) => set({ authHeaders: v }),
      setCookies: (v) => set({ cookies: v }),
      setRespectRobots: (v) => set({ respectRobots: v }),
      setContentTypeFilter: (v) => set({ contentTypeFilter: v }),
      setRateLimit: (v) => set({ rateLimit: v }),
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
          // CrawlerStart returns an opID immediately; the graph arrives via crawler:complete.
          await app.CrawlerStart(
            seeds,
            maxDepth,
            maxPages,
            concurrency,
            scopePatterns,
            excludePatterns
          )
          // loading stays true until crawler:complete or crawler:error fires.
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
          await app.CrawlerStartHeadless(seeds, maxDepth, maxPages, scopePatterns)
          // Results arrive via crawler:page events; loading cleared by crawler:headless:done
        } catch (e) {
          set({ error: String(e), loading: false })
        }
      },

      subscribePageEvents: () => {
        const rt = getWailsRuntime()
        if (!rt) return () => {}

        const pageHandler = (data: unknown) => {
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

        const doneHandler = (data: unknown) => {
          const graph = data as CrawlGraph
          if (graph?.Pages) {
            set({ crawlResult: graph, loading: false })
          } else {
            set({ loading: false })
          }
        }

        // Regular (non-headless) crawler sends crawler:complete / crawler:error.
        const completeHandler = (data: unknown) => {
          const result = data as { op_id?: string; graph?: CrawlGraph } | null
          if (result?.graph?.Pages) {
            set({ crawlResult: result.graph, loading: false })
          } else {
            set({ loading: false })
          }
        }
        const errorHandler = (data: unknown) => {
          const err = data as { op_id?: string; error?: string } | null
          set({ error: err?.error ?? 'Crawl failed', loading: false })
        }

        rt.EventsOn('crawler:page', pageHandler)
        rt.EventsOn('crawler:headless:done', doneHandler)
        rt.EventsOn('crawler:complete', completeHandler)
        rt.EventsOn('crawler:error', errorHandler)
        return () => { rt.EventsOff('crawler:page', 'crawler:headless:done', 'crawler:complete', 'crawler:error') }
      },
    }),
    {
      name: 'pry-crawler',
      partialize: (state) => ({
        authHeaders: state.authHeaders,
        cookies: state.cookies,
        respectRobots: state.respectRobots,
        contentTypeFilter: state.contentTypeFilter,
        rateLimit: state.rateLimit,
        headlessMode: state.headlessMode,
      }),
    }
  )
)
