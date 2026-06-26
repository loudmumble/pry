import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'
import { LoadSettings } from '../../wailsjs/go/main/App'

// PrySettings mirrors the wireable subset of the Go AppSettings struct (json keys).
// These are the persisted settings that drive frontend behavior; backend-only
// settings (proxy upstream, scan concurrency, etc.) are applied server-side.
export interface PrySettings {
  // Display
  font_size: number
  show_timestamps: boolean
  auto_scroll: boolean
  // Crawler defaults
  crawler_max_depth: number
  crawler_max_pages: number
  crawler_concurrency: number
  crawler_user_agent: string
  crawler_respect_robots: boolean
  // Proxy
  proxy_addr: string
  proxy_port: number
  // Intruder defaults
  intruder_attack_type: string
  intruder_throttle: number
  intruder_concurrency: number
  // Tracker
  tracker_db_path: string
  tracker_auto_open: boolean
  tracker_severity_filter: string
  // Report
  report_template: string
  report_executive_summary: boolean
  // DOM
  dom_auto_apply: boolean
  // Sessions
  session_tokens: string[]
}

export const SETTINGS_DEFAULTS: PrySettings = {
  font_size: 12,
  show_timestamps: true,
  auto_scroll: false,
  crawler_max_depth: 3,
  crawler_max_pages: 500,
  crawler_concurrency: 5,
  crawler_user_agent: '',
  crawler_respect_robots: true,
  proxy_addr: "127.0.0.1",
  proxy_port: 8080,
  intruder_attack_type: 'sniper',
  intruder_throttle: 0,
  intruder_concurrency: 10,
  tracker_db_path: '~/.pry/tracker.db',
  tracker_auto_open: false,
  tracker_severity_filter: 'all',
  report_template: 'technical',
  report_executive_summary: true,
  dom_auto_apply: false,
  session_tokens: [],
}

interface SettingsStore {
  settings: PrySettings
  loaded: boolean
  load: () => Promise<void>
}

export const useSettingsStore = create<SettingsStore>((set) => ({
  settings: SETTINGS_DEFAULTS,
  loaded: false,
  load: async () => {
    if (!isWailsReady()) {
      set({ loaded: true })
      return
    }
    try {
      const raw = (await LoadSettings()) as Partial<PrySettings> | null
      if (raw) {
        // Merge over defaults so absent/zero-value fields fall back sensibly.
        const merged: PrySettings = { ...SETTINGS_DEFAULTS }
        for (const k of Object.keys(SETTINGS_DEFAULTS) as (keyof PrySettings)[]) {
          const v = raw[k]
          if (v !== undefined && v !== null && v !== '' && !(typeof v === 'number' && v === 0)) {
            // @ts-expect-error index assignment across union value types
            merged[k] = v
          }
        }
        set({ settings: merged, loaded: true })
      } else {
        set({ loaded: true })
      }
    } catch {
      set({ loaded: true })
    }
  },
}))
