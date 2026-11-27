import { LoadSettings, SaveSettings } from '../../wailsjs/go/main/App'
import { isWailsReady } from './wailsEnv'
import { useSettingsStore } from './settingsStore'

/**
 * The application settings as the backend stores them (~/.pry/settings.json).
 * The generated binding type lags behind the Go struct, so settings are handled
 * as a plain record and every key the backend sent is written back untouched.
 */
export type BackendSettings = Record<string, unknown>

export interface RequestFilterRule {
  enabled: boolean
  method: string
  host: string
  path: string
  contentType: string
  /** Host and path are regular expressions instead of substrings. */
  regex?: boolean
  /** Comma-separated file extensions the path must end in. */
  extensions?: string
  /** A request matching this rule is never held. */
  skip?: boolean
}

/** Static assets nobody wants to step through by hand. */
export const STATIC_EXTENSIONS = 'js,css,map,png,jpg,jpeg,gif,svg,ico,webp,woff,woff2,ttf,eot,mp4,webm'

/** Returns an error message when a regex rule has a pattern that will not compile. */
export function requestRuleError(rule: RequestFilterRule): string | null {
  if (!rule.regex) return null
  for (const [label, pattern] of [['Host', rule.host], ['Path', rule.path]] as const) {
    if (!pattern) continue
    try {
      new RegExp(pattern)
    } catch (e) {
      return `${label} pattern "${pattern}" is not a valid regular expression`
    }
  }
  return null
}

export interface ResponseFilterRule {
  enabled: boolean
  statusFrom: number
  statusTo: number
  contentType: string
}

/** Keys are the Go struct's json names. */
export interface ResponseModifications {
  unhide_hidden_fields: boolean
  highlight_unhidden_fields: boolean
  enable_disabled_fields: boolean
  remove_maxlength: boolean
  remove_form_validation: boolean
  remove_all_javascript: boolean
  remove_object_tags: boolean
  convert_https_to_http: boolean
  remove_secure_cookie_flag: boolean
}

export const NO_RESPONSE_MODIFICATIONS: ResponseModifications = {
  unhide_hidden_fields: false,
  highlight_unhidden_fields: false,
  enable_disabled_fields: false,
  remove_maxlength: false,
  remove_form_validation: false,
  remove_all_javascript: false,
  remove_object_tags: false,
  convert_https_to_http: false,
  remove_secure_cookie_flag: false,
}

export async function loadBackendSettings(): Promise<BackendSettings> {
  if (!isWailsReady()) return {}
  return (await LoadSettings()) as unknown as BackendSettings
}

/**
 * Change some settings and leave the rest as they are on disk. The current
 * settings are re-read first, so two panels saving different keys do not
 * overwrite each other. The backend applies what it can to the running proxy.
 */
export async function patchBackendSettings(patch: BackendSettings): Promise<void> {
  if (!isWailsReady()) throw new Error('Settings backend is not available')
  const current = await loadBackendSettings()
  await SaveSettings({ ...current, ...patch } as unknown as Parameters<typeof SaveSettings>[0])
  await useSettingsStore.getState().load()
}
