import { create } from 'zustand'
import { main } from '../../wailsjs/go/models'
import { SendRepeat, SendRepeatRaw } from '../../wailsjs/go/main/App'
import { isWailsReady } from './wailsEnv'
import { parseRawRequest } from '../utils/copyAs'
import { syncContentLength } from '../utils/httpMessage'
import { debounce } from '../utils/debounce'
import type { RequestTab, ResponseTab } from '../components/Common/HttpMessageViewer'

// Older backends only read a single value per header name; joined with ", "
// as before. Current ones use header_list and ignore this.
function legacyHeaderMap(headers: Record<string, string[]>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) out[k] = Array.isArray(v) ? v.join(', ') : String(v)
  return out
}

// Builds the RepeatRequest the backend binding takes. A plain object rather
// than the generated model class, so fields added since the bindings were
// last generated (header_list) are not dropped.
function repeatRequest(fields: Record<string, unknown>): main.RepeatRequest {
  return fields as unknown as main.RepeatRequest
}

// RepeatResponse — local type since SendRepeat now returns opID string,
// with the actual response delivered via repeater:complete Wails event.
export interface RepeatResponse {
  status: number
  status_text?: string
  protocol?: string
  headers: Record<string, string[]>
  body: string
  duration_ms: number
  size: number
}

export interface VariableExtraction {
  name: string
  type: 'regex' | 'jsonpath'
  pattern: string
}

export interface SequenceStep {
  id: string
  name: string
  rawRequest: string
  method: string
  url: string
  delayMs: number
  extractions: VariableExtraction[]
  response: RepeatResponse | null
  error: string | null
}

export type FollowRedirectsMode = 'never' | 'on_site' | 'always'

export interface RepeaterTab {
  id: string
  name: string
  method: string
  url: string
  // Optional connection-target override (host or scheme://host:port). Empty =
  // connect to the request URL (current behavior). When set, the TCP connection
  // goes here while the Host header in the request stays as typed — for vhost
  // testing, at parity with Intruder / Burp / ZAP / Caido.
  targetUrl: string
  rawRequest: string
  response: RepeatResponse | null
  history: Array<{ request: string; response: RepeatResponse }>
  historyIndex: number
  loading: boolean
  error: string | null
  sequenceMode: boolean
  sequenceSteps: SequenceStep[]
  sequenceRunning: boolean
  /** Optional tab group name for sequential or parallel group sending. */
  group?: string
  activeReqTab: RequestTab
  activeRespTab: ResponseTab
  extractedVariables: Record<string, string>
  followRedirects: FollowRedirectsMode
  timeout: number
  forceHttp2: boolean
  // rawMode (default on): send the request byte-exact over a raw socket
  // (preserves header order/casing/duplicates and a deliberate Content-Length).
  // When off, the normalizing net/http path is used (follows redirects).
  rawMode: boolean
  // In raw mode, fix the Content-Length header to match the body on send
  // (default on, as in Burp). Turn off to send a deliberately wrong length.
  updateContentLength: boolean
  // With raw mode and HTTP/2: send the header list untouched (upper-case
  // names, connection headers and all) instead of tidying it first.
  h2Exact?: boolean
  /** How the last response's request went out: byte-exact, HTTP/2 frames
   *  in editor order, or normalized by the HTTP client. */
  lastSendMode?: 'exact' | 'h2-exact' | 'h2' | 'normalized'
}

interface RepeaterStore {
  tabs: RepeaterTab[]
  activeTabId: string | null

  addTab: (tab?: Partial<RepeaterTab>) => string
  closeTab: (id: string) => void
  setActiveTab: (id: string) => void
  updateTab: (id: string, updates: Partial<RepeaterTab>) => void
  renameTab: (tabId: string, name: string) => void
  setTabFollowRedirects: (tabId: string, mode: FollowRedirectsMode) => void
  setTabTimeout: (tabId: string, timeout: number) => void
  setTabForceHttp2: (tabId: string, enabled: boolean) => void
  setTabRawMode: (tabId: string, enabled: boolean) => void
  setTabTargetUrl: (tabId: string, url: string) => void
  sendRequest: (id: string) => Promise<void>
  toggleSequenceMode: (id: string) => void
  addSequenceStep: (tabId: string) => void
  removeSequenceStep: (tabId: string, stepId: string) => void
  updateSequenceStep: (tabId: string, stepId: string, updates: Partial<SequenceStep>) => void
  runSequence: (tabId: string) => Promise<void>
  saveToProject: () => Promise<void>
  loadFromProject: () => Promise<void>
  setTabGroup: (tabId: string, group?: string) => void
  sendGroup: (group: string, mode: 'sequential' | 'parallel') => Promise<void>
}

interface RepeaterGoApp {
  SaveRepeaterTabs?: (data: unknown[]) => Promise<void>
  LoadRepeaterTabs?: () => Promise<RepeaterTabData[]>
}

interface RepeaterTabData {
  id: string
  name: string
  request_raw: string
  response_raw: string
  url: string
  method: string
}

function getRepeaterGoApp(): RepeaterGoApp {
  if (typeof window === 'undefined') return {}
  const w = window as unknown as { go?: { main?: { App?: unknown } } }
  return (w.go?.main?.App ?? {}) as RepeaterGoApp
}

let tabCounter = 0
let stepCounter = 0

const createStep = (overrides?: Partial<SequenceStep>): SequenceStep => {
  stepCounter++
  return {
    id: `step-${Date.now()}-${stepCounter}`,
    name: `Step ${stepCounter}`,
    rawRequest: 'GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pry/1.0\r\n\r\n',
    method: 'GET',
    url: '',
    delayMs: 0,
    extractions: [],
    response: null,
    error: null,
    ...overrides,
  }
}

const createTab = (overrides?: Partial<RepeaterTab>): RepeaterTab => {
  tabCounter++
  return {
    id: `tab-${Date.now()}-${tabCounter}`,
    name: `Repeater ${tabCounter}`,
    method: 'GET',
    url: '',
    targetUrl: '',
    rawRequest: 'GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: pry/1.0\r\nAccept: */*\r\n\r\n',
    response: null,
    history: [],
    historyIndex: -1,
    loading: false,
    error: null,
    sequenceMode: false,
    sequenceSteps: [],
    sequenceRunning: false,
    activeReqTab: 'raw',
    activeRespTab: 'raw',
    extractedVariables: {},
    followRedirects: 'always',
    timeout: 30,
    forceHttp2: false,
    rawMode: true,
    updateContentLength: true,
    ...overrides,
  }
}

function applyVariables(rawRequest: string, variables: Record<string, string>): string {
  let result = rawRequest
  for (const [name, value] of Object.entries(variables)) {
    result = result.replaceAll(`{{${name}}}`, value)
  }
  return result
}

function extractVariables(body: string, extractions: VariableExtraction[]): Record<string, string> {
  const vars: Record<string, string> = {}
  for (const ext of extractions) {
    if (ext.type === 'regex') {
      try {
        const re = new RegExp(ext.pattern)
        const match = body.match(re)
        if (match) {
          vars[ext.name] = match[1] || match[0]
        }
      } catch {
        // invalid regex — skip
      }
    } else if (ext.type === 'jsonpath') {
      try {
        const json = JSON.parse(body)
        const parts = ext.pattern.replace(/^\$\.?/, '').split('.')
        let current: unknown = json
        for (const part of parts) {
          if (current && typeof current === 'object' && part in (current as Record<string, unknown>)) {
            current = (current as Record<string, unknown>)[part]
          } else {
            current = undefined
            break
          }
        }
        if (current !== undefined) {
          vars[ext.name] = String(current)
        }
      } catch {
        // invalid JSON — skip
      }
    }
  }
  return vars
}



// Editing a request updates the tab on every keystroke; persisting each one
// would write the whole tab set to the project per character. Edits are saved
// 300 ms after typing stops; structural changes (add/close/rename/send) save
// at once and absorb any pending edit save.
const SAVE_DEBOUNCE_MS = 300
let pendingSave: ReturnType<typeof debounce> | null = null

export const useRepeaterStore = create<RepeaterStore>((set, get) => ({
  tabs: [createTab()],
  activeTabId: null,

  addTab: (overrides) => {
    const tab = createTab(overrides)
    set((state) => ({
      tabs: [...state.tabs, tab],
      activeTabId: tab.id,
    }))
    get().saveToProject()
    return tab.id
  },

  closeTab: (id) => {
    set((state) => {
      const filtered = state.tabs.filter((t) => t.id !== id)
      const newActive =
        state.activeTabId === id
          ? filtered[filtered.length - 1]?.id ?? null
          : state.activeTabId
      return { tabs: filtered, activeTabId: newActive }
    })
    get().saveToProject()
  },

  setActiveTab: (id) => set({ activeTabId: id }),

  updateTab: (id, updates) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === id ? { ...t, ...updates } : t)),
    }))
    if (!pendingSave) pendingSave = debounce(() => { void get().saveToProject() }, SAVE_DEBOUNCE_MS)
    pendingSave.call()
  },

  renameTab: (tabId, name) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, name } : t)),
    }))
    get().saveToProject()
  },

  setTabFollowRedirects: (tabId, mode) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, followRedirects: mode } : t)),
    }))
  },

  setTabTimeout: (tabId, timeout) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, timeout: Math.max(1, Math.min(120, timeout)) } : t)),
    }))
  },

  setTabRawMode: (tabId: string, enabled: boolean) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, rawMode: enabled } : t)),
    }))
  },
  setTabTargetUrl: (tabId, url) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, targetUrl: url } : t)),
    }))
  },
  setTabForceHttp2: (tabId, enabled) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, forceHttp2: enabled } : t)),
    }))
  },

  toggleSequenceMode: (id) => {
    set((state) => ({
      tabs: state.tabs.map((t) => {
        if (t.id !== id) return t
        const entering = !t.sequenceMode
        return {
          ...t,
          sequenceMode: entering,
          sequenceSteps: entering && t.sequenceSteps.length === 0
            ? [createStep({ rawRequest: t.rawRequest, url: t.url, method: t.method, name: 'Step 1' })]
            : t.sequenceSteps,
        }
      }),
    }))
  },

  addSequenceStep: (tabId) => {
    set((state) => ({
      tabs: state.tabs.map((t) =>
        t.id === tabId
          ? { ...t, sequenceSteps: [...t.sequenceSteps, createStep({ name: `Step ${t.sequenceSteps.length + 1}` })] }
          : t
      ),
    }))
  },

  removeSequenceStep: (tabId, stepId) => {
    set((state) => ({
      tabs: state.tabs.map((t) =>
        t.id === tabId
          ? { ...t, sequenceSteps: t.sequenceSteps.filter((s) => s.id !== stepId) }
          : t
      ),
    }))
  },

  updateSequenceStep: (tabId, stepId, updates) => {
    set((state) => ({
      tabs: state.tabs.map((t) =>
        t.id === tabId
          ? { ...t, sequenceSteps: t.sequenceSteps.map((s) => (s.id === stepId ? { ...s, ...updates } : s)) }
          : t
      ),
    }))
  },

  sendRequest: async (id) => {
    if (!isWailsReady()) return
    const { tabs, updateTab, renameTab } = get()
    const tab = tabs.find((t) => t.id === id)
    if (!tab) return

    const hostMatch = tab.rawRequest.match(/Host:\s*(\S+)/i)
    if (hostMatch && tab.name.startsWith('Repeater ')) {
      renameTab(tab.id, hostMatch[1])
    }

    updateTab(id, { loading: true, error: null })

    try {
      const { method, url, headers: rawHeaders, headerList, body } = parseRawRequest(tab.rawRequest, tab.url)

      // Connection target: an explicit per-tab override (vhost testing) wins;
      // otherwise connect to the request URL (unchanged default behavior).
      const connectTarget = tab.targetUrl?.trim() || url || tab.url

      let result: unknown
      let sentRequest = tab.rawRequest
      if (tab.rawMode) {
        // Byte-exact: send the request text verbatim over a raw socket so header
        // order/casing/duplicates are preserved. Content-Length follows the
        // body unless the tab opts out to send a deliberately wrong value.
        if (tab.updateContentLength !== false) {
          // The body goes out byte for byte, so its length is its real length.
          sentRequest = syncContentLength(tab.rawRequest)
          if (sentRequest !== tab.rawRequest) updateTab(id, { rawRequest: sentRequest })
        }
        if (tab.forceHttp2) {
          // Frame-level HTTP/2: the header list goes out in editor order.
          const sendH2 = (window as unknown as {
            go?: { main?: { App?: { SendRepeatRawH2?: (raw: string, target: string, timeout: number, exact: boolean) => Promise<unknown> } } }
          }).go?.main?.App?.SendRepeatRawH2
          if (!sendH2) throw new Error('Raw HTTP/2 needs a rebuilt application (run ./install.sh)')
          result = await sendH2(sentRequest, connectTarget, tab.timeout, tab.h2Exact === true)
        } else {
          result = await SendRepeatRaw(sentRequest, connectTarget, tab.timeout)
        }
      } else {
        // header_list carries every header line in order, duplicates and
        // casing intact; headers is kept for older builds of the backend.
        const req = repeatRequest({
          method,
          url: connectTarget,
          headers: legacyHeaderMap(rawHeaders),
          header_list: headerList,
          body,
          timeout: tab.timeout,
          // Plumb the per-tab redirect/HTTP2 controls through to the backend —
          // previously these were never sent, so the UI toggles did nothing.
          follow_redirects: tab.followRedirects !== 'never',
          same_host_redirects: tab.followRedirects === 'on_site',
          force_http2: tab.forceHttp2,
        })
        result = await SendRepeat(req)
      }

      const response = result as RepeatResponse
      const historyEntry = { request: sentRequest, response }
      // Read the history again: another send on this tab may have finished
      // while this one was in flight.
      const history = get().tabs.find((t) => t.id === id)?.history ?? tab.history
      updateTab(id, {
        response,
        loading: false,
        history: [...history, historyEntry],
        historyIndex: history.length,
        lastSendMode: tab.rawMode ? (tab.forceHttp2 ? (tab.h2Exact === true ? 'h2-exact' : 'h2') : 'exact') : 'normalized',
      })
      get().saveToProject()
    } catch (e) {
      updateTab(id, { loading: false, error: String(e) })
    }
  },

  runSequence: async (tabId) => {
    if (!isWailsReady()) return
    const { tabs, updateTab, updateSequenceStep } = get()
    const tab = tabs.find((t) => t.id === tabId)
    if (!tab || tab.sequenceSteps.length === 0) return

    updateTab(tabId, { sequenceRunning: true, error: null, extractedVariables: {} })

    // Bind connection/transport settings to the launch snapshot so mid-run UI edits
    // cannot redirect extracted tokens or remaining steps to a different destination.
    const launchOverride = tab.targetUrl?.trim() || ''
    const launchRawMode = Boolean(tab.rawMode)
    const launchUpdateContentLength = tab.updateContentLength !== false
    const launchForceHttp2 = Boolean(tab.forceHttp2)
    const launchH2Exact = tab.h2Exact === true
    const launchTimeout = tab.timeout ?? 30

    let variables: Record<string, string> = {}

    try {
      for (const step of tab.sequenceSteps) {
        updateSequenceStep(tabId, step.id, { response: null, error: null })

        if (step.delayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, step.delayMs))
        }

        try {
          const interpolated = applyVariables(step.rawRequest, variables)
          const { method, url, headers: rawHeaders, headerList, body } = parseRawRequest(interpolated, step.url)
          const resolvedUrl = applyVariables(url, variables)
          const connectTarget = launchOverride || resolvedUrl

          let result: unknown
          if (launchRawMode) {
            const sentRequest = launchUpdateContentLength ? syncContentLength(interpolated) : interpolated
            if (launchForceHttp2) {
              const sendH2 = (window as unknown as {
                go?: { main?: { App?: { SendRepeatRawH2?: (raw: string, target: string, timeout: number, exact: boolean) => Promise<unknown> } } }
              }).go?.main?.App?.SendRepeatRawH2
              if (!sendH2) throw new Error('Raw HTTP/2 needs a rebuilt application (run ./install.sh)')
              result = await sendH2(sentRequest, connectTarget, launchTimeout, launchH2Exact)
            } else {
              result = await SendRepeatRaw(sentRequest, connectTarget, launchTimeout)
            }
          } else {
            const req = repeatRequest({
              method,
              url: connectTarget,
              headers: legacyHeaderMap(rawHeaders),
              header_list: headerList,
              body,
              timeout: launchTimeout,
            })
            result = await SendRepeat(req)
          }

          const response = (typeof result === 'object' && result !== null && 'status' in result)
            ? result as RepeatResponse
            : null
          if (response) {
            updateSequenceStep(tabId, step.id, { response })
          }

          if (response && step.extractions.length > 0 && response.body) {
            const extracted = extractVariables(response.body, step.extractions)
            variables = { ...variables, ...extracted }
            updateTab(tabId, { extractedVariables: { ...variables } })
          }
        } catch (e) {
          updateSequenceStep(tabId, step.id, { error: String(e) })
          break
        }
      }
    } finally {
      updateTab(tabId, { sequenceRunning: false })
    }
  },

  saveToProject: async () => {
    pendingSave?.cancel()
    if (!isWailsReady()) return
    const app = getRepeaterGoApp()
    if (!app.SaveRepeaterTabs) return

    const { tabs } = get()
    const data = tabs.map(t => ({
      id: t.id,
      name: t.name,
      request_raw: t.rawRequest,
      response_raw: t.response ? JSON.stringify(t.response) : '',
      url: t.url,
      method: t.method,
    }))

    try {
      await app.SaveRepeaterTabs(data)
    } catch (e) {
      console.error('[repeater] SaveRepeaterTabs failed:', e)
    }
  },

  loadFromProject: async () => {
    if (!isWailsReady()) return
    const app = getRepeaterGoApp()
    if (!app.LoadRepeaterTabs) return

    try {
      const results = await app.LoadRepeaterTabs()
      if (results && results.length > 0) {
        const loadedTabs = results.map((r: RepeaterTabData) => {
          let response: RepeatResponse | null = null
          if (r.response_raw) {
            try {
              response = JSON.parse(r.response_raw) as RepeatResponse
            } catch { /* ignore parse errors on legacy or malformed data */ }
          }

          return createTab({
            id: r.id,
            name: r.name,
            rawRequest: r.request_raw,
            url: r.url,
            method: r.method,
            response,
          })
        })
        set({ tabs: loadedTabs, activeTabId: loadedTabs[0].id })
      }
    } catch (e) {
      console.error('[repeater] LoadRepeaterTabs failed:', e)
    }
  },

  setTabGroup: (tabId, group) => {
    const trimmed = group?.trim() || undefined
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === tabId ? { ...t, group: trimmed } : t)),
    }))
  },

  sendGroup: async (group, mode) => {
    const targetIds = get().tabs.filter((t) => t.group === group).map((t) => t.id)
    if (targetIds.length === 0) return
    const runTab = (tabId: string) => {
      const current = get().tabs.find((t) => t.id === tabId)
      if (!current) return Promise.resolve()
      return current.sequenceMode ? get().runSequence(tabId) : get().sendRequest(tabId)
    }
    if (mode === 'parallel') {
      await Promise.all(targetIds.map(runTab))
      return
    }
    for (const tabId of targetIds) {
      await runTab(tabId)
    }
  },
}))

// Don't lose an edit made in the last 300 ms before the window closes.
if (typeof window !== 'undefined') {
  window.addEventListener('beforeunload', () => pendingSave?.flush())
}
