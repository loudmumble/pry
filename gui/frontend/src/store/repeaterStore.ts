import { create } from 'zustand'
import { main } from '../../wailsjs/go/models'
import { SendRepeat } from '../../wailsjs/go/main/App'
import { isWailsReady } from './wailsEnv'

export interface RepeaterTab {
  id: string
  name: string
  method: string
  url: string
  rawRequest: string
  response: main.RepeatResponse | null
  history: Array<{ request: string; response: main.RepeatResponse }>
  historyIndex: number
  loading: boolean
  error: string | null
}

interface RepeaterStore {
  tabs: RepeaterTab[]
  activeTabId: string | null

  addTab: (tab?: Partial<RepeaterTab>) => string
  closeTab: (id: string) => void
  setActiveTab: (id: string) => void
  updateTab: (id: string, updates: Partial<RepeaterTab>) => void
  sendRequest: (id: string) => Promise<void>
}

let tabCounter = 0

const createTab = (overrides?: Partial<RepeaterTab>): RepeaterTab => {
  tabCounter++
  return {
    id: `tab-${Date.now()}-${tabCounter}`,
    name: `Repeater ${tabCounter}`,
    method: 'GET',
    url: '',
    rawRequest: 'GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PROTEUS/1.0\r\nAccept: */*\r\n\r\n',
    response: null,
    history: [],
    historyIndex: -1,
    loading: false,
    error: null,
    ...overrides,
  }
}

export const useRepeaterStore = create<RepeaterStore>((set, get) => ({
  tabs: [createTab()],
  activeTabId: null,

  addTab: (overrides) => {
    const tab = createTab(overrides)
    set((state) => ({
      tabs: [...state.tabs, tab],
      activeTabId: tab.id,
    }))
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
  },

  setActiveTab: (id) => set({ activeTabId: id }),

  updateTab: (id, updates) => {
    set((state) => ({
      tabs: state.tabs.map((t) => (t.id === id ? { ...t, ...updates } : t)),
    }))
  },

  sendRequest: async (id) => {
    if (!isWailsReady()) return
    const { tabs, updateTab } = get()
    const tab = tabs.find((t) => t.id === id)
    if (!tab) return

    updateTab(id, { loading: true, error: null })

    try {
      // Parse raw request to extract method/url/headers/body
      const lines = tab.rawRequest.split(/\r?\n/)
      const firstLine = lines[0] || ''
      const parts = firstLine.split(' ')
      const method = parts[0] || tab.method
      const path = parts[1] || '/'

      const headers: Record<string, string> = {}
      let bodyStart = -1
      let host = tab.url

      for (let i = 1; i < lines.length; i++) {
        if (lines[i] === '') {
          bodyStart = i + 1
          break
        }
        const colonIdx = lines[i].indexOf(':')
        if (colonIdx > 0) {
          const key = lines[i].substring(0, colonIdx).trim()
          const value = lines[i].substring(colonIdx + 1).trim()
          headers[key] = value
          if (key.toLowerCase() === 'host') {
            host = value
          }
        }
      }

      const body = bodyStart >= 0 ? lines.slice(bodyStart).join('\n') : ''
      const url = tab.url || `http://${host}${path}`

      const req = new main.RepeatRequest({
        method,
        url,
        headers,
        body,
        timeout: 30,
      })

      const response = await SendRepeat(req)

      const historyEntry = { request: tab.rawRequest, response }
      updateTab(id, {
        response,
        loading: false,
        history: [...tab.history, historyEntry],
        historyIndex: tab.history.length,
      })
    } catch (e) {
      updateTab(id, { loading: false, error: String(e) })
    }
  },
}))
