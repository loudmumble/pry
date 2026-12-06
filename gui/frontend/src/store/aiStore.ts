import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'
import { useScopeStore } from './scopeStore'
import { AUTO_MODEL, fetchModelChoices, isAutoModel } from '../utils/aiModels'

export interface AiMessage {
  id: string
  role: 'user' | 'assistant' | 'system'
  content: string
  timestamp: number
  context?: string
}

export interface AiProviderConfig {
  type: string
  base_url: string
  api_key: string
  model: string
}

export interface AiConfig {
  active_provider: string
  providers: Record<string, AiProviderConfig>
  system_prompt: string
  max_findings: number
  max_traffic: number
}

interface AiGoApp {
  AiChat?: (provider: string, model: string, message: string, history: AiMessage[]) => Promise<void>
  AiListModels?: (provider: string) => Promise<string[]>
  AiGetConfig?: () => Promise<AiConfig>
  AiSaveConfig?: (cfg: AiConfig) => Promise<void>
}

interface StreamChunk {
  content: string
  done: boolean
  error?: string
}

function getGoApp(): AiGoApp {
  if (!isWailsReady()) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as AiGoApp
}

type WailsRuntime = {
  EventsOn: (event: string, callback: (...args: unknown[]) => void) => () => void
  EventsOff: (event: string) => void
}

function getWailsRuntime(): WailsRuntime | null {
  if (typeof window === 'undefined' || !('runtime' in window)) return null
  return (window as unknown as { runtime: WailsRuntime }).runtime
}

interface AiStore {
  messages: AiMessage[]
  streaming: boolean
  streamBuffer: string
  config: AiConfig | null
  models: string[]
  /** The model automatic selection resolves to for the selected provider. */
  autoModel: string
  selectedProvider: string
  selectedModel: string
  showConfig: boolean
  contextEnabled: boolean
  trafficContextEnabled: boolean
  trackerContextEnabled: boolean
  savedConversations: Record<string, AiMessage[]>
  error: string | null
  autoAnalyze: boolean

  addMessage: (msg: AiMessage) => void
  clearMessages: () => void
  setStreaming: (s: boolean) => void
  appendToStream: (text: string) => void
  finalizeStream: () => void
  setConfig: (cfg: AiConfig) => void
  setSelectedProvider: (p: string) => void
  setSelectedModel: (m: string) => void
  setShowConfig: (s: boolean) => void
  setContextEnabled: (e: boolean) => void
  setTrafficContextEnabled: (e: boolean) => void
  setTrackerContextEnabled: (e: boolean) => void
  setError: (err: string | null) => void
  setAutoAnalyze: (b: boolean) => void

  saveConversation: (name: string) => void
  loadConversation: (name: string) => void
  listConversations: () => string[]
  deleteConversation: (name: string) => void
  regenerateLastResponse: () => Promise<void>
  sendWithContext: (message: string, context: string) => Promise<void>
  subscribeToProxy: () => () => void

  loadConfig: () => Promise<void>
  saveConfig: (cfg: AiConfig) => Promise<void>
  listModels: (provider: string) => Promise<void>
  sendMessage: (text: string, context?: string) => Promise<void>
}

export const useAiStore = create<AiStore>((set, get) => ({
  messages: [],
  streaming: false,
  streamBuffer: '',
  config: null,
  models: [],
  autoModel: '',
  selectedProvider: 'ollama',
  selectedModel: AUTO_MODEL,
  showConfig: false,
  contextEnabled: false,
  trafficContextEnabled: false,
  trackerContextEnabled: false,
  savedConversations: (() => {
    try {
      const stored = localStorage.getItem('pry-ai-conversations')
      return stored ? JSON.parse(stored) as Record<string, AiMessage[]> : {}
    } catch {
      return {}
    }
  })(),
  error: null,
  autoAnalyze: false,

  addMessage: (msg) => set((s) => ({ messages: [...s.messages, msg] })),

  clearMessages: () => set({ messages: [], streamBuffer: '', error: null }),

  setStreaming: (streaming) => set({ streaming }),

  appendToStream: (text) => set((s) => ({ streamBuffer: s.streamBuffer + text })),

  finalizeStream: () => {
    const { streamBuffer } = get()
    if (streamBuffer.trim()) {
      const msg: AiMessage = {
        id: crypto.randomUUID(),
        role: 'assistant',
        content: streamBuffer,
        timestamp: Date.now(),
      }
      set((s) => ({
        messages: [...s.messages, msg],
        streamBuffer: '',
        streaming: false,
      }))
    } else {
      set({ streamBuffer: '', streaming: false })
    }
  },

  setConfig: (config) => set({ config }),
  // Switching provider starts from that provider's configured model (usually
  // automatic selection) and drops the previous provider's model list.
  setSelectedProvider: (selectedProvider) => set((s) => ({
    selectedProvider,
    selectedModel: s.config?.providers?.[selectedProvider]?.model || AUTO_MODEL,
    models: [],
    autoModel: '',
  })),
  setSelectedModel: (selectedModel) => set({ selectedModel }),
  setShowConfig: (showConfig) => set({ showConfig }),
  setContextEnabled: (contextEnabled) => set({ contextEnabled }),
  setTrafficContextEnabled: (trafficContextEnabled) => set({ trafficContextEnabled }),
  setTrackerContextEnabled: (trackerContextEnabled) => set({ trackerContextEnabled }),
  setError: (error) => set({ error }),
  setAutoAnalyze: (autoAnalyze) => set({ autoAnalyze }),

  saveConversation: (name) => {
    const { messages, savedConversations } = get()
    const updated = { ...savedConversations, [name]: [...messages] }
    set({ savedConversations: updated })
    try { localStorage.setItem('pry-ai-conversations', JSON.stringify(updated)) } catch { /* noop */ }
  },

  loadConversation: (name) => {
    const { savedConversations } = get()
    const msgs = savedConversations[name]
    if (msgs) set({ messages: [...msgs], streamBuffer: '', error: null })
  },

  listConversations: () => Object.keys(get().savedConversations),

  deleteConversation: (name) => {
    const { savedConversations } = get()
    const updated = { ...savedConversations }
    delete updated[name]
    set({ savedConversations: updated })
    try { localStorage.setItem('pry-ai-conversations', JSON.stringify(updated)) } catch { /* noop */ }
  },

  regenerateLastResponse: async () => {
    if (get().streaming) return
    const { messages } = get()
    const lastAssistantIdx = [...messages].reverse().findIndex((m) => m.role === 'assistant')
    if (lastAssistantIdx === -1) return
    const idx = messages.length - 1 - lastAssistantIdx
    const trimmed = messages.slice(0, idx)
    const lastUserMsg = [...trimmed].reverse().find((m) => m.role === 'user')
    if (!lastUserMsg) return
    set({ messages: trimmed })
    await get().sendMessage(lastUserMsg.content, lastUserMsg.context)
  },

  sendWithContext: async (message, context) => {
    if (get().config === null) {
      await get().loadConfig()
    }
    const userMsg: AiMessage = {
      id: crypto.randomUUID(),
      role: 'user',
      content: message,
      timestamp: Date.now(),
      context,
    }
    const { selectedProvider, selectedModel, messages } = get()
    const app = getGoApp()
    if (!app.AiChat) {
      set({ error: 'AI backend not available' })
      return
    }
    set((s) => ({
      messages: [...s.messages, userMsg],
      streaming: true,
      streamBuffer: '',
      error: null,
    }))

    const rt = getWailsRuntime()
    let unsub: (() => void) | null = null
    if (rt) {
      rt.EventsOff('ai:chunk')
      unsub = rt.EventsOn('ai:chunk', (...args: unknown[]) => {
        const chunk = args[0] as StreamChunk | null
        if (!chunk) return
        if (chunk.error) {
          set({ error: chunk.error, streaming: false, streamBuffer: '' })
          return
        }
        if (chunk.done) {
          get().finalizeStream()
        } else if (chunk.content) {
          get().appendToStream(chunk.content)
        }
      })
    }

    const fullMessage = `${context}\n\n${message}`
    try {
      await app.AiChat(selectedProvider, selectedModel, fullMessage, messages)
    } catch (err) {
      set({
        error: err instanceof Error ? err.message : 'AI chat failed',
        streaming: false,
        streamBuffer: '',
      })
    } finally {
      if (unsub) unsub()
    }
  },

  subscribeToProxy: () => {
    const rt = getWailsRuntime()
    if (!rt) return () => {}
    let lastAnalyzed = 0
    const off = rt.EventsOn('proxy:request', (...args: unknown[]) => {
      if (!get().autoAnalyze || get().streaming) return
      const now = Date.now()
      if (now - lastAnalyzed < 5000) return
      const data = args[0] as { entry?: { method?: string; url?: string; response_status?: number } } | null
      const entry = data?.entry
      if (!entry) return
      const url = entry.url || ''
      if (/\.(js|css|png|jpg|gif|ico|svg|woff|woff2|ttf|eot)$/i.test(url)) return
      // Enforce configured scope rules before passively sending captured traffic to AI.
      // Do not submit traffic while scope lists are still loading or failed to load.
      const { includeRules, excludeRules, includeLoaded, excludeLoaded } = useScopeStore.getState()
      if (!includeLoaded || !excludeLoaded) return
      if (includeRules.length > 0) {
        const included = includeRules.some((p) => { try { return new RegExp(p).test(url) } catch { return false } })
        if (!included) return
      }
      if (excludeRules.length > 0) {
        const excluded = excludeRules.some((p) => { try { return new RegExp(p).test(url) } catch { return true } })
        if (excluded) return
      }
      // Strip query parameter values so tokens/secrets in query strings are not leaked passively.
      let safeUrl = url
      try {
        const parsed = new URL(url)
        const paramNames = Array.from(new Set(Array.from(parsed.searchParams.keys())))
        safeUrl = parsed.origin + parsed.pathname + (paramNames.length > 0 ? `?${paramNames.map((k) => `${k}=<redacted>`).join('&')}` : '')
      } catch {
        safeUrl = url.split('?')[0]
      }
      lastAnalyzed = now
      get().sendMessage(
        `Briefly analyze this request for security issues (1-2 sentences max):\n${entry.method} ${safeUrl} → Status ${entry.response_status}`,
        `[Auto-Analysis] ${entry.method} ${safeUrl} → ${entry.response_status}`
      )
    })
    return off
  },

  loadConfig: async () => {
    const app = getGoApp()
    if (!app.AiGetConfig) return
    try {
      const cfg = await app.AiGetConfig()
      set({ config: cfg })
      if (cfg.active_provider) {
        set({ selectedProvider: cfg.active_provider })
        const providerCfg = cfg.providers[cfg.active_provider]
        set({ selectedModel: providerCfg?.model || AUTO_MODEL })
      }
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Failed to load AI config' })
    }
  },

  saveConfig: async (cfg) => {
    const app = getGoApp()
    if (!app.AiSaveConfig) return
    try {
      await app.AiSaveConfig(cfg)
      set({ config: cfg })
    } catch (err) {
      set({ error: err instanceof Error ? err.message : 'Failed to save AI config' })
    }
  },

  listModels: async (provider) => {
    const choices = await fetchModelChoices(provider, '', true)
    if (choices.models.length > 0) {
      set({ models: choices.models, autoModel: choices.auto, error: null })
      if (!get().selectedModel) set({ selectedModel: AUTO_MODEL })
      return
    }
    // Nothing listed: keep a model name the user configured so chat can still
    // be attempted, but never substitute a hard-coded one.
    const configured = get().config?.providers?.[provider]?.model || ''
    set({
      models: configured && !isAutoModel(configured) ? [configured] : [],
      autoModel: '',
      error: choices.error || `${provider} lists no chat models`,
    })
    if (!get().selectedModel) set({ selectedModel: configured || AUTO_MODEL })
  },

  sendMessage: async (text, context) => {
    const { selectedProvider, selectedModel, messages } = get()
    const app = getGoApp()
    if (!app.AiChat) {
      set({ error: 'AI backend not available' })
      return
    }

    const userMsg: AiMessage = {
      id: crypto.randomUUID(),
      role: 'user',
      content: text,
      timestamp: Date.now(),
      context,
    }
    set((s) => ({
      messages: [...s.messages, userMsg],
      streaming: true,
      streamBuffer: '',
      error: null,
    }))

    const rt = getWailsRuntime()
    let unsub: (() => void) | null = null

    if (rt) {
      rt.EventsOff('ai:chunk')
      unsub = rt.EventsOn('ai:chunk', (...args: unknown[]) => {
        const chunk = args[0] as StreamChunk | null
        if (!chunk) return
        if (chunk.error) {
          set({ error: chunk.error, streaming: false, streamBuffer: '' })
          return
        }
        if (chunk.done) {
          get().finalizeStream()
        } else if (chunk.content) {
          get().appendToStream(chunk.content)
        }
      })
    }

    const fullMessage = context ? `${context}\n\n${text}` : text

    try {
      await app.AiChat(selectedProvider, selectedModel, fullMessage, messages)
    } catch (err) {
      set({
        error: err instanceof Error ? err.message : 'AI chat failed',
        streaming: false,
        streamBuffer: '',
      })
    } finally {
      if (unsub) unsub()
    }
  },
}))
