import { create } from 'zustand'
import { isWailsReady } from './wailsEnv'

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
  selectedProvider: 'ollama',
  selectedModel: '',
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
  setSelectedProvider: (selectedProvider) => set({ selectedProvider }),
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
      if (!get().autoAnalyze) return
      const now = Date.now()
      if (now - lastAnalyzed < 5000) return
      lastAnalyzed = now
      const data = args[0] as { entry?: { method?: string; url?: string; response_status?: number } } | null
      const entry = data?.entry
      if (!entry) return
      const url = entry.url || ''
      if (/\.(js|css|png|jpg|gif|ico|svg|woff|woff2|ttf|eot)$/i.test(url)) return
      get().sendMessage(
        `Briefly analyze this request for security issues (1-2 sentences max):\n${entry.method} ${url} → Status ${entry.response_status}`,
        `[Auto-Analysis] ${entry.method} ${url} → ${entry.response_status}`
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
        if (providerCfg?.model) {
          set({ selectedModel: providerCfg.model })
        }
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
    const app = getGoApp()
    if (!app.AiListModels) {
      set({ models: ['qwen3-coder'], error: null })
      return
    }
    try {
      const result = await app.AiListModels(provider)
      const models = result && result.length > 0 ? result : ['qwen3-coder']
      set({ models, error: null })
      const current = get().selectedModel
      if (!current && models.length > 0) set({ selectedModel: models[0] })
    } catch (e) {
      const cfg = get().config
      const fallback = cfg?.providers?.[provider]?.model || 'qwen3-coder'
      set({ models: [fallback], error: `Could not reach ${provider} — using configured model` })
      if (!get().selectedModel) set({ selectedModel: fallback })
    }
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
