import { useState, useEffect, useRef, useCallback } from 'react'
import clsx from 'clsx'
import {
  Send,
  Settings,
  Trash2,
  Copy,
  Check,
  Brain,
  Loader,
  ChevronDown,
  X,
  ScanSearch,
  Radio,
  Sparkles,
  RefreshCw,
  Save,
  FolderOpen,
  ChevronRight,
  AlertTriangle,
} from 'lucide-react'
import { useAiStore, AiConfig, AiProviderConfig } from '../../store/aiStore'
import { useScannerStore } from '../../store/scannerStore'
import { useProxyStore } from '../../store/proxyStore'
import { useTrackerStore } from '../../store/trackerStore'
import { InvestigationPanel } from './InvestigationPanel'

const PROVIDERS = ['ollama', 'anthropic', 'openai', 'google', 'custom'] as const

function buildScannerContext(): string {
  const findings = useScannerStore.getState().findings
  if (findings.length === 0) return ''
  return (
    `Current scan findings (${findings.length} total):\n` +
    findings
      .slice(0, 20)
      .map(
        (f) =>
          `- [${f.severity}] ${f.check_name}: ${f.url}${f.parameter ? ` (param: ${f.parameter})` : ''} — ${f.description?.slice(0, 100) ?? ''}`
      )
      .join('\n')
  )
}

function buildTrafficContext(): string {
  const entries = useProxyStore.getState().history
  if (entries.length === 0) return ''
  return (
    `Recent proxy traffic (last 10):\n` +
    entries
      .slice(-10)
      .map((e) => `- ${e.method} ${e.url} → ${e.response_status}`)
      .join('\n')
  )
}

function buildTrackerContext(): string {
  const issues = useTrackerStore.getState().issues
  if (issues.length === 0) return ''
  return (
    `Tracker Issues (${issues.length}):\n` +
    issues
      .slice(0, 15)
      .map((i) => `- [${i.severity}] ${i.check_name}: ${i.url}`)
      .join('\n')
  )
}

function CodeBlock({ code, language }: { code: string; language: string }) {
  const [copied, setCopied] = useState(false)

  const handleCopy = useCallback(() => {
    navigator.clipboard.writeText(code)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }, [code])

  return (
    <div className="relative group my-2 rounded border border-burp-border bg-burp-bg overflow-hidden">
      {language && (
        <div className="flex items-center justify-between px-3 py-1 border-b border-burp-border bg-burp-sidebar text-[10px] text-burp-text-muted">
          <span>{language}</span>
          <button
            onClick={handleCopy}
            className="flex items-center gap-1 text-burp-text-muted hover:text-burp-text transition-colors"
          >
            {copied ? <Check size={10} /> : <Copy size={10} />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      )}
      {!language && (
        <button
          onClick={handleCopy}
          className="absolute top-1 right-1 p-1 rounded opacity-0 group-hover:opacity-100 transition-opacity bg-burp-sidebar text-burp-text-muted hover:text-burp-text"
        >
          {copied ? <Check size={12} /> : <Copy size={12} />}
        </button>
      )}
      <pre className="p-3 text-xs font-mono text-burp-text overflow-x-auto whitespace-pre-wrap break-all">
        {code}
      </pre>
    </div>
  )
}

function renderMarkdown(text: string): React.ReactNode[] {
  const parts = text.split(/(```[\s\S]*?```)/g)
  return parts.map((part, i) => {
    if (part.startsWith('```')) {
      const match = part.match(/^```(\w*)\n?([\s\S]*?)\n?```$/)
      if (match) {
        return <CodeBlock key={i} language={match[1]} code={match[2]} />
      }
      return <CodeBlock key={i} language="" code={part.replace(/^```\w*\n?/, '').replace(/\n?```$/, '')} />
    }

    const lines = part.split('\n')
    return (
      <span key={i}>
        {lines.map((line, li) => {
          const nodes: React.ReactNode[] = []
          let remaining = line

          let keyCounter = 0
          while (remaining.length > 0) {
            const boldMatch = remaining.match(/\*\*(.+?)\*\*/)
            const codeMatch = remaining.match(/`([^`]+)`/)
            const italicMatch = remaining.match(/\*(.+?)\*/)

            let earliest: { type: string; index: number; match: RegExpMatchArray } | null = null

            if (boldMatch?.index !== undefined) {
              earliest = { type: 'bold', index: boldMatch.index, match: boldMatch }
            }
            if (codeMatch?.index !== undefined && (!earliest || codeMatch.index < earliest.index)) {
              earliest = { type: 'code', index: codeMatch.index, match: codeMatch }
            }
            if (
              italicMatch?.index !== undefined &&
              (!earliest || italicMatch.index < earliest.index) &&
              (!boldMatch || italicMatch.index !== boldMatch.index)
            ) {
              earliest = { type: 'italic', index: italicMatch.index, match: italicMatch }
            }

            if (!earliest) {
              nodes.push(remaining)
              break
            }

            if (earliest.index > 0) {
              nodes.push(remaining.slice(0, earliest.index))
            }

            const k = `${li}-${keyCounter++}`
            if (earliest.type === 'bold') {
              nodes.push(
                <strong key={k} className="text-burp-text-bright font-semibold">
                  {earliest.match[1]}
                </strong>
              )
            } else if (earliest.type === 'code') {
              nodes.push(
                <code key={k} className="px-1 py-0.5 rounded bg-burp-bg font-mono text-burp-accent text-[0.8em]">
                  {earliest.match[1]}
                </code>
              )
            } else if (earliest.type === 'italic') {
              nodes.push(
                <em key={k} className="text-burp-text italic">
                  {earliest.match[1]}
                </em>
              )
            }

            remaining = remaining.slice(earliest.index + earliest.match[0].length)
          }

          return (
            <span key={li}>
              {li > 0 && <br />}
              {nodes}
            </span>
          )
        })}
      </span>
    )
  })
}

function ConfigPanel({
  config,
  selectedProvider,
  onSave,
  onClose,
}: {
  config: AiConfig | null
  selectedProvider: string
  onSave: (cfg: AiConfig) => void
  onClose: () => void
}) {
  const providerKey = selectedProvider
  const existing = config?.providers[providerKey]

  const [baseUrl, setBaseUrl] = useState(existing?.base_url ?? '')
  const [apiKey, setApiKey] = useState(existing?.api_key ?? '')
  const [model, setModel] = useState(existing?.model ?? '')
  const [mcpRunning, setMcpRunning] = useState(false)
  const [mcpLoading, setMcpLoading] = useState(false)

  useEffect(() => {
    import('../../../wailsjs/go/main/App').then(({ McpServerRunning }) => {
      McpServerRunning().then(setMcpRunning).catch(() => {})
    }).catch(() => {})
  }, [])

  const toggleMcp = async () => {
    setMcpLoading(true)
    try {
      const { McpServerStart, McpServerStop } = await import('../../../wailsjs/go/main/App')
      if (mcpRunning) {
        await McpServerStop()
        setMcpRunning(false)
      } else {
        await McpServerStart()
        setMcpRunning(true)
      }
    } catch (err) {
      console.error('MCP toggle failed:', err)
    }
    setMcpLoading(false)
  }
  const [systemPrompt, setSystemPrompt] = useState(
    config?.system_prompt ?? 'You are pry AI, a security analysis assistant integrated into a web application testing proxy. Provide actionable security insights, exploitation guidance, and remediation advice.'
  )

  useEffect(() => {
    const p = config?.providers[selectedProvider]
    setBaseUrl(p?.base_url ?? '')
    setApiKey(p?.api_key ?? '')
    setModel(p?.model ?? '')
    setSystemPrompt(
      config?.system_prompt ?? 'You are pry AI, a security analysis assistant integrated into a web application testing proxy. Provide actionable security insights, exploitation guidance, and remediation advice.'
    )
  }, [config, selectedProvider])

  const handleSave = () => {
    const providers: Record<string, AiProviderConfig> = {
      ...(config?.providers ?? {}),
      [providerKey]: { type: providerKey, base_url: baseUrl, api_key: apiKey, model },
    }
    onSave({
      active_provider: providerKey,
      providers,
      system_prompt: systemPrompt,
    })
  }

  return (
    <div className="border-b border-burp-border bg-burp-panel p-3 space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-burp-text-bright">Provider Configuration</span>
        <button onClick={onClose} className="text-burp-text-muted hover:text-burp-text">
          <X size={14} />
        </button>
      </div>
      <div className="grid grid-cols-2 gap-2">
        <div>
          <label className="block text-[10px] text-burp-text-muted mb-1">Base URL</label>
          <input
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="http://localhost:11434"
            className="burp-input w-full text-xs px-2 py-1"
          />
        </div>
        <div>
          <label className="block text-[10px] text-burp-text-muted mb-1">Model</label>
          <input
            value={model}
            onChange={(e) => setModel(e.target.value)}
            placeholder="llama3"
            className="burp-input w-full text-xs px-2 py-1"
          />
        </div>
      </div>
      <div>
        <label className="block text-[10px] text-burp-text-muted mb-1">API Key</label>
        <input
          type="password"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          placeholder="sk-..."
          className="burp-input w-full text-xs px-2 py-1"
        />
      </div>
      <div>
        <label className="block text-[10px] text-burp-text-muted mb-1">System Prompt</label>
        <textarea
          value={systemPrompt}
          onChange={(e) => setSystemPrompt(e.target.value)}
          rows={3}
          className="burp-input w-full text-xs px-2 py-1 resize-none"
        />
      </div>
      {/* MCP Server */}
      <div className="flex items-center justify-between pt-2 border-t border-burp-border">
        <div>
          <span className="text-[10px] font-semibold text-burp-text-bright">MCP Server</span>
          <p className="text-[9px] text-burp-text-muted">Expose pry tools to external AI agents via Model Context Protocol</p>
        </div>
        <button
          onClick={toggleMcp}
          disabled={mcpLoading}
          className={clsx(
            'text-[10px] px-2.5 py-1 rounded font-medium transition-all',
            mcpRunning
              ? 'bg-green-600/20 text-green-400 border border-green-700 hover:bg-red-600/20 hover:text-red-400 hover:border-red-700'
              : 'burp-btn text-burp-text-muted'
          )}
        >
          {mcpLoading ? '...' : mcpRunning ? 'MCP ON' : 'Start MCP'}
        </button>
      </div>

      <div className="flex justify-end">
        <button onClick={handleSave} className="burp-btn-accent text-xs px-3 py-1">
          Save
        </button>
      </div>
    </div>
  )
}

function ContextAttachment({ context }: { context: string }) {
  const [expanded, setExpanded] = useState(false)
  return (
    <div className="mb-1.5">
      <button
        onClick={() => setExpanded(!expanded)}
        className="flex items-center gap-1 text-[10px] text-burp-accent hover:text-burp-text-bright transition-colors"
      >
        <ChevronRight size={10} className={clsx('transition-transform', expanded && 'rotate-90')} />
        <span>Attached context</span>
      </button>
      {expanded && (
        <pre className="mt-1 p-2 rounded bg-burp-bg border border-burp-border text-[10px] font-mono text-burp-text-muted overflow-x-auto whitespace-pre-wrap break-all max-h-32 overflow-y-auto">
          {context}
        </pre>
      )}
    </div>
  )
}

function MessageBubble({
  role,
  content,
  context,
  isLastAssistant,
  onRegenerate,
}: {
  role: 'user' | 'assistant' | 'system'
  content: string
  context?: string
  isLastAssistant?: boolean
  onRegenerate?: () => void
}) {
  if (role === 'system') {
    return (
      <div className="flex justify-center my-2">
        <div className="max-w-[90%] px-3 py-1.5 rounded bg-burp-sidebar border border-burp-border text-[11px] text-burp-text-muted text-center">
          {renderMarkdown(content)}
        </div>
      </div>
    )
  }

  const isUser = role === 'user'

  return (
    <div className={clsx('flex my-1.5', isUser ? 'justify-end' : 'justify-start')}>
      <div
        className={clsx(
          'max-w-[85%] px-3 py-2 rounded-lg text-[13px] leading-relaxed',
          isUser
            ? 'bg-burp-selected border border-burp-accent/30 text-burp-text-bright'
            : 'bg-burp-panel border border-burp-border text-burp-text'
        )}
      >
        {!isUser && (
          <div className="flex items-center gap-1 mb-1">
            <Brain size={12} className="text-burp-accent" />
            <span className="text-[10px] font-semibold text-burp-accent">pry AI</span>
          </div>
        )}
        {context && <ContextAttachment context={context} />}
        <div className="whitespace-pre-wrap break-words">{renderMarkdown(content)}</div>
        {isLastAssistant && onRegenerate && (
          <div className="flex justify-end mt-1">
            <button
              onClick={onRegenerate}
              className="p-0.5 text-burp-text-muted hover:text-burp-accent transition-colors"
              title="Regenerate response"
            >
              <RefreshCw size={12} />
            </button>
          </div>
        )}
      </div>
    </div>
  )
}

function StreamingBubble({ content }: { content: string }) {
  return (
    <div className="flex justify-start my-1.5">
      <div className="max-w-[85%] px-3 py-2 rounded-lg bg-burp-panel border border-burp-border text-[13px] leading-relaxed text-burp-text">
        <div className="flex items-center gap-1 mb-1">
          <Brain size={12} className="text-burp-accent" />
          <span className="text-[10px] font-semibold text-burp-accent">pry AI</span>
        </div>
        <div className="whitespace-pre-wrap break-words">
          {content ? renderMarkdown(content) : null}
          <span className="inline-block w-2 h-3 ml-0.5 bg-burp-accent rounded-sm animate-pulse" />
        </div>
      </div>
    </div>
  )
}

function ProviderDropdown({
  value,
  onChange,
  config,
}: {
  value: string
  onChange: (v: string) => void
  config: AiConfig | null
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const configKeys = config?.providers ? Object.keys(config.providers) : []
  const providers = configKeys.length > 0
    ? [...new Set([...configKeys, ...PROVIDERS])]
    : [...PROVIDERS]

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="burp-input flex items-center gap-1 text-xs px-2 py-1 min-w-[90px]"
      >
        <span className="truncate">{value}</span>
        <ChevronDown size={12} />
      </button>
      {open && (
        <div className="absolute top-full left-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg min-w-[120px]">
          {providers.map((p) => (
            <button
              key={p}
              onClick={() => {
                onChange(p)
                setOpen(false)
              }}
              className={clsx(
                'block w-full text-left px-3 py-1.5 text-xs hover:bg-burp-selected transition-colors',
                p === value ? 'text-burp-accent' : 'text-burp-text'
              )}
            >
              {p}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function ModelDropdown({
  value,
  models,
  onChange,
}: {
  value: string
  models: string[]
  onChange: (v: string) => void
}) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="burp-input flex items-center gap-1 text-xs px-2 py-1 min-w-[120px]"
      >
        <span className="truncate">{value || 'Select model'}</span>
        <ChevronDown size={12} />
      </button>
      {open && models.length > 0 && (
        <div className="absolute top-full left-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg max-h-48 overflow-y-auto min-w-[160px]">
          {models.map((m) => (
            <button
              key={m}
              onClick={() => {
                onChange(m)
                setOpen(false)
              }}
              className={clsx(
                'block w-full text-left px-3 py-1.5 text-xs hover:bg-burp-selected transition-colors',
                m === value ? 'text-burp-accent' : 'text-burp-text'
              )}
            >
              {m}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function ConversationDropdown() {
  const [open, setOpen] = useState(false)
  const [saveName, setSaveName] = useState('')
  const ref = useRef<HTMLDivElement>(null)
  const { savedConversations, saveConversation, loadConversation, deleteConversation, messages } = useAiStore()
  const names = Object.keys(savedConversations)

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', handler)
    return () => document.removeEventListener('mousedown', handler)
  }, [])

  const handleSave = () => {
    const name = saveName.trim()
    if (!name || messages.length === 0) return
    saveConversation(name)
    setSaveName('')
  }

  return (
    <div ref={ref} className="relative">
      <button
        onClick={() => setOpen(!open)}
        className="p-1.5 rounded text-burp-text-muted hover:text-burp-text transition-colors"
        title="Conversations"
      >
        <FolderOpen size={14} />
      </button>
      {open && (
        <div className="absolute top-full right-0 mt-1 z-50 bg-burp-panel border border-burp-border rounded shadow-lg min-w-[200px] p-2">
          <div className="flex gap-1 mb-2">
            <input
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') handleSave() }}
              placeholder="Save as..."
              className="burp-input flex-1 text-xs px-2 py-1"
            />
            <button
              onClick={handleSave}
              disabled={!saveName.trim() || messages.length === 0}
              className="p-1 rounded text-burp-text-muted hover:text-burp-accent disabled:opacity-30"
            >
              <Save size={12} />
            </button>
          </div>
          {names.length === 0 ? (
            <div className="text-[10px] text-burp-text-muted text-center py-2">No saved conversations</div>
          ) : (
            <div className="max-h-32 overflow-y-auto space-y-0.5">
              {names.map((name) => (
                <div key={name} className="flex items-center justify-between px-2 py-1 rounded hover:bg-burp-selected group">
                  <button
                    onClick={() => { loadConversation(name); setOpen(false) }}
                    className="text-xs text-burp-text truncate flex-1 text-left"
                  >
                    {name}
                  </button>
                  <button
                    onClick={() => deleteConversation(name)}
                    className="text-burp-text-muted hover:text-red-400 opacity-0 group-hover:opacity-100 transition-opacity ml-1"
                  >
                    <X size={10} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function AiTool() {
  const {
    messages,
    streaming,
    streamBuffer,
    config,
    models,
    selectedProvider,
    selectedModel,
    showConfig,
    contextEnabled,
    trafficContextEnabled,
    trackerContextEnabled,
    error,
    autoAnalyze,
    setSelectedProvider,
    setSelectedModel,
    setShowConfig,
    setContextEnabled,
    setTrafficContextEnabled,
    setTrackerContextEnabled,
    setAutoAnalyze,
    clearMessages,
    loadConfig,
    saveConfig,
    listModels,
    sendMessage,
    regenerateLastResponse,
    subscribeToProxy,
  } = useAiStore()

  const [input, setInput] = useState('')
  const [mode, setMode] = useState<'chat' | 'investigate'>('chat')
  const scrollRef = useRef<HTMLDivElement>(null)
  const textareaRef = useRef<HTMLTextAreaElement>(null)
  const proxySubRef = useRef(false)

  useEffect(() => {
    loadConfig().then(() => {
      const cfg = useAiStore.getState().config
      if (!cfg || !cfg.providers || Object.keys(cfg.providers).length === 0) {
        setShowConfig(true)
      }
    })
  }, [loadConfig, setShowConfig])

  useEffect(() => {
    if (selectedProvider) {
      listModels(selectedProvider).then(() => {
        const m = useAiStore.getState().models
        if (m.length === 0 || !useAiStore.getState().selectedModel) {
          setShowConfig(true)
        }
      })
    }
  }, [selectedProvider, listModels, setShowConfig])

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
  }, [messages, streamBuffer])

  const handleProviderChange = useCallback(
    (provider: string) => {
      setSelectedProvider(provider)
      setSelectedModel('')
    },
    [setSelectedProvider, setSelectedModel]
  )

  const handleToggleAutoAnalyze = useCallback(() => {
    const next = !autoAnalyze
    setAutoAnalyze(next)
    if (next && !proxySubRef.current) {
      proxySubRef.current = true
      subscribeToProxy()
    }
  }, [autoAnalyze, setAutoAnalyze, subscribeToProxy])

  const handleSend = useCallback(() => {
    const text = input.trim()
    if (!text || streaming) return

    const contextParts: string[] = []
    if (contextEnabled) {
      const scanCtx = buildScannerContext()
      if (scanCtx) contextParts.push(scanCtx)
    }
    if (trafficContextEnabled) {
      const trafficCtx = buildTrafficContext()
      if (trafficCtx) contextParts.push(trafficCtx)
    }
    if (trackerContextEnabled) {
      const trackerCtx = buildTrackerContext()
      if (trackerCtx) contextParts.push(trackerCtx)
    }

    const context = contextParts.length > 0 ? contextParts.join('\n\n') : undefined
    sendMessage(text, context)
    setInput('')
    if (textareaRef.current) {
      textareaRef.current.style.height = 'auto'
    }
  }, [input, streaming, contextEnabled, trafficContextEnabled, trackerContextEnabled, sendMessage])

  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault()
        handleSend()
      }
    },
    [handleSend]
  )

  const handleTextareaInput = useCallback(() => {
    const el = textareaRef.current
    if (!el) return
    el.style.height = 'auto'
    el.style.height = Math.min(el.scrollHeight, 120) + 'px'
  }, [])

  const handleSaveConfig = useCallback(
    async (cfg: AiConfig) => {
      await saveConfig(cfg)
      setShowConfig(false)
      listModels(cfg.active_provider)
    },
    [saveConfig, setShowConfig, listModels]
  )

  const findingsCount = useScannerStore((s) => s.findings.length)
  const trafficCount = useProxyStore((s) => s.history.length)
  const trackerIssueCount = useTrackerStore((s) => s.issues.length)

  const lastAssistantIdx = (() => {
    for (let i = messages.length - 1; i >= 0; i--) {
      if (messages[i].role === 'assistant') return i
    }
    return -1
  })()

  // If in investigate mode, render the investigation panel instead
  if (mode === 'investigate') {
    return (
      <div className="flex flex-col h-full bg-burp-bg">
        {/* Mode toggle */}
        <div className="flex items-center shrink-0 border-b border-burp-border bg-burp-panel">
          <button
            onClick={() => setMode('chat')}
            className="px-3 py-1.5 text-xs text-burp-text-muted hover:text-burp-text transition-colors border-b-2 border-transparent"
          >
            Chat
          </button>
          <button
            onClick={() => setMode('investigate')}
            className="px-3 py-1.5 text-xs text-burp-accent font-semibold border-b-2 border-burp-accent"
          >
            Investigate
          </button>
        </div>
        <div className="flex-1 min-h-0">
          <InvestigationPanel />
        </div>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Mode toggle */}
      <div className="flex items-center shrink-0 border-b border-burp-border bg-burp-panel">
        <button
          onClick={() => setMode('chat')}
          className="px-3 py-1.5 text-xs text-burp-accent font-semibold border-b-2 border-burp-accent"
        >
          Chat
        </button>
        <button
          onClick={() => setMode('investigate')}
          className="px-3 py-1.5 text-xs text-burp-text-muted hover:text-burp-text transition-colors border-b-2 border-transparent"
        >
          Investigate
        </button>
      </div>
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0">
        <Brain size={16} className="text-burp-accent shrink-0" />
        <span className="text-sm font-semibold text-burp-text-bright mr-2">AI Security Agent</span>
        <ProviderDropdown value={selectedProvider} onChange={handleProviderChange} config={config} />
        <ModelDropdown value={selectedModel} models={models} onChange={setSelectedModel} />
        <button
          onClick={() => listModels(selectedProvider)}
          className="p-1 text-burp-text-muted hover:text-burp-accent transition-colors"
          title="Refresh models"
        >
          <RefreshCw size={12} />
        </button>
        <button
          onClick={handleToggleAutoAnalyze}
          className={clsx(
            'flex items-center gap-1.5 text-xs px-2 py-1 rounded transition-colors',
            autoAnalyze ? 'bg-green-600 text-white' : 'bg-burp-surface border border-burp-border text-burp-text-muted'
          )}
        >
          <Radio size={12} />
          {autoAnalyze ? 'Live Analysis ON' : 'Live Analysis'}
        </button>
        <div className="flex-1" />
        <ConversationDropdown />
        <button
          onClick={() => setShowConfig(!showConfig)}
          className={clsx(
            'p-1.5 rounded transition-colors',
            showConfig ? 'text-burp-accent bg-burp-selected' : 'text-burp-text-muted hover:text-burp-text'
          )}
          title="Configuration"
        >
          <Settings size={14} />
        </button>
        {messages.length > 0 && (
          <button
            onClick={clearMessages}
            className="p-1.5 rounded text-burp-text-muted hover:text-red-400 transition-colors"
            title="Clear chat"
          >
            <Trash2 size={14} />
          </button>
        )}
      </div>

      {showConfig && (
        <ConfigPanel
          config={config}
          selectedProvider={selectedProvider}
          onSave={handleSaveConfig}
          onClose={() => setShowConfig(false)}
        />
      )}

      {error && (
        <div className="px-3 py-2 bg-red-900/30 border-b border-red-800/50 text-xs text-red-300 flex items-center justify-between">
          <span>{error}</span>
          <button onClick={() => useAiStore.getState().setError(null)} className="text-red-400 hover:text-red-300">
            <X size={12} />
          </button>
        </div>
      )}

      <div ref={scrollRef} className="flex-1 overflow-y-auto px-3 py-2 min-h-0">
        {messages.length === 0 && !streaming && (
          <div className="flex flex-col items-center justify-center h-full text-center">
            <Sparkles size={40} className="text-burp-border mb-3" />
            <p className="text-sm text-burp-text-muted mb-1">pry AI Security Agent</p>
            <p className="text-xs text-burp-text-muted/60 max-w-sm mb-4">
              Ask about scan findings, exploitation techniques, request analysis, or security best practices.
            </p>
            <div className="flex flex-wrap justify-center gap-2">
              {[
                'Analyze the latest scan findings',
                'Suggest exploitation paths',
                'Review recent traffic for anomalies',
                'Generate a security report summary',
              ].map((q) => (
                <button
                  key={q}
                  onClick={() => setInput(q)}
                  className="px-3 py-1.5 rounded border border-burp-border text-[11px] text-burp-text-muted hover:text-burp-accent hover:border-burp-accent/50 transition-colors"
                >
                  {q}
                </button>
              ))}
            </div>
          </div>
        )}

        {messages.map((msg, idx) => (
          <MessageBubble
            key={msg.id}
            role={msg.role}
            content={msg.content}
            context={msg.context}
            isLastAssistant={idx === lastAssistantIdx}
            onRegenerate={idx === lastAssistantIdx ? () => regenerateLastResponse() : undefined}
          />
        ))}

        {streaming && <StreamingBubble content={streamBuffer} />}
      </div>

      <div className="shrink-0 border-t border-burp-border bg-burp-panel px-3 py-2">
        <div className="flex items-center gap-2 mb-2">
          <button
            onClick={() => setContextEnabled(!contextEnabled)}
            className={clsx(
              'flex items-center gap-1 px-2 py-0.5 rounded text-[10px] border transition-colors',
              contextEnabled
                ? 'border-burp-accent/50 text-burp-accent bg-burp-accent/10'
                : 'border-burp-border text-burp-text-muted hover:text-burp-text'
            )}
            title={`Scanner findings (${findingsCount})`}
          >
            <ScanSearch size={10} />
            <span>Findings{findingsCount > 0 ? ` (${findingsCount})` : ''}</span>
            {contextEnabled && <Check size={8} />}
          </button>
          <button
            onClick={() => setTrafficContextEnabled(!trafficContextEnabled)}
            className={clsx(
              'flex items-center gap-1 px-2 py-0.5 rounded text-[10px] border transition-colors',
              trafficContextEnabled
                ? 'border-burp-accent/50 text-burp-accent bg-burp-accent/10'
                : 'border-burp-border text-burp-text-muted hover:text-burp-text'
            )}
            title={`Recent traffic (${trafficCount})`}
          >
            <Radio size={10} />
            <span>Traffic{trafficCount > 0 ? ` (${trafficCount})` : ''}</span>
            {trafficContextEnabled && <Check size={8} />}
          </button>
          <button
            onClick={() => setTrackerContextEnabled(!trackerContextEnabled)}
            className={clsx(
              'flex items-center gap-1 px-2 py-0.5 rounded text-[10px] border transition-colors',
              trackerContextEnabled
                ? 'border-burp-accent/50 text-burp-accent bg-burp-accent/10'
                : 'border-burp-border text-burp-text-muted hover:text-burp-text'
            )}
            title={`Tracker issues (${trackerIssueCount})`}
          >
            <AlertTriangle size={10} />
            <span>Tracker{trackerIssueCount > 0 ? ` (${trackerIssueCount})` : ''}</span>
            {trackerContextEnabled && <Check size={8} />}
          </button>
        </div>
        <div className="flex items-end gap-2">
          <textarea
            ref={textareaRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onInput={handleTextareaInput}
            onKeyDown={handleKeyDown}
            placeholder="Ask pry AI..."
            rows={1}
            className="burp-input flex-1 text-xs px-3 py-2 resize-none max-h-[120px] leading-relaxed"
          />
          <button
            onClick={handleSend}
            disabled={!input.trim() || streaming}
            className={clsx(
              'p-2 rounded transition-colors shrink-0',
              input.trim() && !streaming
                ? 'text-burp-accent hover:bg-burp-selected'
                : 'text-burp-text-muted/30 cursor-not-allowed'
            )}
          >
            {streaming ? <Loader size={16} className="animate-spin" /> : <Send size={16} />}
          </button>
        </div>
      </div>
    </div>
  )
}

export default AiTool
