import { useEffect, useRef, useState } from 'react'
import clsx from 'clsx'
import {
  Square, Trash2, Brain, Loader, CheckCircle2, XCircle,
  ChevronDown, ChevronRight, Send as SendIcon, ScanSearch,
  Globe, Shield, History, FileText, AlertTriangle, Activity,
} from 'lucide-react'
import { useInvestigationStore, InvestigationStep } from '../../store/investigationStore'

const ACTION_META: Record<string, { icon: typeof Globe; label: string; color: string }> = {
  send_request:      { icon: Globe,         label: 'HTTP Request',     color: 'text-blue-400' },
  try_payloads:      { icon: SendIcon,      label: 'Payload Testing',  color: 'text-orange-400' },
  analyze_headers:   { icon: Shield,        label: 'Header Analysis',  color: 'text-green-400' },
  scan_endpoint:     { icon: ScanSearch,    label: 'Endpoint Scan',    color: 'text-purple-400' },
  search_history:    { icon: History,       label: 'History Search',   color: 'text-yellow-400' },
  run_extension:     { icon: ScanSearch,    label: 'Extension Scan',   color: 'text-teal-400' },
  list_extensions:   { icon: FileText,      label: 'List Extensions',  color: 'text-teal-300' },
  run_external_tools:{ icon: AlertTriangle, label: 'External Tools',   color: 'text-red-400' },
  spawn_subagent:    { icon: Brain,         label: 'Subagent',         color: 'text-pink-400' },
  report:            { icon: FileText,      label: 'Final Report',     color: 'text-burp-accent' },
}

function StepCard({ step }: { step: InvestigationStep }) {
  const [expanded, setExpanded] = useState(step.action === 'report')
  const isSubagent = step.action.startsWith('subagent:')
  const actionKey = isSubagent ? step.action.replace('subagent:', '') : step.action
  const meta = ACTION_META[actionKey] || { icon: Brain, label: actionKey, color: 'text-burp-text-muted' }
  const Icon = meta.icon
  const hasError = !!step.error

  return (
    <div className={clsx(
      'rounded-lg border mb-2 overflow-hidden transition-colors',
      hasError ? 'border-red-800/50 bg-red-900/10' : 'border-burp-border bg-burp-panel'
    )}>
      <button
        onClick={() => setExpanded(!expanded)}
        className="w-full flex items-center gap-2 px-3 py-2 text-left hover:bg-burp-selected/50 transition-colors"
      >
        <span className={clsx('shrink-0', meta.color)}>
          <Icon size={14} />
        </span>
        <span className="text-xs font-semibold text-burp-text-bright flex-1">
          {isSubagent && <span className="text-pink-400 mr-1">↳</span>}
          Step {step.step_num}: {isSubagent ? `Subagent → ${meta.label}` : meta.label}
        </span>
        {hasError && <XCircle size={12} className="text-red-400 shrink-0" />}
        {!hasError && step.output && <CheckCircle2 size={12} className="text-green-400 shrink-0" />}
        {expanded ? <ChevronDown size={12} className="text-burp-text-muted" /> : <ChevronRight size={12} className="text-burp-text-muted" />}
      </button>

      {expanded && (
        <div className="px-3 pb-3 space-y-2">
          {step.input && (
            <div>
              <span className="text-[10px] uppercase tracking-wider text-burp-text-muted">Input</span>
              <pre className="mt-0.5 text-[11px] text-burp-text font-mono bg-burp-bg rounded p-2 overflow-x-auto max-h-32 whitespace-pre-wrap break-all">
                {formatJSON(step.input)}
              </pre>
            </div>
          )}
          {step.output && (
            <div>
              <span className="text-[10px] uppercase tracking-wider text-burp-text-muted">
                {step.action === 'report' ? 'Analysis' : 'Output'}
              </span>
              <div className={clsx(
                'mt-0.5 text-xs leading-relaxed rounded p-2 overflow-x-auto whitespace-pre-wrap break-words',
                step.action === 'report'
                  ? 'bg-burp-accent/5 border border-burp-accent/20 text-burp-text'
                  : 'bg-burp-bg text-burp-text font-mono text-[11px] max-h-48'
              )}>
                {step.output}
              </div>
            </div>
          )}
          {step.error && (
            <div>
              <span className="text-[10px] uppercase tracking-wider text-red-400">Error</span>
              <pre className="mt-0.5 text-[11px] text-red-300 font-mono bg-red-900/20 rounded p-2">
                {step.error}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function formatJSON(s: string): string {
  try {
    return JSON.stringify(JSON.parse(s), null, 2)
  } catch {
    return s
  }
}

function getGoApp(): Record<string, (...args: unknown[]) => Promise<unknown>> {
  if (typeof window === 'undefined' || !('go' in window)) return {}
  const w = window as unknown as { go: { main: { App: unknown } } }
  return w.go.main.App as Record<string, (...args: unknown[]) => Promise<unknown>>
}

export function InvestigationPanel() {
  const {
    running, steps, thinkingBuffer, summary, error, findingContext,
    stopInvestigation, clearInvestigation, subscribe,
  } = useInvestigationStore()

  const [traceEnabled, setTraceEnabled] = useState(false)
  const [traceStats, setTraceStats] = useState<{ examples: number; size_bytes: number; path: string } | null>(null)
  const [autoSeverity, setAutoSeverity] = useState('disabled')

  const scrollRef = useRef<HTMLDivElement>(null)

  // Investigation Wails event subscriptions are kept alive globally in App.tsx
  // so auto-investigate runs and tab switches never drop steps or completion.

  // Load trace state and auto-investigate setting on mount
  useEffect(() => {
    const app = getGoApp()
    app.AiTraceEnabled?.().then((v) => setTraceEnabled(v as boolean)).catch(() => {})
    app.AiTraceStats?.().then((s) => setTraceStats(s as { examples: number; size_bytes: number; path: string })).catch(() => {})
    app.GetAutoInvestigateSeverity?.().then((v) => setAutoSeverity(v as string)).catch(() => {})
  }, [])

  const handleToggleTrace = () => {
    const next = !traceEnabled
    const app = getGoApp()
    app.AiSetTraceEnabled?.(next as unknown).catch(() => {})
    setTraceEnabled(next)
  }

  const handleAutoSeverityChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value
    setAutoSeverity(val)
    const app = getGoApp()
    app.SetAutoInvestigateSeverity?.(val as unknown).catch(() => {})
  }

  // Refresh stats when investigation completes
  useEffect(() => {
    if (!running && steps.length > 0) {
      const app = getGoApp()
      app.AiTraceStats?.().then((s) => setTraceStats(s as { examples: number; size_bytes: number; path: string })).catch(() => {})
    }
  }, [running, steps.length])

  // Auto-scroll as steps come in
  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
  }, [steps, thinkingBuffer, summary])

  const hasContent = steps.length > 0 || running || summary || error

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Header bar */}
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0">
        <ScanSearch size={14} className="text-burp-accent shrink-0" />
        <span className="text-xs font-semibold text-burp-text-bright">
          Autonomous Investigation
        </span>
        {running && (
          <span className="flex items-center gap-1 text-[10px] text-green-400">
            <Loader size={10} className="animate-spin" />
            Running
          </span>
        )}
        <div className="flex-1" />
        {/* Auto-investigate severity threshold */}
        <select
          value={autoSeverity}
          onChange={handleAutoSeverityChange}
          className="text-[10px] bg-burp-bg border border-burp-border text-burp-text rounded px-1.5 py-0.5 focus:outline-none focus:border-burp-accent"
          title="Auto-investigate findings at or above this severity"
        >
          <option value="disabled">Auto: Off</option>
          <option value="critical">Auto: Critical</option>
          <option value="high">Auto: &ge; High</option>
          <option value="medium">Auto: &ge; Medium</option>
          <option value="low">Auto: &ge; Low</option>
        </select>
        {/* SFT trace toggle */}
        <button
          onClick={handleToggleTrace}
          className={clsx(
            'flex items-center gap-1 px-2 py-0.5 rounded text-[10px] border transition-colors',
            traceEnabled
              ? 'border-green-600/50 text-green-400 bg-green-900/20'
              : 'border-burp-border text-burp-text-muted hover:text-burp-text'
          )}
          title={traceEnabled
            ? `Recording traces for SFT training${traceStats ? ` (${traceStats.examples} examples)` : ''}`
            : 'Enable trace recording for SFT training data'}
        >
          <Activity size={10} />
          {traceEnabled ? 'Tracing' : 'Trace'}
          {traceEnabled && traceStats && traceStats.examples > 0 && (
            <span className="text-[9px] text-green-300/70 ml-0.5">{traceStats.examples}</span>
          )}
        </button>
        {running && (
          <button
            onClick={stopInvestigation}
            className="flex items-center gap-1 px-2 py-0.5 rounded text-[10px] text-red-400 border border-red-800/50 hover:bg-red-900/20 transition-colors"
          >
            <Square size={10} /> Stop
          </button>
        )}
        {!running && hasContent && (
          <button
            onClick={clearInvestigation}
            className="p-1.5 rounded text-burp-text-muted hover:text-red-400 transition-colors"
            title="Clear investigation"
          >
            <Trash2 size={14} />
          </button>
        )}
      </div>

      {/* Content area */}
      <div ref={scrollRef} className="flex-1 overflow-y-auto px-3 py-2 min-h-0">
        {!hasContent && (
          <div className="flex flex-col items-center justify-center h-full text-center">
            <ScanSearch size={40} className="text-burp-border mb-3" />
            <p className="text-sm text-burp-text-muted mb-1">AI Investigation Agent</p>
            <p className="text-xs text-burp-text-muted/60 max-w-sm">
              Send a finding to this tab to start an autonomous investigation.
              The AI agent will probe the target, test payload variations, analyze
              headers, and provide exploitation guidance.
            </p>
          </div>
        )}

        {/* Finding context */}
        {findingContext && (
          <div className="mb-3 rounded-lg border border-burp-border bg-burp-panel p-3">
            <span className="text-[10px] uppercase tracking-wider text-burp-text-muted">Target Finding</span>
            <pre className="mt-1 text-[11px] text-burp-text font-mono max-h-24 overflow-y-auto whitespace-pre-wrap break-all">
              {formatJSON(findingContext)}
            </pre>
          </div>
        )}

        {/* Steps */}
        {steps.map((step) => (
          <StepCard key={step.step_num} step={step} />
        ))}

        {/* Thinking indicator (while agent is deciding next action) */}
        {running && thinkingBuffer && (
          <div className="rounded-lg border border-burp-accent/20 bg-burp-accent/5 p-3 mb-2">
            <div className="flex items-center gap-1 mb-1">
              <Brain size={12} className="text-burp-accent" />
              <span className="text-[10px] font-semibold text-burp-accent">Agent Thinking...</span>
            </div>
            <div className="text-xs text-burp-text/70 whitespace-pre-wrap break-words max-h-32 overflow-y-auto">
              {thinkingBuffer}
              <span className="inline-block w-1.5 h-3 ml-0.5 bg-burp-accent rounded-sm animate-pulse" />
            </div>
          </div>
        )}

        {/* Running indicator when no thinking yet */}
        {running && !thinkingBuffer && steps.length === 0 && (
          <div className="flex items-center justify-center gap-2 py-8">
            <Loader size={16} className="animate-spin text-burp-accent" />
            <span className="text-xs text-burp-text-muted">Starting investigation...</span>
          </div>
        )}

        {/* Summary */}
        {summary && (
          <div className="rounded-lg border border-burp-accent/30 bg-burp-accent/5 p-3 mt-2">
            <div className="flex items-center gap-1 mb-2">
              <Brain size={14} className="text-burp-accent" />
              <span className="text-xs font-bold text-burp-accent">Investigation Complete</span>
            </div>
            <div className="text-xs text-burp-text leading-relaxed whitespace-pre-wrap">
              {summary}
            </div>
          </div>
        )}

        {/* Error */}
        {error && !running && (
          <div className="rounded-lg border border-red-800/50 bg-red-900/20 p-3 mt-2">
            <div className="flex items-center gap-1 mb-1">
              <AlertTriangle size={12} className="text-red-400" />
              <span className="text-xs font-semibold text-red-400">Error</span>
            </div>
            <p className="text-xs text-red-300">{error}</p>
          </div>
        )}
      </div>
    </div>
  )
}

export default InvestigationPanel
