import { shortcutCombo } from '../../utils/shortcuts'
import { useState, useEffect, useRef, useMemo } from 'react'
import {
  Search,
  RotateCcw,
  Crosshair,
  ScanSearch,
  Code,
  Globe,
  ScrollText,
  Settings,
  LayoutDashboard,
  Bell,
  ChevronRight,
  Lock,
  Unlock,
  Trash2,
  Network,
  Plus,
  Play,
  Square,
  FileBarChart,
  Columns,
  FolderOpen,
  Workflow,
  ClipboardCheck,
  Dices,
  Puzzle,
  Radio,
  ShieldAlert,
  Code2,
  Brain,
  Trophy,
  Share2,
  AppWindow,
} from 'lucide-react'
import { PrybarIcon } from './PrybarIcon'
import clsx from 'clsx'
import type { ToolId } from '../Layout/ToolSidebar'
import { useProxyStore } from '../../store/proxyStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useScannerStore } from '../../store/scannerStore'
import { useInspectorStore } from '../../store/inspectorStore'
import { useReportStore } from '../../store/reportStore'

interface Command {
  id: string
  label: string
  category: 'Navigation' | 'Proxy' | 'Tools'
  icon: React.ReactNode
  shortcut?: string
  action: () => void
}

interface Props {
  onClose: () => void
  onNavigate: (tool: ToolId) => void
}

export function CommandPalette({ onClose, onNavigate }: Props) {
  const [query, setQuery] = useState('')
  const [selectedIndex, setSelectedIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)
  const interceptEnabled = useProxyStore((s) => s.status?.intercept_enabled)
  const responseInterceptEnabled = useProxyStore((s) => s.responseInterceptEnabled)
  const proxyRunning = useProxyStore((s) => s.status?.running)
  const passiveScanEnabled = useScannerStore((s) => s.passiveScanEnabled)

  useEffect(() => {
    inputRef.current?.focus()
  }, [])

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose()
        return
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [onClose])

  const commands: Command[] = useMemo(() => [
    // ── Navigation ──
    { id: 'nav-project', label: 'Go to Project', category: 'Navigation', icon: <FolderOpen size={14} />, action: () => onNavigate('project') },
    { id: 'nav-dashboard', label: 'Go to Dashboard', category: 'Navigation', icon: <LayoutDashboard size={14} />, action: () => onNavigate('dashboard') },
    { id: 'nav-alerts', label: 'Go to Alerts', category: 'Navigation', icon: <Bell size={14} />, action: () => onNavigate('alerts') },
    { id: 'nav-proxy', label: 'Go to Proxy', category: 'Navigation', icon: <PrybarIcon size={14} />, shortcut: 'Ctrl+Shift+P', action: () => onNavigate('proxy') },
    { id: 'nav-target', label: 'Go to Target', category: 'Navigation', icon: <Globe size={14} />, shortcut: shortcutCombo('nav-target'), action: () => onNavigate('target') },
    { id: 'nav-crawler', label: 'Go to Crawler', category: 'Navigation', icon: <Network size={14} />, action: () => onNavigate('crawler') },
    { id: 'nav-repeater', label: 'Go to Repeater', category: 'Navigation', icon: <RotateCcw size={14} />, shortcut: 'Ctrl+Shift+R', action: () => onNavigate('repeater') },
    { id: 'nav-intruder', label: 'Go to Intruder', category: 'Navigation', icon: <Crosshair size={14} />, shortcut: 'Ctrl+Shift+I', action: () => onNavigate('intruder') },
    { id: 'nav-authz', label: 'Go to Authz', category: 'Navigation', icon: <ShieldAlert size={14} />, action: () => onNavigate('authz') },
    { id: 'nav-macros', label: 'Go to Macros', category: 'Navigation', icon: <Workflow size={14} />, action: () => onNavigate('macros') },
    { id: 'nav-scanner', label: 'Go to Scanner', category: 'Navigation', icon: <ScanSearch size={14} />, shortcut: 'Ctrl+Shift+S', action: () => onNavigate('scanner') },
    { id: 'nav-collaborator', label: 'Go to Collaborator', category: 'Navigation', icon: <Radio size={14} />, action: () => onNavigate('collaborator') },
    { id: 'nav-tracker', label: 'Go to Tracker', category: 'Navigation', icon: <ClipboardCheck size={14} />, action: () => onNavigate('tracker') },
    { id: 'nav-sequencer', label: 'Go to Sequencer', category: 'Navigation', icon: <Dices size={14} />, action: () => onNavigate('sequencer') },
    { id: 'nav-decoder', label: 'Go to Decoder', category: 'Navigation', icon: <Code size={14} />, action: () => onNavigate('decoder') },
    { id: 'nav-comparer', label: 'Go to Comparer', category: 'Navigation', icon: <Columns size={14} />, action: () => onNavigate('comparer') },
    { id: 'nav-dom', label: 'Go to DOM Editor', category: 'Navigation', icon: <Code2 size={14} />, action: () => onNavigate('dom') },
    { id: 'nav-extensions', label: 'Go to Extensions', category: 'Navigation', icon: <Puzzle size={14} />, action: () => onNavigate('extensions') },
    { id: 'nav-logger', label: 'Go to Logger', category: 'Navigation', icon: <ScrollText size={14} />, shortcut: shortcutCombo('nav-logger'), action: () => onNavigate('logger') },
    { id: 'nav-report', label: 'Go to Report', category: 'Navigation', icon: <FileBarChart size={14} />, action: () => onNavigate('report') },
    { id: 'nav-ai', label: 'Go to AI Assistant', category: 'Navigation', icon: <Brain size={14} />, action: () => onNavigate('ai') },
    { id: 'nav-bounty', label: 'Go to Bounty', category: 'Navigation', icon: <Trophy size={14} />, action: () => onNavigate('bounty') },
    { id: 'nav-dataflow', label: 'Go to Data Flow', category: 'Navigation', icon: <Share2 size={14} />, action: () => onNavigate('dataflow') },
    { id: 'nav-browser', label: 'Go to Browser', category: 'Navigation', icon: <AppWindow size={14} />, action: () => onNavigate('browser') },
    { id: 'nav-settings', label: 'Go to Settings', category: 'Navigation', icon: <Settings size={14} />, action: () => onNavigate('settings') },

    // ── Proxy ──
    {
      id: 'proxy-toggle-intercept',
      label: interceptEnabled ? 'Disable Intercept' : 'Enable Intercept',
      category: 'Proxy',
      icon: interceptEnabled ? <Unlock size={14} /> : <Lock size={14} />,
      action: () => { void useProxyStore.getState().setInterceptEnabled(!interceptEnabled) },
    },
    {
      id: 'proxy-toggle-response-intercept',
      label: responseInterceptEnabled ? 'Disable Response Intercept' : 'Enable Response Intercept',
      category: 'Proxy',
      icon: responseInterceptEnabled ? <Unlock size={14} /> : <Lock size={14} />,
      action: () => { void useProxyStore.getState().setResponseInterceptEnabled(!responseInterceptEnabled) },
    },
    {
      id: 'proxy-forward',
      label: 'Forward Request',
      category: 'Proxy',
      icon: <ChevronRight size={14} />,
      action: () => {
        const queue = useProxyStore.getState().interceptQueue
        if (queue.length > 0) void useProxyStore.getState().forwardRequest(queue[0].id)
      },
    },
    {
      id: 'proxy-drop',
      label: 'Drop Request',
      category: 'Proxy',
      icon: <Trash2 size={14} />,
      action: () => {
        const queue = useProxyStore.getState().interceptQueue
        if (queue.length > 0) void useProxyStore.getState().dropRequest(queue[0].id)
      },
    },
    {
      id: 'proxy-clear-history',
      label: 'Clear HTTP History',
      category: 'Proxy',
      icon: <Trash2 size={14} />,
      action: () => { void useProxyStore.getState().clearHistory() },
    },
    {
      id: 'proxy-start',
      label: proxyRunning ? 'Stop Proxy' : 'Start Proxy',
      category: 'Proxy',
      icon: proxyRunning ? <Square size={14} /> : <Play size={14} />,
      action: () => {
        const state = useProxyStore.getState()
        if (state.status?.running) {
          void state.stopProxy()
        } else {
          void state.startProxy(state.status?.addr || '127.0.0.1', state.status?.port || 8888)
        }
      },
    },

    // ── Tools ──
    {
      id: 'tools-new-repeater-tab',
      label: 'New Repeater Tab',
      category: 'Tools',
      icon: <Plus size={14} />,
      action: () => {
        useRepeaterStore.getState().addTab()
        onNavigate('repeater')
      },
    },
    {
      id: 'tools-start-intruder',
      label: 'Start Intruder Attack',
      category: 'Tools',
      icon: <Play size={14} />,
      action: () => {
        void useIntruderStore.getState().startAttack()
        onNavigate('intruder')
      },
    },
    {
      id: 'tools-stop-intruder',
      label: 'Stop Intruder Attack',
      category: 'Tools',
      icon: <Square size={14} />,
      action: () => { void useIntruderStore.getState().stopAttack() },
    },
    {
      id: 'tools-toggle-passive-scan',
      label: passiveScanEnabled ? 'Disable Passive Scanner' : 'Enable Passive Scanner',
      category: 'Tools',
      icon: <ScanSearch size={14} />,
      action: () => {
        const s = useScannerStore.getState()
        void s.togglePassiveScan(!s.passiveScanEnabled)
      },
    },
    {
      id: 'tools-inspector',
      label: 'Toggle Inspector Panel',
      category: 'Tools',
      icon: <Search size={14} />,
      action: () => { useInspectorStore.getState().togglePanel() },
    },
    {
      id: 'tools-export-report',
      label: 'Export Report (HTML)',
      category: 'Tools',
      icon: <FileBarChart size={14} />,
      action: () => {
        void useReportStore.getState().generateReport('pry Report', 'pry', '', 'html')
        onNavigate('report')
      },
    },
  ], [onNavigate, interceptEnabled, responseInterceptEnabled, proxyRunning, passiveScanEnabled])

  const filtered = useMemo(() => {
    if (!query) return commands
    const lower = query.toLowerCase()
    return commands.filter(
      (c) =>
        c.label.toLowerCase().includes(lower) ||
        c.category.toLowerCase().includes(lower)
    )
  }, [commands, query])

  useEffect(() => {
    setSelectedIndex(0)
  }, [query])

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setSelectedIndex((prev) => Math.min(prev + 1, Math.max(filtered.length - 1, 0)))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setSelectedIndex((prev) => Math.max(prev - 1, 0))
    } else if (e.key === 'Enter') {
      e.preventDefault()
      if (filtered[selectedIndex]) {
        filtered[selectedIndex].action()
        onClose()
      }
    }
  }

  useEffect(() => {
    const el = listRef.current?.querySelector(`[data-cmd-index="${selectedIndex}"]`) as HTMLElement | null
    el?.scrollIntoView({ block: 'nearest' })
  }, [selectedIndex])

  const categoryOrder: Command['category'][] = ['Navigation', 'Proxy', 'Tools']
  const grouped = categoryOrder
    .map((cat) => ({ category: cat, items: filtered.filter((c) => c.category === cat) }))
    .filter((g) => g.items.length > 0)

  return (
    <div
      className="fixed inset-0 z-[300] flex items-start justify-center pt-[15vh] bg-black/50 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg bg-burp-sidebar border border-burp-border rounded-xl shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 px-4 py-3 border-b border-burp-border">
          <Search size={16} className="text-burp-text-muted shrink-0" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Type a command..."
            className="flex-1 bg-transparent text-sm text-burp-text outline-none placeholder:text-burp-text-muted"
          />
          <kbd className="text-[10px] text-burp-text-muted bg-burp-bg border border-burp-border rounded px-1.5 py-0.5 font-mono">
            ESC
          </kbd>
        </div>

        <div ref={listRef} className="max-h-80 overflow-y-auto py-1">
          {grouped.length === 0 ? (
            <div className="px-4 py-6 text-center text-sm text-burp-text-muted">
              No commands match &ldquo;{query}&rdquo;
            </div>
          ) : (
            grouped.map((group) => (
              <div key={group.category}>
                <div className="px-4 pt-2 pb-1 text-[10px] uppercase tracking-wider text-burp-text-muted font-semibold">
                  {group.category}
                </div>
                {group.items.map((cmd) => {
                  const globalIdx = filtered.indexOf(cmd)
                  return (
                    <button
                      key={cmd.id}
                      data-cmd-index={globalIdx}
                      onClick={() => { cmd.action(); onClose() }}
                      className={clsx(
                        'w-full flex items-center gap-3 px-4 py-2 text-left transition-colors',
                        globalIdx === selectedIndex
                          ? 'bg-burp-accent/20 text-burp-text-bright'
                          : 'text-burp-text hover:bg-burp-selected'
                      )}
                    >
                      <span className="text-burp-text-muted shrink-0">{cmd.icon}</span>
                      <span className="text-sm flex-1">{cmd.label}</span>
                      {cmd.shortcut && (
                        <kbd className="text-[10px] text-burp-text-muted bg-burp-bg border border-burp-border rounded px-1.5 py-0.5 font-mono shrink-0">
                          {cmd.shortcut}
                        </kbd>
                      )}
                    </button>
                  )
                })}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
