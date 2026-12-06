import { useEffect, useRef } from 'react'
import clsx from 'clsx'
import {
  LayoutDashboard,
  Bell,
  Globe,
  RotateCcw,
  Crosshair,
  ScanSearch,
  Dices,
  Code,
  Code2,
  Columns,
  Puzzle,
  ScrollText,
  Settings,
  Network,
  Workflow,
  ClipboardCheck,
  FileBarChart,
  Radio,
  Brain,
  Trophy,
  ShieldAlert,
  Share2,
  AppWindow,
  FolderOpen,
} from 'lucide-react'
import { PrybarIcon } from '../Common/PrybarIcon'
import { useAlertStore } from '../../store/alertStore'
import { useNavigationStore } from '../../store/navigationStore'

export type ToolId =
  | 'project'
  | 'dashboard'
  | 'alerts'
  | 'proxy'
  | 'target'
  | 'crawler'
  | 'repeater'
  | 'intruder'
  | 'authz'
  | 'macros'
  | 'scanner'
  | 'collaborator'
  | 'tracker'
  | 'sequencer'
  | 'decoder'
  | 'comparer'
  | 'dom'
  | 'extensions'
  | 'logger'
  | 'report'
  | 'ai'
  | 'bounty'
  | 'dataflow'
  | 'browser'
  | 'settings'

interface Tool {
  id: ToolId
  label: string
  icon: React.ReactNode
}

const tools: Tool[] = [
  { id: 'project',   label: 'Project',   icon: <FolderOpen size={18} /> },
  { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={18} /> },
  { id: 'alerts',    label: 'Alerts',    icon: <Bell size={18} /> },
  { id: 'proxy',     label: 'Proxy',     icon: <PrybarIcon size={18} /> },
  { id: 'target',    label: 'Target',    icon: <Globe size={18} /> },
  { id: 'crawler',   label: 'Crawler',   icon: <Network size={18} /> },
  { id: 'repeater',  label: 'Repeater',  icon: <RotateCcw size={18} /> },
  { id: 'intruder',  label: 'Intruder',  icon: <Crosshair size={18} /> },
  { id: 'authz',     label: 'Authz',     icon: <ShieldAlert size={18} /> },
  { id: 'macros',    label: 'Macros',    icon: <Workflow size={18} /> },
  { id: 'scanner',   label: 'Scanner',   icon: <ScanSearch size={18} /> },
  { id: 'collaborator', label: 'Collaborator', icon: <Radio size={18} /> },
  { id: 'tracker',   label: 'Tracker',   icon: <ClipboardCheck size={18} /> },
  { id: 'sequencer', label: 'Sequencer', icon: <Dices size={18} /> },
  { id: 'decoder',   label: 'Decoder',   icon: <Code size={18} /> },
  { id: 'comparer',  label: 'Comparer',  icon: <Columns size={18} /> },
  { id: 'dom',       label: 'DOM Editor',icon: <Code2 size={18} /> },
  { id: 'extensions',label: 'Extensions',icon: <Puzzle size={18} /> },
  { id: 'logger',    label: 'Logger',    icon: <ScrollText size={18} /> },
  { id: 'report',    label: 'Report',    icon: <FileBarChart size={18} /> },
  { id: 'ai',        label: 'AI',        icon: <Brain size={18} /> },
  { id: 'bounty',    label: 'Bounty',    icon: <Trophy size={18} /> },
  { id: 'dataflow',  label: 'Data Flow', icon: <Share2 size={18} /> },
  { id: 'browser',   label: 'Browser',   icon: <AppWindow size={18} /> },
  { id: 'settings',  label: 'Settings',  icon: <Settings size={18} /> },
]

interface Props {
  activeTool: ToolId
  onSelect: (tool: ToolId) => void
}

export function ToolSidebar({ activeTool, onSelect }: Props) {
  const unreadCount = useAlertStore((s) => s.unreadCount)
  const highlightedTool = useNavigationStore((s) => s.highlightedTool)
  const buttonRefs = useRef<Record<string, HTMLButtonElement | null>>({})

  useEffect(() => {
    if (!highlightedTool) return
    const btn = buttonRefs.current[highlightedTool]
    if (!btn) return

    btn.classList.remove('tool-highlight-pulse')
    void btn.offsetWidth // force reflow to retrigger CSS animation
    btn.classList.add('tool-highlight-pulse')

    const handleEnd = () => btn.classList.remove('tool-highlight-pulse')
    btn.addEventListener('animationend', handleEnd, { once: true })
    return () => btn.removeEventListener('animationend', handleEnd)
  }, [highlightedTool])

  return (
    <div className="flex flex-col w-14 bg-burp-sidebar border-r border-burp-border shrink-0 overflow-y-auto overflow-x-hidden">
      <style>{`
        @keyframes toolHighlightPulse {
          0% { color: var(--burp-accent, #e8612c); }
          50% { color: #ff8c42; }
          100% { color: var(--burp-accent, #e8612c); }
        }
        .tool-highlight-pulse {
          animation: toolHighlightPulse 0.5s ease-in-out 3;
          color: var(--burp-accent, #e8612c) !important;
        }
      `}</style>
      {tools.map((tool) => (
        <button
          key={tool.id}
          ref={(el) => { buttonRefs.current[tool.id] = el }}
          onClick={() => onSelect(tool.id)}
          title={tool.label}
          className={clsx(
            'relative flex flex-col items-center justify-center h-12 w-full transition-all duration-150 group',
            activeTool === tool.id
              ? 'text-burp-accent sidebar-item-active'
              : 'text-burp-text-muted hover:text-burp-text hover:bg-burp-selected/50'
          )}
        >
          {activeTool === tool.id && (
            <div className="absolute left-0 top-0 bottom-0 w-[3px] bg-burp-accent rounded-r-sm" />
          )}
          {tool.icon}
          <span className="text-[9px] mt-0.5 font-medium tracking-wide">{tool.label}</span>
          {tool.id === 'alerts' && unreadCount > 0 && (
            <span className="absolute top-1 right-1 min-w-[16px] h-4 flex items-center justify-center rounded-full bg-red-600 text-white text-[9px] font-bold px-1">
              {unreadCount > 99 ? '99+' : unreadCount}
            </span>
          )}
        </button>
      ))}
    </div>
  )
}
