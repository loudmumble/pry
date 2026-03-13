import clsx from 'clsx'
import {
  LayoutDashboard,
  Shield,
  Globe,
  RotateCcw,
  Crosshair,
  ScanSearch,
  Dices,
  Code,
  Columns,
  Puzzle,
  ScrollText,
  FolderOpen,
  Settings,
  Network,
  Workflow,
  ClipboardCheck,
  FileBarChart,
  Radio,
} from 'lucide-react'

export type ToolId =
  | 'project'
  | 'dashboard'
  | 'proxy'
  | 'target'
  | 'crawler'
  | 'repeater'
  | 'intruder'
  | 'macros'
  | 'scanner'
  | 'collaborator'
  | 'tracker'
  | 'sequencer'
  | 'decoder'
  | 'comparer'
  | 'extensions'
  | 'logger'
  | 'report'
  | 'settings'

interface Tool {
  id: ToolId
  label: string
  icon: React.ReactNode
}

const tools: Tool[] = [
  { id: 'project', label: 'Project', icon: <FolderOpen size={18} /> },
  { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={18} /> },
  { id: 'proxy', label: 'Proxy', icon: <Shield size={18} /> },
  { id: 'target', label: 'Target', icon: <Globe size={18} /> },
  { id: 'crawler', label: 'Crawler', icon: <Network size={18} /> },
  { id: 'repeater', label: 'Repeater', icon: <RotateCcw size={18} /> },
  { id: 'intruder', label: 'Intruder', icon: <Crosshair size={18} /> },
  { id: 'macros', label: 'Macros', icon: <Workflow size={18} /> },
  { id: 'scanner', label: 'Scanner', icon: <ScanSearch size={18} /> },
  { id: 'collaborator', label: 'Collaborator', icon: <Radio size={18} /> },
  { id: 'tracker', label: 'Tracker', icon: <ClipboardCheck size={18} /> },
  { id: 'sequencer', label: 'Sequencer', icon: <Dices size={18} /> },
  { id: 'decoder', label: 'Decoder', icon: <Code size={18} /> },
  { id: 'comparer', label: 'Comparer', icon: <Columns size={18} /> },
  { id: 'extensions', label: 'Extensions', icon: <Puzzle size={18} /> },
  { id: 'logger', label: 'Logger', icon: <ScrollText size={18} /> },
  { id: 'report', label: 'Report', icon: <FileBarChart size={18} /> },
  { id: 'settings', label: 'Settings', icon: <Settings size={18} /> },
]

interface Props {
  activeTool: ToolId
  onSelect: (tool: ToolId) => void
}

export function ToolSidebar({ activeTool, onSelect }: Props) {
  return (
    <div className="flex flex-col w-14 bg-burp-sidebar border-r border-burp-border shrink-0">
      {tools.map((tool) => (
        <button
          key={tool.id}
          onClick={() => onSelect(tool.id)}
          title={tool.label}
          className={clsx(
            'relative flex flex-col items-center justify-center h-12 w-full transition-all group',
            activeTool === tool.id
              ? 'text-burp-accent bg-burp-selected'
              : 'text-burp-text-muted hover:text-burp-text hover:bg-burp-selected/50'
          )}
        >
          {activeTool === tool.id && (
            <div className="absolute left-0 top-0 bottom-0 w-0.5 bg-burp-accent" />
          )}
          {tool.icon}
          <span className="text-[9px] mt-0.5 font-medium tracking-wide">{tool.label}</span>
        </button>
      ))}
    </div>
  )
}
