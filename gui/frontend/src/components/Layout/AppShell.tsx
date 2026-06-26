import { useState, useEffect, useCallback } from 'react'
import { TitleBar } from './TitleBar'
import { ToolSidebar, ToolId } from './ToolSidebar'
import { StatusBar } from './StatusBar'
import { TabErrorBoundary } from '../Common/TabErrorBoundary'
import { ToastContainer } from '../Common/ToastContainer'
import { InspectorPanel } from '../Common/InspectorPanel'
import { CommandPalette } from '../Common/CommandPalette'
import { useInspectorStore } from '../../store/inspectorStore'
import { useNavigationStore } from '../../store/navigationStore'
import { ProxyTool } from '../Proxy/ProxyTool'
import { SiteMap } from '../Target/SiteMap'
import { RepeaterTool } from '../Repeater/RepeaterTool'
import { IntruderTool } from '../Intruder/IntruderTool'
import { ScannerTool } from '../Scanner/ScannerTool'
import { CollaboratorTool } from '../Collaborator/CollaboratorTool'
import { SequencerTool } from '../Sequencer/SequencerTool'
import { DecoderTool } from '../Decoder/DecoderTool'
import { ComparerTool } from '../Comparer/ComparerTool'
import { DomEditorTool } from '../Dom/DomEditorTool'
import { ExtensionsTool } from '../Extensions/ExtensionsTool'
import { LoggerTool } from '../Logger/LoggerTool'
import { ProjectTool } from '../Project/ProjectTool'
import { SettingsTool } from '../Settings/SettingsTool'
import { Dashboard } from '../Dashboard/Dashboard'
import { CrawlerTool } from '../Crawler/CrawlerTool'
import { MacroTool } from '../Macro/MacroTool'
import { TrackerTool } from '../Tracker/TrackerTool'
import { ReportTool } from '../Report/ReportTool'
import { AiTool } from '../AI/AiTool'
import { BountyTool } from '../Bounty/BountyTool'
import { BrowserTool } from '../Browser/BrowserTool'
import { AlertsPanel } from '../Dashboard/AlertsPanel'
import { DataFlowPanel } from '../Dashboard/DataFlowPanel'

const toolNames: Record<ToolId, string> = {
  project: 'Project',
  dashboard: 'Dashboard',
  alerts: 'Alerts',
  proxy: 'Proxy',
  target: 'Target',
  crawler: 'Crawler',
  repeater: 'Repeater',
  intruder: 'Intruder',
  macros: 'Macros',
  scanner: 'Scanner',
  collaborator: 'Collaborator',
  tracker: 'Tracker',
  sequencer: 'Sequencer',
  decoder: 'Decoder',
  comparer: 'Comparer',
  dom: 'DOM Editor',
  extensions: 'Extensions',
  logger: 'Logger',
  report: 'Report',
  ai: 'AI',
  bounty: 'Bounty Hunt',
  browser: 'Browser',
  dataflow: 'Data Flow',
  settings: 'Settings',
}

export function AppShell() {
  const [activeTool, setActiveTool] = useState<ToolId>('dashboard')
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false)
  const inspectorOpen = useInspectorStore((s) => s.panelOpen)
  const pendingNavigation = useNavigationStore((s) => s.pendingNavigation)
  const clearNavigation = useNavigationStore((s) => s.clearNavigation)

  const handleSetActiveTool = useCallback((tool: ToolId) => {
    setActiveTool(tool)
  }, [])

  // Consume imperative navigation requests from status bar / context menus
  useEffect(() => {
    if (pendingNavigation) {
      setActiveTool(pendingNavigation as ToolId)
      clearNavigation()
    }
  }, [pendingNavigation, clearNavigation])

  // Global keyboard shortcuts
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      // Ctrl+K / Cmd+K → Command Palette
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault()
        setCommandPaletteOpen((prev) => !prev)
        return
      }
      // Ctrl+Shift shortcuts for tool switching
      if (e.ctrlKey && e.shiftKey) {
        switch (e.key) {
          case 'R':
            e.preventDefault()
            setActiveTool('repeater')
            break
          case 'P':
            e.preventDefault()
            setActiveTool('proxy')
            break
          case 'I':
            e.preventDefault()
            setActiveTool('intruder')
            break
          case 'S':
            e.preventDefault()
            setActiveTool('scanner')
            break
        }
      }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [])

  const renderTool = () => {
    let component: React.ReactNode
    switch (activeTool) {
      case 'dashboard': component = <Dashboard onNavigate={(t: string) => handleSetActiveTool(t as ToolId)} />; break
      case 'alerts': component = <AlertsPanel />; break
      case 'proxy': component = <ProxyTool />; break
      case 'target': component = <SiteMap />; break
      case 'crawler': component = <CrawlerTool />; break
      case 'repeater': component = <RepeaterTool />; break
      case 'intruder': component = <IntruderTool />; break
      case 'macros': component = <MacroTool />; break
      case 'scanner': component = <ScannerTool />; break
      case 'collaborator': component = <CollaboratorTool />; break
      case 'tracker': component = <TrackerTool />; break
      case 'sequencer': component = <SequencerTool />; break
      case 'decoder': component = <DecoderTool />; break
      case 'comparer': component = <ComparerTool />; break
      case 'dom': component = <DomEditorTool />; break
      case 'extensions': component = <ExtensionsTool />; break
      case 'logger': component = <LoggerTool />; break
      case 'project': component = <ProjectTool />; break
      case 'report': component = <ReportTool />; break
      case 'ai': component = <AiTool />; break
      case 'bounty': component = <BountyTool />; break
      case 'dataflow': component = <DataFlowPanel />; break
      case 'browser': component = <BrowserTool />; break
      case 'settings': component = <SettingsTool />; break
      default: component = <Dashboard onNavigate={(t: string) => handleSetActiveTool(t as ToolId)} />; break
    }
    return (
      <TabErrorBoundary key={activeTool} tabName={toolNames[activeTool] || activeTool}>
        {component}
      </TabErrorBoundary>
    )
  }

  return (
    <div className="flex flex-col h-screen bg-burp-bg overflow-hidden">
      <TitleBar />
      <div className="flex flex-1 min-h-0">
        <ToolSidebar activeTool={activeTool} onSelect={handleSetActiveTool} />
        <main className="flex-1 min-w-0 overflow-hidden">
          {renderTool()}
        </main>
        {inspectorOpen && <InspectorPanel />}
      </div>
      <StatusBar />
      <ToastContainer />
      {commandPaletteOpen && (
        <CommandPalette
          onClose={() => setCommandPaletteOpen(false)}
          onNavigate={handleSetActiveTool}
        />
      )}
    </div>
  )
}
