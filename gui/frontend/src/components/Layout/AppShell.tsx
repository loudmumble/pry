import { useState } from 'react'
import { TitleBar } from './TitleBar'
import { ToolSidebar, ToolId } from './ToolSidebar'
import { StatusBar } from './StatusBar'
import { TabErrorBoundary } from '../Common/TabErrorBoundary'
import { ToastContainer } from '../Common/ToastContainer'
import { ProxyTool } from '../Proxy/ProxyTool'
import { SiteMap } from '../Target/SiteMap'
import { RepeaterTool } from '../Repeater/RepeaterTool'
import { IntruderTool } from '../Intruder/IntruderTool'
import { ScannerTool } from '../Scanner/ScannerTool'
import { CollaboratorTool } from '../Collaborator/CollaboratorTool'
import { SequencerTool } from '../Sequencer/SequencerTool'
import { DecoderTool } from '../Decoder/DecoderTool'
import { ComparerTool } from '../Comparer/ComparerTool'
import { ExtensionsTool } from '../Extensions/ExtensionsTool'
import { LoggerTool } from '../Logger/LoggerTool'
import { ProjectTool } from '../Project/ProjectTool'
import { SettingsTool } from '../Settings/SettingsTool'
import { Dashboard } from '../Dashboard/Dashboard'
import { CrawlerTool } from '../Crawler/CrawlerTool'
import { MacroTool } from '../Macro/MacroTool'
import { TrackerTool } from '../Tracker/TrackerTool'
import { ReportTool } from '../Report/ReportTool'

const toolNames: Record<ToolId, string> = {
  project: 'Project',
  dashboard: 'Dashboard',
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
  extensions: 'Extensions',
  logger: 'Logger',
  report: 'Report',
  settings: 'Settings',
}

export function AppShell() {
  const [activeTool, setActiveTool] = useState<ToolId>('dashboard')

  const renderTool = () => {
    let component: React.ReactNode
    switch (activeTool) {
      case 'dashboard': component = <Dashboard />; break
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
      case 'extensions': component = <ExtensionsTool />; break
      case 'logger': component = <LoggerTool />; break
      case 'project': component = <ProjectTool />; break
      case 'report': component = <ReportTool />; break
      case 'settings': component = <SettingsTool />; break
      default: component = <Dashboard />; break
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
        <ToolSidebar activeTool={activeTool} onSelect={setActiveTool} />
        <main className="flex-1 min-w-0 overflow-hidden">
          {renderTool()}
        </main>
      </div>
      <StatusBar />
      <ToastContainer />
    </div>
  )
}
