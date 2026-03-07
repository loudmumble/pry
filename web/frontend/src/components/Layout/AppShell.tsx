import { useState } from 'react'
import { TitleBar } from './TitleBar'
import { ToolSidebar, ToolId } from './ToolSidebar'
import { StatusBar } from './StatusBar'
import { ProxyTool } from '../Proxy/ProxyTool'
import { SiteMap } from '../Target/SiteMap'
import { RepeaterTool } from '../Repeater/RepeaterTool'
import { IntruderTool } from '../Intruder/IntruderTool'
import { ScannerTool } from '../Scanner/ScannerTool'
import { DecoderTool } from '../Decoder/DecoderTool'
import { ComparerTool } from '../Comparer/ComparerTool'
import { ExtensionsTool } from '../Extensions/ExtensionsTool'
import { SettingsTool } from '../Settings/SettingsTool'
import { Dashboard } from '../Dashboard/Dashboard'

export function AppShell() {
  const [activeTool, setActiveTool] = useState<ToolId>('dashboard')

  const renderTool = () => {
    switch (activeTool) {
      case 'dashboard': return <Dashboard />
      case 'proxy': return <ProxyTool />
      case 'target': return <SiteMap />
      case 'repeater': return <RepeaterTool />
      case 'intruder': return <IntruderTool />
      case 'scanner': return <ScannerTool />
      case 'decoder': return <DecoderTool />
      case 'comparer': return <ComparerTool />
      case 'extensions': return <ExtensionsTool />
      case 'settings': return <SettingsTool />
      default: return <Dashboard />
    }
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
    </div>
  )
}
