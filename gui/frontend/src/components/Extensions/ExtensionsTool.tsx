import clsx from 'clsx'
import { useExtensionStore } from '../../store/extensionStore'
import { Installed } from './Installed'
import { Marketplace } from './Marketplace'
import { BChecks } from './BChecks'
import { Bambdas } from './Bambdas'

export function ExtensionsTool() {
  const { activeTab, setActiveTab } = useExtensionStore()

  const tabs = [
    { id: 'installed' as const, label: 'Installed' },
    { id: 'marketplace' as const, label: 'Marketplace' },
    { id: 'bchecks' as const, label: 'BChecks' },
    { id: 'bambdas' as const, label: 'Bambdas' },
  ]

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            className={clsx('tool-tab', activeTab === tab.id && 'active')}
          >
            {tab.label}
          </button>
        ))}
      </div>
      <div className="flex-1 min-h-0">
        {activeTab === 'installed' && <Installed />}
        {activeTab === 'marketplace' && <Marketplace />}
        {activeTab === 'bchecks' && <BChecks />}
        {activeTab === 'bambdas' && <Bambdas />}
      </div>
    </div>
  )
}
