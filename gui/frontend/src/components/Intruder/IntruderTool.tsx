import clsx from 'clsx'
import { useIntruderStore } from '../../store/intruderStore'
import { Positions } from './Positions'
import { Payloads } from './Payloads'
import { Results } from './Results'

export function IntruderTool() {
  const { activeTab, setActiveTab } = useIntruderStore()

  const tabs = [
    { id: 'positions' as const, label: 'Positions' },
    { id: 'payloads' as const, label: 'Payloads' },
    { id: 'results' as const, label: 'Results' },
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
        {activeTab === 'positions' && <Positions />}
        {activeTab === 'payloads' && <Payloads />}
        {activeTab === 'results' && <Results />}
      </div>
    </div>
  )
}
