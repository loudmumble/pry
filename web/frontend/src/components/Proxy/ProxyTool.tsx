import { useState } from 'react'
import clsx from 'clsx'
import { Intercept } from './Intercept'
import { HttpHistory } from './HttpHistory'
import { WebSocketHistory } from './WebSocketHistory'
import { ProxyOptions } from './ProxyOptions'

type SubTab = 'intercept' | 'history' | 'websocket' | 'options'

export function ProxyTool() {
  const [activeTab, setActiveTab] = useState<SubTab>('intercept')

  const tabs: { id: SubTab; label: string }[] = [
    { id: 'intercept', label: 'Intercept' },
    { id: 'history', label: 'HTTP History' },
    { id: 'websocket', label: 'WebSockets History' },
    { id: 'options', label: 'Options' },
  ]

  return (
    <div className="flex flex-col h-full bg-burp-bg">
      {/* Sub-tab bar */}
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

      {/* Content */}
      <div className="flex-1 min-h-0">
        {activeTab === 'intercept' && <Intercept />}
        {activeTab === 'history' && <HttpHistory />}
        {activeTab === 'websocket' && <WebSocketHistory />}
        {activeTab === 'options' && <ProxyOptions />}
      </div>
    </div>
  )
}
