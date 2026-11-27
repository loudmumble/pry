import { useState } from 'react'
import clsx from 'clsx'
import { Intercept } from './Intercept'
import { HttpHistory } from './HttpHistory'
import { WebSocketHistory } from './WebSocketHistory'
import { WebSocketRepeater, type WSRepeaterSeed } from './WebSocketRepeater'
import { bytesToHex } from '../../utils/wsFrames'
import { ProxyOptions } from './ProxyOptions'

type SubTab = 'intercept' | 'history' | 'websocket' | 'wsrepeater' | 'options'

export function ProxyTool() {
  const [activeTab, setActiveTab] = useState<SubTab>('history')
  const [wsSeed, setWsSeed] = useState<WSRepeaterSeed | null>(null)

  const tabs: { id: SubTab; label: string }[] = [
    { id: 'history', label: 'HTTP History' },
    { id: 'intercept', label: 'Intercept' },
    { id: 'websocket', label: 'WebSockets History' },
    { id: 'wsrepeater', label: 'WebSocket Repeater' },
    { id: 'options', label: 'Options' },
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
        {activeTab === 'intercept' && <Intercept />}
        {activeTab === 'history' && <HttpHistory />}
        {activeTab === 'websocket' && (
          <WebSocketHistory
            onSendToRepeater={(frame) => {
              setWsSeed({
                url: frame.url,
                payload: frame.text ?? bytesToHex(frame.payload),
                mode: frame.text === null ? 'hex' : 'text',
                nonce: Date.now(),
              })
              setActiveTab('wsrepeater')
            }}
          />
        )}
        {/* Kept mounted so open connections and the draft survive tab switches. */}
        <div className={activeTab === 'wsrepeater' ? 'h-full' : 'hidden'}>
          <WebSocketRepeater seed={wsSeed} />
        </div>
        {activeTab === 'options' && <ProxyOptions />}
      </div>
    </div>
  )
}
