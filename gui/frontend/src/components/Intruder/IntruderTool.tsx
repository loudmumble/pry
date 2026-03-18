import { useState } from 'react'
import clsx from 'clsx'
import { Plus, Trash2 } from 'lucide-react'
import { useIntruderStore } from '../../store/intruderStore'
import { Positions } from './Positions'
import { Payloads } from './Payloads'
import { Results } from './Results'
import { MonacoEditor } from '../Common/MonacoEditor'

function RequestGroupOptions() {
  const { requestGroup, setRequestGroup, concurrency, setConcurrency } = useIntruderStore()
  const [activeGroupIdx, setActiveGroupIdx] = useState(0)
  const [throttleMs, setThrottleMs] = useState(0)
  const [followRedirects, setFollowRedirects] = useState(true)
  const [maxRedirects, setMaxRedirects] = useState(5)

  const addRequest = () => {
    const updated = [...requestGroup, 'GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: PROTEUS/1.0\r\n\r\n']
    setRequestGroup(updated)
    setActiveGroupIdx(updated.length - 1)
  }

  const removeRequest = (idx: number) => {
    const updated = requestGroup.filter((_, i) => i !== idx)
    setRequestGroup(updated)
    if (activeGroupIdx >= updated.length) {
      setActiveGroupIdx(Math.max(0, updated.length - 1))
    }
  }

  const updateRequest = (idx: number, value: string) => {
    const updated = [...requestGroup]
    updated[idx] = value
    setRequestGroup(updated)
  }

  return (
    <div className="flex flex-col h-full p-4 gap-4 overflow-y-auto">
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Attack Engine</h3>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Concurrent Threads</label>
            <div className="flex items-center gap-2">
              <input
                type="range"
                min={1}
                max={50}
                value={concurrency}
                onChange={(e) => setConcurrency(Number(e.target.value))}
                className="flex-1 accent-burp-accent"
              />
              <span className="text-xs font-mono text-burp-text-bright w-8 text-right">{concurrency}</span>
            </div>
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Throttle (ms between requests)</label>
            <input
              type="number"
              min={0}
              max={10000}
              value={throttleMs}
              onChange={(e) => setThrottleMs(Number(e.target.value))}
              className="burp-input w-full text-xs"
            />
          </div>
        </div>
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Request Handling</h3>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={followRedirects}
              onChange={(e) => setFollowRedirects(e.target.checked)}
              className="accent-burp-accent"
            />
            Follow redirects
          </label>
          {followRedirects && (
            <div className="ml-6">
              <label className="block text-xs text-burp-text-muted mb-1">Max redirects</label>
              <input
                type="number"
                min={1}
                max={20}
                value={maxRedirects}
                onChange={(e) => setMaxRedirects(Number(e.target.value))}
                className="burp-input w-24 text-xs"
              />
            </div>
          )}
        </div>
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-1">Request Group</h3>
        <p className="text-xs text-burp-text-muted mb-3">
          Add additional request templates to send alongside the main template for each payload combination.
        </p>
      </section>

      <div className="flex items-center gap-2">
        <button onClick={addRequest} className="burp-btn text-xs py-1 flex items-center gap-1">
          <Plus size={12} /> Add Request
        </button>
        <span className="text-xs text-burp-text-muted">
          {requestGroup.length} grouped request{requestGroup.length !== 1 ? 's' : ''}
        </span>
      </div>

      {requestGroup.length > 0 && (
        <div className="flex-1 min-h-0 flex flex-col gap-2">
          <div className="flex items-center gap-1 border-b border-burp-border pb-1">
            {requestGroup.map((_, idx) => (
              <div key={idx} className="flex items-center gap-0.5">
                <button
                  onClick={() => setActiveGroupIdx(idx)}
                  className={clsx(
                    'text-xs px-2 py-0.5 rounded',
                    activeGroupIdx === idx
                      ? 'bg-burp-accent text-white'
                      : 'text-burp-text-muted hover:text-burp-text hover:bg-burp-selected'
                  )}
                >
                  Request {idx + 1}
                </button>
                <button
                  onClick={() => removeRequest(idx)}
                  className="text-burp-text-muted hover:text-burp-method-delete p-0.5"
                  title="Remove"
                >
                  <Trash2 size={10} />
                </button>
              </div>
            ))}
          </div>
          <div className="flex-1 min-h-0">
            {requestGroup[activeGroupIdx] !== undefined && (
              <MonacoEditor
                value={requestGroup[activeGroupIdx]}
                onChange={(v) => updateRequest(activeGroupIdx, v)}
                height="100%"
              />
            )}
          </div>
        </div>
      )}

      {requestGroup.length === 0 && (
        <div className="flex-1 flex items-center justify-center text-burp-text-muted text-sm">
          No grouped requests. Add one to send multiple requests per payload combination.
        </div>
      )}
    </div>
  )
}

export function IntruderTool() {
  const { activeTab, setActiveTab } = useIntruderStore()

  const tabs = [
    { id: 'positions' as const, label: 'Positions' },
    { id: 'payloads' as const, label: 'Payloads' },
    { id: 'options' as const, label: 'Options' },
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
        {activeTab === 'options' && <RequestGroupOptions />}
        {activeTab === 'results' && <Results />}
      </div>
    </div>
  )
}
