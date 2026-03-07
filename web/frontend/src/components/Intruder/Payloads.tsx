import { useState } from 'react'
import { useIntruderStore } from '../../store/intruderStore'

export function Payloads() {
  const { payloads, setPayloads } = useIntruderStore()
  const [payloadType, setPayloadType] = useState<'list' | 'numbers'>('list')
  const [numFrom, setNumFrom] = useState('1')
  const [numTo, setNumTo] = useState('100')
  const [numStep, setNumStep] = useState('1')
  const [urlEncode, setUrlEncode] = useState(false)
  const [base64Encode, setBase64Encode] = useState(false)
  const [grepMatch, setGrepMatch] = useState('')

  const payloadCount = payloads.split('\n').filter(Boolean).length

  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      {/* Payload type */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Type</h3>
        <div className="flex gap-3">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="radio"
              name="payloadType"
              value="list"
              checked={payloadType === 'list'}
              onChange={() => setPayloadType('list')}
              className="accent-burp-accent"
            />
            Simple List
          </label>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="radio"
              name="payloadType"
              value="numbers"
              checked={payloadType === 'numbers'}
              onChange={() => setPayloadType('numbers')}
              className="accent-burp-accent"
            />
            Numbers
          </label>
        </div>
      </section>

      {/* Payload set */}
      <section>
        {payloadType === 'list' ? (
          <div>
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-sm font-semibold text-burp-text-bright">Payload List</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <textarea
              value={payloads}
              onChange={(e) => setPayloads(e.target.value)}
              className="burp-input w-full h-48 text-xs font-mono resize-none"
              placeholder="One payload per line..."
            />
            <div className="flex gap-2 mt-2">
              <button
                onClick={() => {
                  const input = document.createElement('input')
                  input.type = 'file'
                  input.onchange = (e) => {
                    const file = (e.target as HTMLInputElement).files?.[0]
                    if (file) {
                      const reader = new FileReader()
                      reader.onload = (ev) => setPayloads(ev.target?.result as string || '')
                      reader.readAsText(file)
                    }
                  }
                  input.click()
                }}
                className="burp-btn text-xs py-1"
              >
                Load from file
              </button>
              <button onClick={() => setPayloads('')} className="burp-btn text-xs py-1">Clear</button>
              <button
                onClick={() => {
                  const common = 'admin\nroot\ntest\npassword\n123456\nguest\nuser\nadministrator\npassword123\nqwerty\nabc123\nletmein\nmonkey\ndragon\niloveyou'
                  setPayloads(common)
                }}
                className="burp-btn text-xs py-1"
              >
                Common passwords
              </button>
            </div>
          </div>
        ) : (
          <div>
            <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Number Range</h3>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">From</label>
                <input
                  type="number"
                  value={numFrom}
                  onChange={(e) => setNumFrom(e.target.value)}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">To</label>
                <input
                  type="number"
                  value={numTo}
                  onChange={(e) => setNumTo(e.target.value)}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Step</label>
                <input
                  type="number"
                  value={numStep}
                  onChange={(e) => setNumStep(e.target.value)}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
            <div className="mt-2 text-xs text-burp-text-muted">
              Total: {Math.ceil((parseInt(numTo) - parseInt(numFrom)) / parseInt(numStep) + 1)} payloads
            </div>
          </div>
        )}
      </section>

      {/* Payload processing */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Processing</h3>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={urlEncode}
              onChange={(e) => setUrlEncode(e.target.checked)}
              className="accent-burp-accent"
            />
            URL encode all characters
          </label>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={base64Encode}
              onChange={(e) => setBase64Encode(e.target.checked)}
              className="accent-burp-accent"
            />
            Base64 encode payload
          </label>
        </div>
      </section>

      {/* Grep Match */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Grep — Match</h3>
        <div className="space-y-2">
          <label className="block text-xs text-burp-text-muted mb-1">Match strings in response (one per line)</label>
          <textarea
            value={grepMatch}
            onChange={(e) => setGrepMatch(e.target.value)}
            className="burp-input w-full h-20 text-xs font-mono resize-none"
            placeholder="error&#10;exception&#10;invalid"
          />
        </div>
      </section>
    </div>
  )
}
