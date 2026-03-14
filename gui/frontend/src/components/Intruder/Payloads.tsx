import clsx from 'clsx'
import { useIntruderStore } from '../../store/intruderStore'

export function Payloads() {
  const {
    payloadSets,
    activePayloadSetIndex,
    setActivePayloadSetIndex,
    updatePayloadSet,
    attackType,
    grepMatch,
    setGrepMatch,
  } = useIntruderStore()

  const isMultiSet = attackType === 'pitchfork' || attackType === 'cluster_bomb'
  const activeSet = payloadSets[activePayloadSetIndex] || payloadSets[0]
  const activeIdx = Math.min(activePayloadSetIndex, payloadSets.length - 1)

  if (!activeSet) return null

  const payloadCount =
    activeSet.type === 'list'
      ? activeSet.payloads.split('\n').filter(Boolean).length
      : Math.max(0, Math.ceil((activeSet.numberTo - activeSet.numberFrom) / activeSet.numberStep + 1))

  const updateActive = (updates: Partial<typeof activeSet>) => {
    updatePayloadSet(activeIdx, updates)
  }

  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      {isMultiSet && payloadSets.length > 1 && (
        <section>
          <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Set</h3>
          <div className="flex gap-1 flex-wrap">
            {payloadSets.map((_, i) => (
              <button
                key={i}
                onClick={() => setActivePayloadSetIndex(i)}
                className={clsx(
                  'px-3 py-1.5 text-xs rounded border transition-all',
                  activeIdx === i
                    ? 'border-burp-accent bg-burp-selected text-burp-text-bright font-semibold'
                    : 'border-burp-border bg-burp-bg text-burp-text-muted hover:border-burp-accent/50'
                )}
              >
                Set {i + 1}
              </button>
            ))}
          </div>
          <p className="text-xs text-burp-text-muted mt-2">
            {attackType === 'pitchfork'
              ? 'Pitchfork: each set is iterated in parallel (lockstep) with its position.'
              : 'Cluster Bomb: all combinations across all sets are tested.'}
          </p>
        </section>
      )}

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Type</h3>
        <div className="flex gap-3">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="radio"
              name={`payloadType-${activeIdx}`}
              value="list"
              checked={activeSet.type === 'list'}
              onChange={() => updateActive({ type: 'list' })}
              className="accent-burp-accent"
            />
            Simple List
          </label>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="radio"
              name={`payloadType-${activeIdx}`}
              value="numbers"
              checked={activeSet.type === 'numbers'}
              onChange={() => updateActive({ type: 'numbers' })}
              className="accent-burp-accent"
            />
            Numbers
          </label>
        </div>
      </section>

      <section>
        {activeSet.type === 'list' ? (
          <div>
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-sm font-semibold text-burp-text-bright">Payload List</h3>
              <span className="text-xs text-burp-text-muted">{payloadCount} payloads</span>
            </div>
            <textarea
              value={activeSet.payloads}
              onChange={(e) => updateActive({ payloads: e.target.value })}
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
                      reader.onload = (ev) => updateActive({ payloads: (ev.target?.result as string) || '' })
                      reader.readAsText(file)
                    }
                  }
                  input.click()
                }}
                className="burp-btn text-xs py-1"
              >
                Load from file
              </button>
              <button onClick={() => updateActive({ payloads: '' })} className="burp-btn text-xs py-1">Clear</button>
              <button
                onClick={() => {
                  const common = 'admin\nroot\ntest\npassword\n123456\nguest\nuser\nadministrator\npassword123\nqwerty\nabc123\nletmein\nmonkey\ndragon\niloveyou'
                  updateActive({ payloads: common })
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
                  value={activeSet.numberFrom}
                  onChange={(e) => updateActive({ numberFrom: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">To</label>
                <input
                  type="number"
                  value={activeSet.numberTo}
                  onChange={(e) => updateActive({ numberTo: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Step</label>
                <input
                  type="number"
                  value={activeSet.numberStep}
                  onChange={(e) => updateActive({ numberStep: Number(e.target.value) })}
                  className="burp-input w-full text-xs"
                />
              </div>
            </div>
            <div className="mt-2 text-xs text-burp-text-muted">
              Total: {payloadCount} payloads
            </div>
          </div>
        )}
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Payload Processing</h3>
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={activeSet.urlEncode}
              onChange={(e) => updateActive({ urlEncode: e.target.checked })}
              className="accent-burp-accent"
            />
            URL encode all characters
          </label>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={activeSet.base64Encode}
              onChange={(e) => updateActive({ base64Encode: e.target.checked })}
              className="accent-burp-accent"
            />
            Base64 encode payload
          </label>
        </div>
      </section>

      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Grep &mdash; Match</h3>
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
