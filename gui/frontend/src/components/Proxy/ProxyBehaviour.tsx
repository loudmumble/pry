import { useEffect, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { useToastStore } from '../../store/toastStore'
import {
  loadBackendSettings, patchBackendSettings,
  RequestFilterRule, ResponseFilterRule, ResponseModifications, NO_RESPONSE_MODIFICATIONS,
  STATIC_EXTENSIONS, requestRuleError,
} from '../../store/appSettings'

/**
 * Proxy behaviour controls shared by Proxy → Options and Settings. Each one
 * reads and writes the backend settings, so the same value shows in both
 * places and the running proxy picks the change up immediately.
 */

const toast = (msg: string, type: 'success' | 'error') => useToastStore.getState().addToast(msg, type)

// ─── HTTP/2 ──────────────────────────────────────────────────────────────────

/** Retention budget for stored proxy history. Saved to the backend settings. */
export function HistoryRetentionOption() {
  const [value, setValue] = useState('0')
  const [saved, setSaved] = useState('0')
  const [stored, setStored] = useState<number | null>(null)

  useEffect(() => {
    loadBackendSettings()
      .then((s) => {
        const n = String(Number(s.history_max_entries) > 0 ? Number(s.history_max_entries) : 0)
        setValue(n)
        setSaved(n)
      })
      .catch(() => {})
    const app = (window as unknown as { go?: { main?: { App?: { HistoryStats?: () => Promise<Record<string, number>> } } } }).go?.main?.App
    app?.HistoryStats?.().then((st) => setStored(st?.entries ?? null)).catch(() => {})
  }, [])

  const save = async () => {
    const n = Math.floor(Number(value))
    if (!Number.isFinite(n) || n < 0) {
      toast('Enter 0 (keep everything) or a positive number of requests', 'error')
      return
    }
    try {
      await patchBackendSettings({ history_max_entries: n })
      setSaved(String(n))
      setValue(String(n))
      toast(n > 0 ? `History limited to the newest ${n.toLocaleString()} requests` : 'History retention limit removed', 'success')
    } catch (e) {
      toast(`Failed to save history retention: ${e}`, 'error')
    }
  }

  return (
    <div className="text-xs text-burp-text mt-3">
      <div className="flex items-center gap-2">
        <label htmlFor="history-max-entries">Keep the newest</label>
        <input
          id="history-max-entries"
          type="number"
          min={0}
          step={1000}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') void save() }}
          className="burp-input text-xs w-28 font-mono"
        />
        <span>requests in stored history</span>
        <button onClick={() => void save()} disabled={value === saved} className="burp-btn text-xs py-0.5">Apply</button>
      </div>
      <p className="text-burp-text-muted mt-1">
        0 keeps everything. Older requests are deleted from disk when the limit is passed; highlighted and commented requests are always kept.
        {stored !== null && ` Currently stored: ${stored.toLocaleString()}.`}
      </p>
    </div>
  )
}

export function Http2Option() {
  const [enabled, setEnabled] = useState(true)
  const [loaded, setLoaded] = useState(false)

  useEffect(() => {
    loadBackendSettings()
      .then((s) => { setEnabled(s.disable_http2 !== true); setLoaded(true) })
      .catch(() => setLoaded(true))
  }, [])

  const change = async (next: boolean) => {
    setEnabled(next)
    try {
      await patchBackendSettings({ disable_http2: !next })
    } catch (e) {
      setEnabled(!next)
      toast(`Failed to save HTTP/2 setting: ${e}`, 'error')
    }
  }

  return (
    <label className="flex items-start gap-2 text-xs text-burp-text cursor-pointer">
      <input
        type="checkbox"
        checked={enabled}
        disabled={!loaded}
        onChange={(e) => void change(e.target.checked)}
        className="accent-burp-accent mt-0.5"
      />
      <span>
        Negotiate HTTP/2 (ALPN)
        <span className="text-burp-text-muted ml-1">
          &mdash; turn off to force browsers and servers down to HTTP/1.1. Applies to new connections.
        </span>
      </span>
    </label>
  )
}

// ─── Response modification ───────────────────────────────────────────────────

const RESPONSE_MODS: { key: keyof ResponseModifications; label: string; desc: string; needs?: keyof ResponseModifications }[] = [
  { key: 'unhide_hidden_fields', label: 'Unhide hidden form fields', desc: 'changes type="hidden" to type="text"' },
  { key: 'highlight_unhidden_fields', label: 'Highlight unhidden fields', desc: 'outlines the revealed fields', needs: 'unhide_hidden_fields' },
  { key: 'enable_disabled_fields', label: 'Enable disabled form fields', desc: 'removes the disabled attribute' },
  { key: 'remove_maxlength', label: 'Remove input field length limits', desc: 'removes maxlength attributes' },
  { key: 'remove_form_validation', label: 'Remove JavaScript form validation', desc: 'strips onsubmit handlers' },
  { key: 'remove_all_javascript', label: 'Remove all JavaScript', desc: 'strips every <script> element' },
  { key: 'remove_object_tags', label: 'Remove <object> tags', desc: 'removes object, embed and applet elements' },
  { key: 'convert_https_to_http', label: 'Convert HTTPS links to HTTP', desc: 'rewrites https:// to http:// in the page' },
  { key: 'remove_secure_cookie_flag', label: 'Remove Secure flag from cookies', desc: 'strips Secure from Set-Cookie headers' },
]

export function ResponseModificationOptions() {
  const [mods, setMods] = useState<ResponseModifications>(NO_RESPONSE_MODIFICATIONS)
  const [loaded, setLoaded] = useState(false)

  useEffect(() => {
    loadBackendSettings()
      .then((s) => {
        setMods({ ...NO_RESPONSE_MODIFICATIONS, ...((s.response_modifications as Partial<ResponseModifications>) || {}) })
        setLoaded(true)
      })
      .catch(() => setLoaded(true))
  }, [])

  const change = async (key: keyof ResponseModifications, value: boolean) => {
    const previous = mods
    const next = { ...mods, [key]: value }
    setMods(next)
    try {
      await patchBackendSettings({ response_modifications: next })
    } catch (e) {
      setMods(previous)
      toast(`Failed to save response modification: ${e}`, 'error')
    }
  }

  return (
    <div className="border border-burp-border rounded p-3 space-y-2">
      {RESPONSE_MODS.map(({ key, label, desc, needs }) => {
        const unavailable = !!needs && !mods[needs]
        return (
          <label key={key} className={`flex items-start gap-2 text-xs text-burp-text ${unavailable ? 'opacity-50' : 'cursor-pointer'}`}>
            <input
              type="checkbox"
              checked={mods[key]}
              disabled={!loaded || unavailable}
              onChange={(e) => void change(key, e.target.checked)}
              className="accent-burp-accent mt-0.5"
            />
            <span>
              {label}
              <span className="text-burp-text-muted ml-1">&mdash; {desc}</span>
            </span>
          </label>
        )
      })}
    </div>
  )
}

// ─── Intercept filter rules ──────────────────────────────────────────────────

const METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD']

/** Which requests and responses the Intercept tab holds. */
export function InterceptFilterRules() {
  const [requestRules, setRequestRules] = useState<RequestFilterRule[]>([])
  const [responseRules, setResponseRules] = useState<ResponseFilterRule[]>([])
  const [dirty, setDirty] = useState(false)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    loadBackendSettings()
      .then((s) => {
        setRequestRules((s.request_filter_rules as RequestFilterRule[]) || [])
        setResponseRules((s.response_filter_rules as ResponseFilterRule[]) || [])
      })
      .catch((e) => toast(`Failed to load intercept rules: ${e}`, 'error'))
  }, [])

  const editRequest = (rules: RequestFilterRule[]) => { setRequestRules(rules); setDirty(true) }
  const editResponse = (rules: ResponseFilterRule[]) => { setResponseRules(rules); setDirty(true) }

  const save = async () => {
    const badRange = responseRules.find((r) => r.statusFrom > 0 && r.statusTo > 0 && r.statusFrom > r.statusTo)
    if (badRange) {
      toast(`Status range ${badRange.statusFrom}–${badRange.statusTo} is reversed`, 'error')
      return
    }
    const badRule = requestRules.map(requestRuleError).find(Boolean)
    if (badRule) {
      toast(badRule, 'error')
      return
    }
    setSaving(true)
    try {
      await patchBackendSettings({
        request_filter_rules: requestRules.map((r) => ({
          ...r,
          host: r.host.trim(),
          path: r.path.trim(),
          contentType: r.contentType.trim(),
          regex: !!r.regex,
          skip: !!r.skip,
          extensions: (r.extensions || '').split(',').map((x) => x.trim().replace(/^\./, '').toLowerCase()).filter(Boolean).join(','),
        })),
        response_filter_rules: responseRules.map((r) => ({ ...r, contentType: r.contentType.trim() })),
      })
      setDirty(false)
      toast('Intercept rules saved and applied', 'success')
    } catch (e) {
      toast(`Failed to save intercept rules: ${e}`, 'error')
    } finally {
      setSaving(false)
    }
  }

  const removeBtn = 'text-burp-text-muted hover:text-burp-method-delete p-1 transition-colors'

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between mb-1">
          <span className="text-xs font-semibold text-burp-text">Requests</span>
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => editRequest([...requestRules, { enabled: true, method: '', host: '', path: '', contentType: '', regex: false, extensions: STATIC_EXTENSIONS, skip: true }])}
              className="burp-btn text-xs py-0.5"
              title="Add a rule that never holds images, scripts, stylesheets, fonts and media"
            >
              Skip static files
            </button>
            <button
              onClick={() => editRequest([...requestRules, { enabled: true, method: '', host: '', path: '', contentType: '', regex: false, extensions: '', skip: false }])}
              className="burp-btn text-xs py-0.5 flex items-center gap-1"
            >
              <Plus size={12} /> Add rule
            </button>
          </div>
        </div>
        <p className="text-xs text-burp-text-muted mb-2">
          Every filled-in field of a rule must match (AND). A request is held when any "Hold" rule matches (OR), unless a "Never hold" rule also matches — those always win. With no enabled "Hold" rules, every in-scope request that is not excluded is held. Host and path match as substrings, or as case-insensitive regular expressions when "Regex" is ticked.
        </p>
        <div className="space-y-1.5">
          {requestRules.map((rule, i) => (
            <div
              key={i}
              className={`flex items-center gap-2 bg-burp-bg border rounded p-1.5 ${requestRuleError(rule) ? 'border-burp-method-delete' : 'border-burp-border'}`}
              title={requestRuleError(rule) || undefined}
            >
              <input
                type="checkbox"
                checked={rule.enabled}
                onChange={(e) => editRequest(requestRules.map((r, idx) => (idx === i ? { ...r, enabled: e.target.checked } : r)))}
                className="accent-burp-accent"
                aria-label={`Request rule ${i + 1} enabled`}
              />
              <select
                value={rule.skip ? 'skip' : 'hold'}
                onChange={(e) => editRequest(requestRules.map((r, idx) => (idx === i ? { ...r, skip: e.target.value === 'skip' } : r)))}
                className="burp-input text-xs w-24"
                aria-label="Action"
              >
                <option value="hold">Hold</option>
                <option value="skip">Never hold</option>
              </select>
              <select
                value={rule.method}
                onChange={(e) => editRequest(requestRules.map((r, idx) => (idx === i ? { ...r, method: e.target.value } : r)))}
                className="burp-input text-xs w-28"
                aria-label="Method"
              >
                <option value="">Any method</option>
                {METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
              </select>
              {(['host', 'path', 'contentType'] as const).map((field) => (
                <input
                  key={field}
                  value={rule[field]}
                  onChange={(e) => editRequest(requestRules.map((r, idx) => (idx === i ? { ...r, [field]: e.target.value } : r)))}
                  placeholder={
                    field === 'host' ? (rule.regex ? 'Host regex' : 'Host contains')
                      : field === 'path' ? (rule.regex ? 'Path regex' : 'Path contains')
                        : 'Content-Type contains'
                  }
                  className="burp-input text-xs flex-1 min-w-0 font-mono"
                  spellCheck={false}
                />
              ))}
              <input
                value={rule.extensions || ''}
                onChange={(e) => editRequest(requestRules.map((r, idx) => (idx === i ? { ...r, extensions: e.target.value } : r)))}
                placeholder="Extensions (js,css)"
                className="burp-input text-xs w-36 font-mono"
                spellCheck={false}
                aria-label="File extensions"
              />
              <label className="flex items-center gap-1 text-xs text-burp-text-muted whitespace-nowrap" title="Treat host and path as regular expressions">
                <input
                  type="checkbox"
                  checked={!!rule.regex}
                  onChange={(e) => editRequest(requestRules.map((r, idx) => (idx === i ? { ...r, regex: e.target.checked } : r)))}
                  className="accent-burp-accent"
                />
                Regex
              </label>
              <button onClick={() => editRequest(requestRules.filter((_, idx) => idx !== i))} className={removeBtn} title="Remove rule">
                <Trash2 size={12} />
              </button>
            </div>
          ))}
          {requestRules.length === 0 && <div className="text-xs text-burp-text-muted py-1">No request rules — all in-scope requests are held.</div>}
        </div>
      </div>

      <div>
        <div className="flex items-center justify-between mb-1">
          <span className="text-xs font-semibold text-burp-text">Responses</span>
          <button
            onClick={() => editResponse([...responseRules, { enabled: true, statusFrom: 100, statusTo: 599, contentType: '' }])}
            className="burp-btn text-xs py-0.5 flex items-center gap-1"
          >
            <Plus size={12} /> Add rule
          </button>
        </div>
        <p className="text-xs text-burp-text-muted mb-2">
          A response is held when its status is in the range and its content type contains the text. With no enabled rules, every response is held while response interception is on.
        </p>
        <div className="space-y-1.5">
          {responseRules.map((rule, i) => (
            <div key={i} className="flex items-center gap-2 bg-burp-bg border border-burp-border rounded p-1.5">
              <input
                type="checkbox"
                checked={rule.enabled}
                onChange={(e) => editResponse(responseRules.map((r, idx) => (idx === i ? { ...r, enabled: e.target.checked } : r)))}
                className="accent-burp-accent"
                aria-label={`Response rule ${i + 1} enabled`}
              />
              <span className="text-xs text-burp-text-muted">Status</span>
              <input
                type="number" min={100} max={599}
                value={rule.statusFrom}
                onChange={(e) => editResponse(responseRules.map((r, idx) => (idx === i ? { ...r, statusFrom: Number(e.target.value) || 0 } : r)))}
                className="burp-input text-xs w-20"
                aria-label="Status from"
              />
              <span className="text-xs text-burp-text-muted">to</span>
              <input
                type="number" min={100} max={599}
                value={rule.statusTo}
                onChange={(e) => editResponse(responseRules.map((r, idx) => (idx === i ? { ...r, statusTo: Number(e.target.value) || 0 } : r)))}
                className="burp-input text-xs w-20"
                aria-label="Status to"
              />
              <input
                value={rule.contentType}
                onChange={(e) => editResponse(responseRules.map((r, idx) => (idx === i ? { ...r, contentType: e.target.value } : r)))}
                placeholder="Content-Type contains"
                className="burp-input text-xs flex-1 min-w-0 font-mono"
                spellCheck={false}
              />
              <button onClick={() => editResponse(responseRules.filter((_, idx) => idx !== i))} className={removeBtn} title="Remove rule">
                <Trash2 size={12} />
              </button>
            </div>
          ))}
          {responseRules.length === 0 && <div className="text-xs text-burp-text-muted py-1">No response rules.</div>}
        </div>
      </div>

      <button onClick={() => void save()} disabled={!dirty || saving} className="burp-btn text-xs py-1 disabled:opacity-50">
        {saving ? 'Saving...' : dirty ? 'Save intercept rules' : 'Intercept rules saved'}
      </button>
    </div>
  )
}
