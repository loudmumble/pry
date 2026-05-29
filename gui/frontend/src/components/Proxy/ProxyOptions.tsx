import { useState, useEffect } from 'react'
import { Plus, Trash2, Eye, Download } from 'lucide-react'
import { useToastStore } from '../../store/toastStore'
import { useProxyStore, useProxyOptionsStore } from '../../store/proxyStore'
import type { InterceptRule } from '../../store/proxyStore'
import {
  GetMatchReplaceRules,
  AddMatchReplaceRule,
  DeleteMatchReplaceRule,
  ToggleMatchReplaceRule,
  GetScopePatterns,
  SetScopePatterns,
  SetScopeEnforced,
  GetScopeEnforced,
  GetScopeExcludePatterns,
  SetScopeExcludePatterns,
  TestScope,
  GetCACertPEM,
  GetCAFingerprint,
  ExportCACert,
} from '../../../wailsjs/go/main/App'
import { proxy } from '../../../wailsjs/go/models'
import { Modal } from '../Common/Modal'
import clsx from 'clsx'

const MATCH_TYPES: InterceptRule['matchType'][] = ['url', 'method', 'host', 'path', 'mime', 'extension', 'status']
const CONDITIONS: InterceptRule['condition'][] = ['matches', 'not_matches']

const RESPONSE_MOD_LABELS: Record<string, string> = {
  unhideHiddenFields: 'Unhide hidden form fields',
  highlightUnhiddenFields: 'Prominently highlight unhidden fields',
  enableDisabledFields: 'Enable disabled form fields',
  removeMaxlength: 'Remove input field length limits',
  removeFormValidation: 'Remove JavaScript form validation',
  removeAllJavascript: 'Remove all JavaScript',
  removeObjectTags: 'Remove <object> tags',
  convertHttpsToHttp: 'Convert HTTPS links to HTTP',
  removeSecureCookieFlag: 'Remove Secure flag from cookies',
}

const RESPONSE_MOD_DESCS: Record<string, string> = {
  unhideHiddenFields: 'Changes type="hidden" to type="text"',
  highlightUnhiddenFields: 'Adds yellow background',
  enableDisabledFields: 'Removes disabled attribute',
  removeMaxlength: 'Removes maxlength attributes',
  removeFormValidation: 'Strips onsubmit handlers',
  removeAllJavascript: 'Strips all <script> tags',
  removeObjectTags: 'Removes plugin embeds',
  convertHttpsToHttp: 'Rewrites https:// to http://',
  removeSecureCookieFlag: 'Strips Secure from Set-Cookie',
}

const showError = (msg: string) => useToastStore.getState().addToast(msg, 'error')
const showSuccess = (msg: string) => useToastStore.getState().addToast(msg, 'success')

export function ProxyOptions() {
  const { status, startProxy, stopProxy } = useProxyStore()
  const {
    interceptRules, addInterceptRule, removeInterceptRule, toggleInterceptRule, updateInterceptRule,
    responseModifications, setResponseModification,
    upstreamProxy, setUpstreamProxy,
    http2Enabled, setHttp2Enabled,
  } = useProxyOptionsStore()

  const [matchRules, setMatchRules] = useState<proxy.MatchReplaceRule[]>([])
  const [scopePatterns, setScopePatterns] = useState('')
  const [excludePatterns, setExcludePatterns] = useState('')
  const [scopeEnforced, setScopeEnforced] = useState(false)
  const [testUrl, setTestUrl] = useState('')
  const [testResult, setTestResult] = useState<boolean | null>(null)
  const [caPEM, setCaPEM] = useState('')
  const [caFingerprint, setCaFingerprint] = useState('')
  const [showCertModal, setShowCertModal] = useState(false)
  const [addRuleModal, setAddRuleModal] = useState(false)
  const [editListenerModal, setEditListenerModal] = useState(false)
  const [editAddr, setEditAddr] = useState('')
  const [editPort, setEditPort] = useState('')
  const [editSaving, setEditSaving] = useState(false)
  const [newRule, setNewRule] = useState<Partial<proxy.MatchReplaceRule>>({
    name: '',
    target: 'request',
    match: '',
    replace: '',
    is_regex: false,
    enabled: true,
  })

  useEffect(() => {
    loadMatchRules()
    loadScopePatterns()
    loadScopeEnforced()
    loadScopeExcludePatterns()
    loadCertInfo()
  }, [])

  const loadMatchRules = async () => {
    try {
      const rules = await GetMatchReplaceRules()
      setMatchRules(rules || [])
    } catch (e) { showError(`Failed to load match/replace rules: ${e}`) }
  }

  const loadScopePatterns = async () => {
    try {
      const patterns = await GetScopePatterns()
      setScopePatterns((patterns || []).join('\n'))
    } catch (e) { showError(`Failed to load scope patterns: ${e}`) }
  }

  const loadScopeEnforced = async () => {
    try {
      const enforced = await GetScopeEnforced()
      setScopeEnforced(enforced)
    } catch (e) { showError(`Failed to load scope enforcement: ${e}`) }
  }

  const loadScopeExcludePatterns = async () => {
    try {
      const patterns = await GetScopeExcludePatterns()
      setExcludePatterns((patterns || []).join('\n'))
    } catch (e) { showError(`Failed to load exclude patterns: ${e}`) }
  }

  const loadCertInfo = async () => {
    try {
      const [pem, fp] = await Promise.all([GetCACertPEM(), GetCAFingerprint()])
      setCaPEM(pem)
      setCaFingerprint(fp)
    } catch (e) { showError(`Failed to load certificate info: ${e}`) }
  }

  const handleAddRule = async () => {
    try {
      await AddMatchReplaceRule(new proxy.MatchReplaceRule(newRule))
      await loadMatchRules()
      setAddRuleModal(false)
      setNewRule({ name: '', target: 'request', match: '', replace: '', is_regex: false, enabled: true })
    } catch (e) {
      showError(`Failed to add rule: ${e}`)
    }
  }

  const handleDeleteRule = async (id: string) => {
    try {
      await DeleteMatchReplaceRule(id)
      await loadMatchRules()
    } catch (e) { showError(`Failed to delete rule: ${e}`) }
  }

  const handleToggleRule = async (id: string, enabled: boolean) => {
    try {
      await ToggleMatchReplaceRule(id, enabled)
      await loadMatchRules()
    } catch (e) { showError(`Failed to toggle rule: ${e}`) }
  }

  const handleSaveScope = async () => {
    try {
      const includePatterns = scopePatterns.split('\n').filter(Boolean)
      const excludePatternsList = excludePatterns.split('\n').filter(Boolean)
      await SetScopePatterns(includePatterns)
      await SetScopeExcludePatterns(excludePatternsList)
      showSuccess('Scope patterns saved')
    } catch (e) { showError(`Failed to save scope: ${e}`) }
  }

  const handleToggleScopeEnforced = async () => {
    try {
      const next = !scopeEnforced
      setScopeEnforced(next)
      await SetScopeEnforced(next)
    } catch (e) { showError(`Failed to toggle scope: ${e}`) }
  }

  const handleTestScope = async () => {
    try {
      const result = await TestScope(testUrl)
      setTestResult(result)
    } catch (e) {
      showError(`Scope test failed: ${e}`)
      setTestResult(false)
    }
  }

  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      {/* Proxy Listeners */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Proxy Listeners</h3>
        <div className="border border-burp-border rounded overflow-hidden">
          <table className="w-full text-xs">
            <thead className="bg-burp-sidebar">
              <tr>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Address</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Port</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Running</th>
                <th className="text-right px-3 py-2 text-burp-text-muted font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-t border-burp-border">
                <td className="px-3 py-2 font-mono text-burp-text">{status?.addr || '127.0.0.1'}</td>
                <td className="px-3 py-2 font-mono text-burp-text">{status?.port || 8888}</td>
                <td className="px-3 py-2">
                  <span className={status?.running ? 'text-burp-status-2xx' : 'text-burp-text-muted'}>●</span>
                </td>
                <td className="px-3 py-2 text-right">
                  <button
                    onClick={() => {
                      setEditAddr(status?.addr || '127.0.0.1')
                      setEditPort(String(status?.port || 8888))
                      setEditListenerModal(true)
                    }}
                    className="burp-btn text-xs py-0.5"
                  >
                    Edit
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer mt-2">
          <input
            type="checkbox"
            checked={http2Enabled}
            onChange={(e) => setHttp2Enabled(e.target.checked)}
            className="accent-burp-accent"
          />
          Enable HTTP/2 ALPN negotiation
        </label>
      </section>

      {/* Match & Replace */}
      <section>
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-burp-text-bright">Match and Replace</h3>
          <button
            onClick={() => setAddRuleModal(true)}
            className="burp-btn text-xs py-1 flex items-center gap-1"
          >
            <Plus size={12} /> Add Rule
          </button>
        </div>
        <div className="border border-burp-border rounded overflow-hidden">
          <table className="w-full text-xs">
            <thead className="bg-burp-sidebar">
              <tr>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium w-8">On</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Name</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Target</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Match</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Replace</th>
                <th className="text-right px-3 py-2 text-burp-text-muted font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {matchRules.map((rule) => (
                <tr key={rule.id} className="border-t border-burp-border">
                  <td className="px-3 py-2">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onChange={(e) => handleToggleRule(rule.id, e.target.checked)}
                      className="accent-burp-accent"
                    />
                  </td>
                  <td className="px-3 py-2 text-burp-text">{rule.name}</td>
                  <td className="px-3 py-2 text-burp-text-muted">{rule.target}</td>
                  <td className="px-3 py-2 font-mono text-burp-text-muted truncate max-w-[150px]">{rule.match}</td>
                  <td className="px-3 py-2 font-mono text-burp-text-muted truncate max-w-[150px]">{rule.replace}</td>
                  <td className="px-3 py-2 text-right">
                    <button
                      onClick={() => handleDeleteRule(rule.id)}
                      className="text-burp-method-delete hover:opacity-70"
                    >
                      <Trash2 size={12} />
                    </button>
                  </td>
                </tr>
              ))}
              {matchRules.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-center py-4 text-burp-text-muted">
                    No match/replace rules configured
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Intercept Rules */}
      <section>
        <div className="flex items-center justify-between mb-1">
          <h3 className="text-sm font-semibold text-burp-text-bright">Intercept Rules</h3>
          <button
            onClick={() => {
              const id = String(Date.now())
              addInterceptRule({ id, enabled: true, matchType: 'url', condition: 'matches', value: '', isRegex: false })
            }}
            className="burp-btn text-xs py-1 flex items-center gap-1"
          >
            <Plus size={12} /> Add Rule
          </button>
        </div>
        <p className="text-xs text-burp-text-muted mb-3">Requests are intercepted only if they match ALL enabled rules</p>
        <div className="border border-burp-border rounded overflow-hidden">
          <table className="w-full text-xs">
            <thead className="bg-burp-sidebar">
              <tr>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium w-8">On</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Match Type</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Condition</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium">Value</th>
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium w-8">Rx</th>
                <th className="text-right px-3 py-2 text-burp-text-muted font-medium w-8"></th>
              </tr>
            </thead>
            <tbody>
              {interceptRules.map((rule) => (
                <tr key={rule.id} className="border-t border-burp-border">
                  <td className="px-3 py-1.5">
                    <input
                      type="checkbox"
                      checked={rule.enabled}
                      onChange={() => toggleInterceptRule(rule.id)}
                      className="accent-burp-accent"
                    />
                  </td>
                  <td className="px-3 py-1.5">
                    <select
                      value={rule.matchType}
                      onChange={(e) => updateInterceptRule(rule.id, { matchType: e.target.value as InterceptRule['matchType'] })}
                      className="burp-input text-xs py-0.5 w-full"
                    >
                      {MATCH_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                    </select>
                  </td>
                  <td className="px-3 py-1.5">
                    <select
                      value={rule.condition}
                      onChange={(e) => updateInterceptRule(rule.id, { condition: e.target.value as InterceptRule['condition'] })}
                      className="burp-input text-xs py-0.5 w-full"
                    >
                      {CONDITIONS.map((c) => <option key={c} value={c}>{c.replace('_', ' ')}</option>)}
                    </select>
                  </td>
                  <td className="px-3 py-1.5">
                    <input
                      value={rule.value}
                      onChange={(e) => updateInterceptRule(rule.id, { value: e.target.value })}
                      className="burp-input text-xs py-0.5 w-full font-mono"
                      placeholder="Pattern..."
                    />
                  </td>
                  <td className="px-3 py-1.5">
                    <input
                      type="checkbox"
                      checked={rule.isRegex}
                      onChange={(e) => updateInterceptRule(rule.id, { isRegex: e.target.checked })}
                      className="accent-burp-accent"
                    />
                  </td>
                  <td className="px-3 py-1.5 text-right">
                    <button
                      onClick={() => removeInterceptRule(rule.id)}
                      className="text-burp-method-delete hover:opacity-70"
                    >
                      <Trash2 size={12} />
                    </button>
                  </td>
                </tr>
              ))}
              {interceptRules.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-center py-4 text-burp-text-muted">
                    No intercept rules configured — all requests will be intercepted
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Response Modification */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-1">Response Modification</h3>
        <p className="text-xs text-burp-text-muted mb-3">These automatic modifications are applied to all HTML responses passing through the proxy.</p>
        <div className="border border-burp-border rounded p-3 space-y-2">
          {Object.keys(RESPONSE_MOD_LABELS).map((key) => (
            <label key={key} className="flex items-start gap-2 text-xs text-burp-text cursor-pointer">
              <input
                type="checkbox"
                checked={responseModifications[key] ?? false}
                onChange={(e) => setResponseModification(key, e.target.checked)}
                className="accent-burp-accent mt-0.5"
              />
              <span>
                {RESPONSE_MOD_LABELS[key]}
                <span className="text-burp-text-muted ml-1">&mdash; {RESPONSE_MOD_DESCS[key]}</span>
              </span>
            </label>
          ))}
        </div>
      </section>

      {/* Upstream Proxy */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">Upstream Proxy</h3>
        <div className="border border-burp-border rounded p-3 space-y-3">
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={upstreamProxy.enabled}
              onChange={(e) => setUpstreamProxy({ enabled: e.target.checked })}
              className="accent-burp-accent"
            />
            Use upstream proxy
          </label>
          {upstreamProxy.enabled && (
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Host</label>
                <input
                  value={upstreamProxy.host}
                  onChange={(e) => setUpstreamProxy({ host: e.target.value })}
                  className="burp-input w-full text-xs"
                  placeholder="127.0.0.1"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Port</label>
                <input
                  type="number"
                  value={upstreamProxy.port}
                  onChange={(e) => setUpstreamProxy({ port: parseInt(e.target.value, 10) || 0 })}
                  className="burp-input w-full text-xs"
                  placeholder="8080"
                />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Type</label>
                <select
                  value={upstreamProxy.type}
                  onChange={(e) => setUpstreamProxy({ type: e.target.value as 'HTTP' | 'SOCKS4' | 'SOCKS5' })}
                  className="burp-input w-full text-xs"
                >
                  <option value="HTTP">HTTP</option>
                  <option value="SOCKS4">SOCKS4</option>
                  <option value="SOCKS5">SOCKS5</option>
                </select>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Scope */}
      <section>
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold text-burp-text-bright">Scope</h3>
          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={scopeEnforced}
              onChange={handleToggleScopeEnforced}
              className="accent-burp-accent"
            />
            Enforce scope
          </label>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Include Patterns (one per line)</label>
            <textarea
              value={scopePatterns}
              onChange={(e) => setScopePatterns(e.target.value)}
              className="burp-input w-full h-24 text-xs font-mono resize-none"
              placeholder="https://example.com/*"
            />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Exclude Patterns (one per line)</label>
            <textarea
              value={excludePatterns}
              onChange={(e) => setExcludePatterns(e.target.value)}
              className="burp-input w-full h-24 text-xs font-mono resize-none"
              placeholder="*.static.example.com"
            />
          </div>
        </div>
        <div className="flex items-center gap-2 mt-2">
          <button onClick={handleSaveScope} className="burp-btn text-xs py-1">Save Scope</button>
          <div className="flex items-center gap-2 ml-auto">
            <input
              value={testUrl}
              onChange={(e) => setTestUrl(e.target.value)}
              className="burp-input text-xs py-1 w-52"
              placeholder="Test URL..."
            />
            <button onClick={handleTestScope} className="burp-btn text-xs py-1">Test</button>
            {testResult !== null && (
              <span className={clsx('text-xs font-semibold', testResult ? 'text-burp-status-2xx' : 'text-burp-status-4xx')}>
                {testResult ? 'In scope' : 'Out of scope'}
              </span>
            )}
          </div>
        </div>
      </section>

      {/* TLS / Certificates */}
      <section>
        <h3 className="text-sm font-semibold text-burp-text-bright mb-3">TLS & Certificates</h3>
        <div className="border border-burp-border rounded p-3 space-y-3">
          {caFingerprint && (
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">CA Certificate Fingerprint (SHA-256)</label>
              <div className="font-mono text-xs text-burp-text bg-burp-bg border border-burp-border rounded px-3 py-2 break-all">
                {caFingerprint}
              </div>
            </div>
          )}
          <div className="flex gap-2">
            <button
              onClick={() => setShowCertModal(true)}
              className="burp-btn flex items-center gap-1.5 text-xs py-1"
            >
              <Eye size={12} /> View CA Certificate
            </button>
            <button
              onClick={async () => {
                try {
                  const path = await ExportCACert()
                  if (path) {
                    useToastStore.getState().addToast(`CA certificate exported to ${path}`, 'success')
                  }
                } catch (e) {
                  useToastStore.getState().addToast(`Export failed: ${e}`, 'error')
                }
              }}
              className="burp-btn flex items-center gap-1.5 text-xs py-1"
            >
              <Download size={12} /> Export CA Cert
            </button>
          </div>
          <div className="text-xs text-burp-text-muted">
            <strong className="text-burp-text">Firefox:</strong> Settings → Privacy & Security → Certificates → View Certificates → Import<br />
            <strong className="text-burp-text">Chrome:</strong> Settings → Privacy & Security → Security → Manage certificates → Import
          </div>
        </div>
      </section>

      {/* CA Cert Modal */}
      <Modal isOpen={showCertModal} onClose={() => setShowCertModal(false)} title="CA Certificate (PEM)">
        <pre className="text-xs font-mono text-burp-status-2xx bg-burp-bg border border-burp-border rounded p-3 overflow-auto max-h-64 whitespace-pre-wrap break-all">
          {caPEM || 'Loading...'}
        </pre>
        <div className="mt-3 flex justify-end">
          <button
            onClick={() => { navigator.clipboard.writeText(caPEM); setShowCertModal(false) }}
            className="burp-btn text-xs py-1"
          >
            Copy to Clipboard
          </button>
        </div>
      </Modal>

      {/* Edit Listener Modal */}
      <Modal isOpen={editListenerModal} onClose={() => setEditListenerModal(false)} title="Edit Proxy Listener">
        <div className="space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Bind Address</label>
            <input
              value={editAddr}
              onChange={(e) => setEditAddr(e.target.value)}
              className="burp-input w-full text-xs"
              placeholder="127.0.0.1"
            />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Port</label>
            <input
              type="number"
              value={editPort}
              onChange={(e) => setEditPort(e.target.value)}
              className="burp-input w-full text-xs"
              placeholder="8888"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setEditListenerModal(false)} className="burp-btn text-xs py-1">Cancel</button>
            <button
              disabled={editSaving}
              onClick={async () => {
                const port = parseInt(editPort, 10)
                if (!editAddr || isNaN(port) || port < 1 || port > 65535) {
                  showError('Invalid address or port (1-65535)')
                  return
                }
                setEditSaving(true)
                try {
                  if (status?.running) {
                    await stopProxy()
                  }
                  await startProxy(editAddr, port)
                  showSuccess(`Listener restarted on ${editAddr}:${port}`)
                  setEditListenerModal(false)
                } catch (e) {
                  showError(`Failed to update listener: ${e}`)
                } finally {
                  setEditSaving(false)
                }
              }}
              className="burp-btn-accent text-xs py-1"
            >
              {editSaving ? 'Saving...' : 'Save & Restart'}
            </button>
          </div>
        </div>
      </Modal>

      {/* Add Rule Modal */}
      <Modal isOpen={addRuleModal} onClose={() => setAddRuleModal(false)} title="Add Match/Replace Rule">
        <div className="space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Rule Name</label>
            <input
              value={newRule.name || ''}
              onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
              className="burp-input w-full text-xs"
              placeholder="My Rule"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Target</label>
              <select
                value={newRule.target || 'request'}
                onChange={(e) => setNewRule({ ...newRule, target: e.target.value })}
                className="burp-input w-full text-xs"
              >
                <option value="request">Request</option>
                <option value="response">Response</option>
                <option value="both">Both</option>
              </select>
            </div>
            <div className="flex items-end">
              <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
                <input
                  type="checkbox"
                  checked={newRule.is_regex || false}
                  onChange={(e) => setNewRule({ ...newRule, is_regex: e.target.checked })}
                  className="accent-burp-accent"
                />
                Regex
              </label>
            </div>
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Match</label>
            <input
              value={newRule.match || ''}
              onChange={(e) => setNewRule({ ...newRule, match: e.target.value })}
              className="burp-input w-full text-xs font-mono"
              placeholder="Pattern to match"
            />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Replace</label>
            <input
              value={newRule.replace || ''}
              onChange={(e) => setNewRule({ ...newRule, replace: e.target.value })}
              className="burp-input w-full text-xs font-mono"
              placeholder="Replacement text"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setAddRuleModal(false)} className="burp-btn text-xs py-1">Cancel</button>
            <button onClick={handleAddRule} className="burp-btn-accent text-xs py-1">Add Rule</button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
