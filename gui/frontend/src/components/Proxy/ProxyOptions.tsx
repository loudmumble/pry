import { useState, useEffect } from 'react'
import { Plus, Trash2, Eye, Download } from 'lucide-react'
import { useToastStore } from '../../store/toastStore'
import { useProxyStore } from '../../store/proxyStore'
import {
  GetMatchReplaceRules,
  AddMatchReplaceRule,
  DeleteMatchReplaceRule,
  ToggleMatchReplaceRule,
  GetScopePatterns,
  SetScopePatterns,
  SetScopeEnforced,
  TestScope,
  GetCACertPEM,
  GetCAFingerprint,
} from '../../../wailsjs/go/main/App'
import { proxy } from '../../../wailsjs/go/models'
import { Modal } from '../Common/Modal'
import clsx from 'clsx'

const showError = (msg: string) => useToastStore.getState().addToast(msg, 'error')
export function ProxyOptions() {
  const { status } = useProxyStore()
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
      const patterns = scopePatterns.split('\n').filter(Boolean)
      await SetScopePatterns(patterns)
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
                  <button className="burp-btn text-xs py-0.5">Edit</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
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
              onClick={() => {
                const blob = new Blob([caPEM], { type: 'text/plain' })
                const url = URL.createObjectURL(blob)
                const a = document.createElement('a')
                a.href = url
                a.download = 'proteus-ca.pem'
                a.click()
                URL.revokeObjectURL(url)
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
