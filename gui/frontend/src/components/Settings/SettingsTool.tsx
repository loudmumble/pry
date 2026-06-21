import { useState, useEffect } from 'react'
import clsx from 'clsx'
import { Plus, Trash2, Brain } from 'lucide-react'
import {
  GetCACertPEM, GetCAFingerprint, ExportCACert, SaveSettings, LoadSettings,
  GetMatchReplaceRules, AddMatchReplaceRule, DeleteMatchReplaceRule, ToggleMatchReplaceRule,
} from '../../../wailsjs/go/main/App'
import { proxy } from '../../../wailsjs/go/models'
import { useProxyStore, useProxyOptionsStore } from '../../store/proxyStore'
import type { InterceptRule } from '../../store/proxyStore'
import { useScopeStore } from '../../store/scopeStore'
import { useToastStore } from '../../store/toastStore'
import { Modal } from '../Common/Modal'
import { useAiStore, type AiConfig } from '../../store/aiStore'
import { useSettingsStore } from '../../store/settingsStore'

// saveAndSync persists settings and refreshes the in-memory settings store so
// changes (font size, per-tool defaults, etc.) take effect immediately without
// an app restart.
async function saveAndSync(s: Parameters<typeof SaveSettings>[0]): Promise<void> {
  await SaveSettings(s)
  await useSettingsStore.getState().load()
}

interface RequestFilterRule {
  enabled: boolean
  method: string
  host: string
  path: string
  contentType: string
}

interface ResponseFilterRule {
  enabled: boolean
  statusFrom: number
  statusTo: number
  contentType: string
}

interface AppSettings {
  proxy_addr: string
  proxy_port: number
  scan_concurrency: number
  scan_timeout: number
  passive_scan: boolean
  auto_fuzz: boolean
  oob_server_url: string
  upstream_type: string
  upstream_proxy: string
  ssl_verify: boolean
  follow_redirects: boolean
  max_redirects: number
  cookie_jar: boolean
  session_tokens: string[]
  request_timeout: number
  max_connections: number
  dns_mode: string
  custom_dns: string
  font_size: number
  show_timestamps: boolean
  auto_scroll: boolean
  intercept_requests?: boolean
  intercept_responses?: boolean
  request_filter_rules?: RequestFilterRule[]
  response_filter_rules?: ResponseFilterRule[]
  log_traffic?: boolean
  log_path?: string
  log_format?: string
  max_log_size?: number
  log_request_bodies?: boolean
  log_response_bodies?: boolean
  macro_execution?: boolean,
  dom_auto_apply?: boolean,
  dom_default_ruleset?: string
  tracker_db_path?: string
  tracker_auto_open?: boolean
  tracker_severity_filter?: string
  crawler_max_depth?: number
  crawler_max_pages?: number
  crawler_concurrency?: number
  crawler_user_agent?: string
  crawler_respect_robots?: boolean
  extensions_dirs?: string[]
  extensions_auto_update?: boolean
  extensions_marketplace_url?: string
  intruder_attack_type?: string
  intruder_throttle?: number
  intruder_concurrency?: number
  macro_step_timeout?: number
  macro_cookie_jar_path?: string
  report_output_dir?: string
  report_template?: string
  report_executive_summary?: boolean
  findings_limit: number
  [key: string]: unknown
}

interface ScopeGoApp {
  SetScopeExcludePatterns?: (patterns: string[]) => Promise<void>
}

function getScopeGoApp(): ScopeGoApp {
  if (typeof window === 'undefined') return {}
  const w = window as unknown as { go?: { main?: { App?: unknown } } }
  return (w.go?.main?.App ?? {}) as ScopeGoApp
}

interface SessionRule {
  scope: string
  macro_id: string
  run_when: string
}

interface SessionHandlingApp {
  SessionHandlingGetConfig?: () => Promise<{ enabled: boolean; retry_on_401: boolean; rules: SessionRule[] }>
  SessionHandlingSetConfig?: (retryOn401: boolean, rules: SessionRule[]) => Promise<void>
  SessionHandlingListMacros?: () => Promise<{ id: string; name: string; steps: number }[]>
}

function getSessionApp(): SessionHandlingApp {
  if (typeof window === 'undefined') return {}
  const w = window as unknown as { go?: { main?: { App?: unknown } } }
  return (w.go?.main?.App ?? {}) as SessionHandlingApp
}

const RUN_WHEN_OPTIONS = ['always', 'on_401', 'on_403', 'on_invalid_session']

type SettingsTab = 'proxy' | 'certificates' | 'scanner' | 'network' | 'sessions' | 'connections' | 'display' | 'scope' | 'intercept' | 'logging' | 'ai' | 'dom' | 'tracker' | 'crawler' | 'extensions' | 'intruder' | 'macros' | 'report'

export function SettingsTool() {
  const [activeTab, setActiveTab] = useState<SettingsTab>('proxy')

  const tabs: { id: SettingsTab; label: string }[] = [
    { id: 'proxy', label: 'Proxy' },
    { id: 'scope', label: 'Scope' },
    { id: 'intercept', label: 'Intercept Rules' },
    { id: 'logging', label: 'Logging' },
    { id: 'certificates', label: 'Certificates' },
    { id: 'scanner', label: 'Scanner' },
    { id: 'network', label: 'Network' },
    { id: 'sessions', label: 'Sessions' },
    { id: 'connections', label: 'Connections' },
    { id: 'display', label: 'Display' },
    { id: 'ai', label: 'AI' },
    { id: 'dom', label: 'DOM Editor' },
    { id: 'tracker', label: 'Tracker' },
    { id: 'crawler', label: 'Crawler' },
    { id: 'extensions', label: 'Extensions' },
    { id: 'intruder', label: 'Intruder' },
    { id: 'macros', label: 'Macros' },
    { id: 'report', label: 'Report' },
  ]

  return (
    <div className="flex flex-col h-full">
      <div className="flex border-b border-burp-border bg-burp-panel shrink-0 flex-wrap">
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

      <div className="flex-1 overflow-y-auto p-6">
        {activeTab === 'proxy' && <ProxySettings />}
        {activeTab === 'certificates' && <CertificateSettings />}
        {activeTab === 'scanner' && <ScannerSettings />}
        {activeTab === 'network' && <NetworkSettings />}
        {activeTab === 'sessions' && <SessionSettings />}
        {activeTab === 'connections' && <ConnectionSettings />}
        {activeTab === 'display' && <DisplaySettings />}
        {activeTab === 'scope' && <ScopeSettings />}
        {activeTab === 'intercept' && <InterceptRulesSettings />}
        {activeTab === 'logging' && <LoggingSettings />}
        {activeTab === 'ai' && <AISettings />}
        {activeTab === 'dom' && <DOMEditorSettings />}
        {activeTab === 'tracker' && <TrackerSettings />}
        {activeTab === 'crawler' && <CrawlerSettings />}
        {activeTab === 'extensions' && <ExtensionsSettings />}
        {activeTab === 'intruder' && <IntruderSettings />}
        {activeTab === 'macros' && <MacrosSettings />}
        {activeTab === 'report' && <ReportSettings />}
      </div>
    </div>
  )
}

// ─── Shared helpers ──────────────────────────────────────────────────────────

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="text-sm font-semibold text-burp-text-bright mb-4 pb-2 border-b border-burp-border">
      {children}
    </h3>
  )
}

function SettingRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center mb-3">
      <label className="text-xs text-burp-text-muted w-44 shrink-0">{label}</label>
      <div className="flex-1">{children}</div>
    </div>
  )
}

function Toggle({ checked, onChange, disabled }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <label className={clsx('relative inline-flex items-center', disabled ? 'cursor-not-allowed opacity-50' : 'cursor-pointer')}>
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => !disabled && onChange(e.target.checked)}
        className="sr-only peer"
        disabled={disabled}
      />
      <div className="w-9 h-5 bg-burp-border peer-checked:bg-burp-accent rounded-full transition-colors relative after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:after:translate-x-4" />
    </label>
  )
}

function SaveButton({ onSave }: { onSave: () => Promise<void> }) {
  const [saving, setSaving] = useState(false)
  return (
    <div className="pt-2">
      <button
        onClick={async () => {
          setSaving(true)
          try {
            await onSave()
            useToastStore.getState().addToast('Settings saved', 'success')
          } catch (e) {
            useToastStore.getState().addToast(`Failed to save: ${e}`, 'error')
          } finally {
            setSaving(false)
          }
        }}
        disabled={saving}
        className="burp-btn text-xs py-1.5 px-4 disabled:opacity-50"
      >
        {saving ? 'Saving...' : 'Save Settings'}
      </button>
    </div>
  )
}

// ─── Proxy Settings ───────────────────────────────────────────────────────────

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

function ProxySettings() {
  const { status } = useProxyStore()
  const {
    interceptRules, addInterceptRule, removeInterceptRule, toggleInterceptRule, updateInterceptRule,
    responseModifications, setResponseModification,
    upstreamProxy, setUpstreamProxy,
    http2Enabled, setHttp2Enabled,
  } = useProxyOptionsStore()

  const [addr, setAddr] = useState(status?.addr || '127.0.0.1')
  const [port, setPort] = useState(status?.port ? String(status.port) : '8888')
  const [matchRules, setMatchRules] = useState<proxy.MatchReplaceRule[]>([])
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
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.proxy_addr) setAddr(s.proxy_addr)
      if (s.proxy_port) setPort(String(s.proxy_port))
    }).catch(() => {})
    loadMatchRules()
  }, [])

  const loadMatchRules = async () => {
    try {
      const rules = await GetMatchReplaceRules()
      setMatchRules(rules || [])
    } catch (e) {
      useToastStore.getState().addToast(`Failed to load match/replace rules: ${e}`, 'error')
    }
  }

  const handleAddRule = async () => {
    try {
      await AddMatchReplaceRule(new proxy.MatchReplaceRule(newRule))
      await loadMatchRules()
      setAddRuleModal(false)
      setNewRule({ name: '', target: 'request', match: '', replace: '', is_regex: false, enabled: true })
    } catch (e) {
      useToastStore.getState().addToast(`Failed to add rule: ${e}`, 'error')
    }
  }

  const handleDeleteRule = async (id: string) => {
    try {
      await DeleteMatchReplaceRule(id)
      await loadMatchRules()
    } catch (e) {
      useToastStore.getState().addToast(`Failed to delete rule: ${e}`, 'error')
    }
  }

  const handleToggleRule = async (id: string, enabled: boolean) => {
    try {
      await ToggleMatchReplaceRule(id, enabled)
      await loadMatchRules()
    } catch (e) {
      useToastStore.getState().addToast(`Failed to toggle rule: ${e}`, 'error')
    }
  }

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const newPort = parseInt(port) || 8888
    const addrChanged = current.proxy_addr !== addr
    const portChanged = current.proxy_port !== newPort
    await saveAndSync({
      ...current,
      proxy_addr: addr,
      proxy_port: newPort,
    })
    if ((addrChanged || portChanged) && status.running) {
      await useProxyStore.getState().stopProxy()
      await new Promise<void>((r) => setTimeout(r, 500))
      await useProxyStore.getState().startProxy(addr, newPort)
      useToastStore.getState().addToast('Proxy restarted with new settings', 'info')
    }
  }

  return (
    <div className="max-w-2xl space-y-6">
      <div>
        <SectionTitle>Proxy Listener</SectionTitle>
        <SettingRow label="Listen Address">
          <input
            value={addr}
            onChange={(e) => setAddr(e.target.value)}
            className="burp-input text-xs w-48"
          />
        </SettingRow>
        <SettingRow label="Listen Port">
          <input
            type="number"
            value={port}
            onChange={(e) => setPort(e.target.value)}
            className="burp-input text-xs w-24"
          />
        </SettingRow>
        <SettingRow label="HTTP/2 ALPN">
          <Toggle checked={http2Enabled} onChange={setHttp2Enabled} />
        </SettingRow>
      </div>

      <div>
        <div className="flex items-center justify-between mb-4 pb-2 border-b border-burp-border">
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
                <th className="text-left px-3 py-2 text-burp-text-muted font-medium w-8">Rx</th>
                <th className="text-right px-3 py-2 text-burp-text-muted font-medium w-8"></th>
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
                  <td className="px-3 py-2 font-mono text-burp-text-muted truncate max-w-[120px]">{rule.match}</td>
                  <td className="px-3 py-2 font-mono text-burp-text-muted truncate max-w-[120px]">{rule.replace}</td>
                  <td className="px-3 py-2 text-burp-text-muted">{rule.is_regex ? '✓' : ''}</td>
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
                  <td colSpan={7} className="text-center py-4 text-burp-text-muted">
                    No match/replace rules configured
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div>
        <div className="flex items-center justify-between mb-4 pb-2 border-b border-burp-border">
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
      </div>

      <div>
        <SectionTitle>Response Modification</SectionTitle>
        <p className="text-xs text-burp-text-muted mb-3">Automatic modifications applied to all HTML responses passing through the proxy.</p>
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
      </div>

      <div>
        <SectionTitle>Upstream Proxy</SectionTitle>
        <div className="border border-burp-border rounded p-3 space-y-3">
          <SettingRow label="Use upstream proxy">
            <Toggle checked={upstreamProxy.enabled} onChange={(v) => setUpstreamProxy({ enabled: v })} />
          </SettingRow>
          {upstreamProxy.enabled && (
            <>
              <SettingRow label="Host">
                <input
                  value={upstreamProxy.host}
                  onChange={(e) => setUpstreamProxy({ host: e.target.value })}
                  className="burp-input text-xs w-48"
                  placeholder="127.0.0.1"
                />
              </SettingRow>
              <SettingRow label="Port">
                <input
                  type="number"
                  value={upstreamProxy.port}
                  onChange={(e) => setUpstreamProxy({ port: parseInt(e.target.value, 10) || 0 })}
                  className="burp-input text-xs w-24"
                  placeholder="8080"
                />
              </SettingRow>
              <SettingRow label="Type">
                <select
                  value={upstreamProxy.type}
                  onChange={(e) => setUpstreamProxy({ type: e.target.value as 'HTTP' | 'SOCKS4' | 'SOCKS5' })}
                  className="burp-input text-xs w-36"
                >
                  <option value="HTTP">HTTP</option>
                  <option value="SOCKS4">SOCKS4</option>
                  <option value="SOCKS5">SOCKS5</option>
                </select>
              </SettingRow>
            </>
          )}
        </div>
      </div>

      <SaveButton onSave={handleSave} />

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

// ─── Certificate Settings ─────────────────────────────────────────────────────

function CertificateSettings() {
  const [pem, setPem] = useState('')
  const [fingerprint, setFingerprint] = useState('')

  useEffect(() => {
    Promise.all([GetCACertPEM(), GetCAFingerprint()])
      .then(([p, fp]) => { setPem(p); setFingerprint(fp) })
      .catch((e: unknown) => { useToastStore.getState().addToast(`Failed to load certificate: ${e}`, 'error') })
  }, [])

  return (
    <div className="max-w-2xl space-y-6">
      <div>
        <SectionTitle>CA Certificate</SectionTitle>
        {fingerprint && (
          <div className="mb-4">
            <label className="block text-xs text-burp-text-muted mb-1">SHA-256 Fingerprint</label>
            <div className="font-mono text-xs text-burp-text bg-burp-bg border border-burp-border rounded px-3 py-2 break-all">
              {fingerprint}
            </div>
          </div>
        )}
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">PEM Certificate</label>
          <pre className="text-xs font-mono text-burp-status-2xx bg-burp-bg border border-burp-border rounded p-3 overflow-auto max-h-48 whitespace-pre-wrap break-all">
            {pem || 'Loading...'}
          </pre>
        </div>
        <div className="flex gap-2 mt-3">
          <button
            onClick={() => navigator.clipboard.writeText(pem)}
            className="burp-btn text-xs py-1"
          >
            Copy PEM
          </button>
          <button
            onClick={async () => {
              try {
                await ExportCACert()
              } catch (e) {
                useToastStore.getState().addToast(`Export failed: ${e}`, 'error')
              }
            }}
            className="burp-btn text-xs py-1"
          >
            Export Certificate
          </button>
        </div>
      </div>

      <div>
        <SectionTitle>Browser Installation Instructions</SectionTitle>
        <div className="space-y-3 text-xs text-burp-text leading-relaxed">
          <div className="bg-burp-panel border border-burp-border rounded p-3">
            <strong className="text-burp-accent block mb-1">Firefox</strong>
            Settings &rarr; Privacy &amp; Security &rarr; Certificates &rarr; View Certificates &rarr; Import<br />
            Import the exported .pem file, check &ldquo;Trust this CA to identify websites&rdquo;
          </div>
          <div className="bg-burp-panel border border-burp-border rounded p-3">
            <strong className="text-burp-accent block mb-1">Chrome / Edge</strong>
            Settings &rarr; Privacy &amp; Security &rarr; Security &rarr; Manage certificates &rarr; Trusted Root Authorities &rarr; Import<br />
            Import the exported .pem file
          </div>
        </div>
      </div>
    </div>
  )
}

// ─── Scanner Settings ─────────────────────────────────────────────────────────

function ScannerSettings() {
  const [concurrency, setConcurrency] = useState(10)
  const [scanTimeout, setScanTimeout] = useState(30)
  const [passiveScan, setPassiveScan] = useState(false)
  const [autoFuzz, setAutoFuzz] = useState(false)
  const [oobServerUrl, setOobServerUrl] = useState('')
  const [findingsLimit, setFindingsLimit] = useState(50000)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.scan_concurrency) setConcurrency(s.scan_concurrency)
      if (s.scan_timeout) setScanTimeout(s.scan_timeout)
      if (s.passive_scan !== undefined) setPassiveScan(s.passive_scan)
      if (s.auto_fuzz !== undefined) setAutoFuzz(s.auto_fuzz)
      if (s.oob_server_url) setOobServerUrl(s.oob_server_url)
      if (s.findings_limit) setFindingsLimit(s.findings_limit)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    await saveAndSync({
      ...current,
      scan_concurrency: concurrency,
      scan_timeout: scanTimeout,
      passive_scan: passiveScan,
      auto_fuzz: autoFuzz,
      oob_server_url: oobServerUrl,
      findings_limit: findingsLimit,
    })
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Scanner Configuration</SectionTitle>

        <SettingRow label="Concurrency">
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={1}
              max={20}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              className="w-36 accent-burp-accent"
            />
            <span className="text-xs text-burp-text font-mono w-8 text-right">{concurrency}</span>
            <span className="text-xs text-burp-text-muted">threads</span>
          </div>
        </SettingRow>

        <SettingRow label="Timeout (seconds)">
          <input
            type="number"
            min={1}
            max={300}
            value={scanTimeout}
            onChange={(e) => setScanTimeout(Number(e.target.value))}
            className="burp-input text-xs w-24"
          />
        </SettingRow>

        <SettingRow label="Passive Scan">
          <Toggle checked={passiveScan} onChange={setPassiveScan} />
        </SettingRow>

        <SettingRow label="Auto-Fuzz POST/PUT/PATCH">
          <Toggle checked={autoFuzz} onChange={setAutoFuzz} />
        </SettingRow>

        <SettingRow label="OOB Server URL">
          <input
            value={oobServerUrl}
            onChange={(e) => setOobServerUrl(e.target.value)}
            placeholder="https://oast.example.com"
            className="burp-input text-xs w-72"
          />
        </SettingRow>

        <SettingRow label="Findings Limit">
          <div className="flex items-center gap-2">
            <input
              type="number"
              min={100}
              max={100000}
              step={1000}
              value={findingsLimit}
              onChange={(e) => setFindingsLimit(Number(e.target.value))}
              className="burp-input text-xs w-28"
            />
            <span className="text-xs text-burp-text-muted">max findings loaded from DB</span>
          </div>
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Network Settings ─────────────────────────────────────────────────────────

function NetworkSettings() {
  const [proxyType, setProxyType] = useState<'none' | 'http' | 'socks5'>('none')
  const [proxyHost, setProxyHost] = useState('')
  const [proxyPort, setProxyPort] = useState('8080')
  const [sslVerify, setSslVerify] = useState(true)
  const [followRedirects, setFollowRedirects] = useState(true)
  const [maxRedirects, setMaxRedirects] = useState(10)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.upstream_type) setProxyType(s.upstream_type as 'none' | 'http' | 'socks5')
      if (s.upstream_proxy) {
        const parts = s.upstream_proxy.split(':')
        if (parts.length >= 2) {
          setProxyHost(parts.slice(0, -1).join(':'))
          setProxyPort(parts[parts.length - 1])
        } else {
          setProxyHost(s.upstream_proxy)
        }
      }
      if (s.ssl_verify !== undefined) setSslVerify(s.ssl_verify)
      if (s.follow_redirects !== undefined) setFollowRedirects(s.follow_redirects)
      if (s.max_redirects !== undefined) setMaxRedirects(s.max_redirects)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const upstreamProxy = proxyHost && proxyPort ? `${proxyHost}:${proxyPort}` : ''
    await saveAndSync({
      ...current,
      upstream_type: proxyType,
      upstream_proxy: upstreamProxy,
      ssl_verify: sslVerify,
      follow_redirects: followRedirects,
      max_redirects: maxRedirects,
    })
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Upstream Proxy</SectionTitle>

        <SettingRow label="Proxy Type">
          <select
            value={proxyType}
            onChange={(e) => setProxyType(e.target.value as 'none' | 'http' | 'socks5')}
            className="burp-input text-xs w-36"
          >
            <option value="none">None</option>
            <option value="http">HTTP</option>
            <option value="socks5">SOCKS5</option>
          </select>
        </SettingRow>

        {proxyType !== 'none' && (
          <>
            <SettingRow label="Proxy Host">
              <input
                value={proxyHost}
                onChange={(e) => setProxyHost(e.target.value)}
                placeholder="127.0.0.1"
                className="burp-input text-xs w-48"
              />
            </SettingRow>
            <SettingRow label="Proxy Port">
              <input
                type="number"
                value={proxyPort}
                onChange={(e) => setProxyPort(e.target.value)}
                className="burp-input text-xs w-24"
              />
            </SettingRow>
          </>
        )}
      </div>

      <div>
        <SectionTitle>Request Behaviour</SectionTitle>

        <SettingRow label="SSL Verification">
          <Toggle checked={sslVerify} onChange={setSslVerify} />
        </SettingRow>

        <SettingRow label="Follow Redirects">
          <Toggle checked={followRedirects} onChange={setFollowRedirects} />
        </SettingRow>

        {followRedirects && (
          <SettingRow label="Max Redirects">
            <input
              type="number"
              min={0}
              max={50}
              value={maxRedirects}
              onChange={(e) => setMaxRedirects(Number(e.target.value))}
              className="burp-input text-xs w-24"
            />
          </SettingRow>
        )}
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Session Settings ─────────────────────────────────────────────────────────

function SessionSettings() {
  const [cookieJar, setCookieJar] = useState(true)
  const [macroExecution, setMacroExecution] = useState(false)
  const [tokens, setTokens] = useState<string[]>(['session', 'token', 'csrf'])
  const [newToken, setNewToken] = useState('')
  const [retryOn401, setRetryOn401] = useState(false)
  const [sessionRules, setSessionRules] = useState<SessionRule[]>([])
  const [availableMacros, setAvailableMacros] = useState<{ id: string; name: string }[]>([])
  const [sessionSaved, setSessionSaved] = useState(false)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.cookie_jar !== undefined) setCookieJar(s.cookie_jar)
      if (s.macro_execution !== undefined) setMacroExecution(s.macro_execution)
      if (s.session_tokens) setTokens(s.session_tokens)
    }).catch(() => {})

    const app = getSessionApp()
    app.SessionHandlingGetConfig?.().then((c) => {
      if (c) {
        setRetryOn401(!!c.retry_on_401)
        setSessionRules(c.rules || [])
      }
    }).catch(() => {})
    app.SessionHandlingListMacros?.().then((ms) => setAvailableMacros(ms || [])).catch(() => {})
  }, [])

  const addSessionRule = () => {
    setSessionRules([...sessionRules, { scope: '.*', macro_id: availableMacros[0]?.id || '', run_when: 'on_invalid_session' }])
  }
  const updateSessionRule = (i: number, patch: Partial<SessionRule>) => {
    setSessionRules(sessionRules.map((r, idx) => (idx === i ? { ...r, ...patch } : r)))
  }
  const removeSessionRule = (i: number) => {
    setSessionRules(sessionRules.filter((_, idx) => idx !== i))
  }
  const saveSessionHandling = async () => {
    const app = getSessionApp()
    if (app.SessionHandlingSetConfig) {
      await app.SessionHandlingSetConfig(retryOn401, sessionRules)
      setSessionSaved(true)
      setTimeout(() => setSessionSaved(false), 1500)
    }
  }

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      cookie_jar: cookieJar,
      macro_execution: macroExecution,
      session_tokens: tokens,
    }
    await saveAndSync(updated)
  }

  const addToken = () => {
    const trimmed = newToken.trim()
    if (trimmed && !tokens.includes(trimmed)) {
      setTokens([...tokens, trimmed])
      setNewToken('')
    }
  }

  const removeToken = (idx: number) => {
    setTokens(tokens.filter((_, i) => i !== idx))
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Session Handling</SectionTitle>

        <SettingRow label="Cookie Jar">
          <Toggle checked={cookieJar} onChange={setCookieJar} />
        </SettingRow>

        <SettingRow label="Macro Execution">
          <Toggle checked={macroExecution} onChange={setMacroExecution} />
        </SettingRow>

        {/* Session Handling Rules */}
        <div className="mt-4 pt-4 border-t border-burp-border">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-burp-text uppercase tracking-wider">Session Handling Rules</span>
            <button onClick={addSessionRule} className="text-xs text-burp-accent hover:text-burp-text-bright">+ Add Rule</button>
          </div>
          <p className="text-[11px] text-burp-text-muted mb-2">
            When Macro Execution is enabled, the proxy runs a macro to refresh authentication for matching requests.
            Macros come from the disk store (<span className="font-mono">~/.pry/macros</span> — create with <span className="font-mono">pry macro record/create</span>).
          </p>
          {!macroExecution && (
            <p className="text-[11px] text-burp-severity-medium mb-2">Enable Macro Execution above for these rules to take effect.</p>
          )}
          <SettingRow label="Retry on 401/403">
            <Toggle checked={retryOn401} onChange={setRetryOn401} />
          </SettingRow>
          <div className="space-y-2 mt-2">
            {sessionRules.map((rule, i) => (
              <div key={i} className="flex items-center gap-2">
                <input
                  className="flex-1 bg-burp-bg border border-burp-border rounded px-2 py-1 text-xs font-mono text-burp-text"
                  placeholder="URL scope (regex)"
                  value={rule.scope}
                  onChange={(e) => updateSessionRule(i, { scope: e.target.value })}
                />
                <select
                  className="bg-burp-bg border border-burp-border rounded px-2 py-1 text-xs text-burp-text"
                  value={rule.macro_id}
                  onChange={(e) => updateSessionRule(i, { macro_id: e.target.value })}
                >
                  <option value="">Select macro…</option>
                  {availableMacros.map((m) => (
                    <option key={m.id} value={m.id}>{m.name}</option>
                  ))}
                </select>
                <select
                  className="bg-burp-bg border border-burp-border rounded px-2 py-1 text-xs text-burp-text"
                  value={rule.run_when}
                  onChange={(e) => updateSessionRule(i, { run_when: e.target.value })}
                >
                  {RUN_WHEN_OPTIONS.map((o) => (
                    <option key={o} value={o}>{o}</option>
                  ))}
                </select>
                <button onClick={() => removeSessionRule(i)} className="text-burp-text-muted hover:text-burp-severity-high text-sm px-1" title="Remove rule">✕</button>
              </div>
            ))}
            {sessionRules.length === 0 && (
              <p className="text-[11px] text-burp-text-muted italic">No session rules configured.</p>
            )}
          </div>
          <button
            onClick={saveSessionHandling}
            className="mt-3 px-3 py-1 text-xs bg-burp-accent/20 text-burp-accent rounded hover:bg-burp-accent/30 transition-colors"
          >
            {sessionSaved ? 'Saved ✓' : 'Save Session Rules'}
          </button>
        </div>
      </div>

      <div>
        <SectionTitle>Session Tokens</SectionTitle>
        <p className="text-xs text-burp-text-muted mb-3">
          Parameter names used to identify session tokens (matched in requests and responses).
        </p>

        <div className="space-y-1.5 mb-3 max-h-40 overflow-y-auto">
          {tokens.map((token, i) => (
            <div key={i} className="flex items-center gap-2">
              <div className="flex-1 bg-burp-bg border border-burp-border rounded px-3 py-1 text-xs font-mono text-burp-text">
                {token}
              </div>
              <button
                onClick={() => removeToken(i)}
                className="text-burp-text-muted hover:text-burp-severity-high transition-colors text-sm px-2 py-0.5 rounded hover:bg-burp-selected"
                title="Remove token"
              >
                ✕
              </button>
            </div>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <input
            value={newToken}
            onChange={(e) => setNewToken(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && addToken()}
            placeholder="Token parameter name…"
            className="burp-input text-xs flex-1"
          />
          <button onClick={addToken} className="burp-btn text-xs py-1 px-3">
            Add
          </button>
        </div>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Connection Settings ──────────────────────────────────────────────────────

function ConnectionSettings() {
  const [requestTimeout, setRequestTimeout] = useState(30)
  const [maxConnections, setMaxConnections] = useState(10)
  const [dnsMode, setDnsMode] = useState<'system' | 'custom'>('system')
  const [customDns, setCustomDns] = useState('8.8.8.8')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.request_timeout) setRequestTimeout(s.request_timeout)
      if (s.max_connections) setMaxConnections(s.max_connections)
      if (s.dns_mode) setDnsMode(s.dns_mode as 'system' | 'custom')
      if (s.custom_dns) setCustomDns(s.custom_dns)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    await saveAndSync({
      ...current,
      request_timeout: requestTimeout,
      max_connections: maxConnections,
      dns_mode: dnsMode,
      custom_dns: customDns,
    })
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Connection Settings</SectionTitle>

        <SettingRow label="Request Timeout (s)">
          <input
            type="number"
            min={1}
            max={300}
            value={requestTimeout}
            onChange={(e) => setRequestTimeout(Number(e.target.value))}
            className="burp-input text-xs w-24"
          />
        </SettingRow>

        <SettingRow label="Max Connections / Host">
          <input
            type="number"
            min={1}
            max={100}
            value={maxConnections}
            onChange={(e) => setMaxConnections(Number(e.target.value))}
            className="burp-input text-xs w-24"
          />
        </SettingRow>
      </div>

      <div>
        <SectionTitle>DNS Resolution</SectionTitle>

        <SettingRow label="DNS Mode">
          <div className="flex gap-2">
            {(['system', 'custom'] as const).map((mode) => (
              <button
                key={mode}
                onClick={() => setDnsMode(mode)}
                className={clsx(
                  'px-3 py-1 text-xs rounded border transition-colors capitalize',
                  dnsMode === mode
                    ? 'bg-burp-accent text-white border-burp-accent'
                    : 'bg-burp-bg border-burp-border text-burp-text-muted hover:border-burp-accent hover:text-burp-text'
                )}
              >
                {mode}
              </button>
            ))}
          </div>
        </SettingRow>

        {dnsMode === 'custom' && (
          <SettingRow label="DNS Server">
            <input
              value={customDns}
              onChange={(e) => setCustomDns(e.target.value)}
              placeholder="8.8.8.8"
              className="burp-input text-xs w-40"
            />
          </SettingRow>
        )}
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Display Settings ─────────────────────────────────────────────────────────

function DisplaySettings() {
  const [fontSize, setFontSize] = useState<number>(13)
  const [showTimestamps, setShowTimestamps] = useState(true)
  const [autoScroll, setAutoScroll] = useState(true)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.font_size) setFontSize(s.font_size)
      if (s.show_timestamps !== undefined) setShowTimestamps(s.show_timestamps)
      if (s.auto_scroll !== undefined) setAutoScroll(s.auto_scroll)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    await saveAndSync({
      ...current,
      font_size: fontSize,
      show_timestamps: showTimestamps,
      auto_scroll: autoScroll,
    })
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Display Settings</SectionTitle>

        <SettingRow label="Theme">
          <div className="flex items-center gap-3">
            <button
              disabled
              className="px-3 py-1 text-xs rounded border bg-burp-accent text-white border-burp-accent opacity-50 cursor-not-allowed"
            >
              Dark
            </button>
            <span className="text-xs text-burp-text-muted italic">Only dark theme is available</span>
          </div>
        </SettingRow>

        <SettingRow label="Font Size">
          <div className="flex gap-2">
            {[12, 13, 14].map((size) => (
              <button
                key={size}
                onClick={() => setFontSize(size)}
                className={clsx(
                  'px-3 py-1 text-xs rounded border transition-colors',
                  fontSize === size
                    ? 'bg-burp-accent text-white border-burp-accent'
                    : 'bg-burp-bg border-burp-border text-burp-text-muted hover:border-burp-accent hover:text-burp-text'
                )}
              >
                {size}px
              </button>
            ))}
          </div>
        </SettingRow>

        <SettingRow label="Show Timestamps">
          <Toggle checked={showTimestamps} onChange={setShowTimestamps} />
        </SettingRow>

        <SettingRow label="Auto-scroll History">
          <Toggle checked={autoScroll} onChange={setAutoScroll} />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Scope Settings ───────────────────────────────────────────────────────────

function ScopeSettings() {
  const { includeRules, excludeRules, enforced, setIncludeRules, setExcludeRules, applyScope, setEnforced } = useScopeStore()
  const [includeText, setIncludeText] = useState(includeRules.join('\n'))
  const [excludeText, setExcludeText] = useState(excludeRules.join('\n'))
  const [includeAll, setIncludeAll] = useState(!enforced)

  useEffect(() => {
    setIncludeText(includeRules.join('\n'))
  }, [includeRules])

  useEffect(() => {
    setExcludeText(excludeRules.join('\n'))
  }, [excludeRules])

  useEffect(() => {
    setIncludeAll(!enforced)
  }, [enforced])

  const handleSave = async () => {
    const incRules = includeText.split('\n').map((l) => l.trim()).filter(Boolean)
    const excRules = excludeText.split('\n').map((l) => l.trim()).filter(Boolean)
    setIncludeRules(incRules)
    setExcludeRules(excRules)
    await setEnforced(!includeAll)
    await applyScope()
    const app = getScopeGoApp()
    if (app.SetScopeExcludePatterns) {
      try { await app.SetScopeExcludePatterns(excRules) } catch {}
    }
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Scope Configuration</SectionTitle>
        <SettingRow label="Include all by default">
          <Toggle checked={includeAll} onChange={setIncludeAll} />
        </SettingRow>
      </div>

      <div>
        <SectionTitle>In-Scope Patterns</SectionTitle>
        <p className="text-xs text-burp-text-muted mb-2">
          One regex pattern per line. Requests matching these patterns are in scope.
        </p>
        <textarea
          value={includeText}
          onChange={(e) => setIncludeText(e.target.value)}
          rows={8}
          placeholder={"^https?://example\\.com/\n^https?://api\\.example\\.com/"}
          className="burp-input text-xs font-mono w-full resize-y"
        />
      </div>

      <div>
        <SectionTitle>Out-of-Scope Patterns</SectionTitle>
        <p className="text-xs text-burp-text-muted mb-2">
          One regex pattern per line. Requests matching these patterns are excluded.
        </p>
        <textarea
          value={excludeText}
          onChange={(e) => setExcludeText(e.target.value)}
          rows={8}
          placeholder={"^https?://fonts\\.googleapis\\.com/\n\\.woff2?$"}
          className="burp-input text-xs font-mono w-full resize-y"
        />
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Intercept Rules Settings ─────────────────────────────────────────────────

function InterceptRulesSettings() {
  const [interceptRequests, setInterceptRequests] = useState(false)
  const [interceptResponses, setInterceptResponses] = useState(false)
  const [requestRules, setRequestRules] = useState<RequestFilterRule[]>([])
  const [responseRules, setResponseRules] = useState<ResponseFilterRule[]>([])

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.intercept_requests !== undefined) setInterceptRequests(s.intercept_requests)
      if (s.intercept_responses !== undefined) setInterceptResponses(s.intercept_responses)
      if (s.request_filter_rules) setRequestRules(s.request_filter_rules)
      if (s.response_filter_rules) setResponseRules(s.response_filter_rules)
    }).catch(() => {})
  }, [])

  const addRequestRule = () => {
    setRequestRules([...requestRules, { enabled: true, method: '', host: '', path: '', contentType: '' }])
  }

  const removeRequestRule = (idx: number) => {
    setRequestRules(requestRules.filter((_, i) => i !== idx))
  }

  const updateRequestRule = (idx: number, field: keyof RequestFilterRule, value: string | boolean) => {
    setRequestRules(requestRules.map((r, i) => i === idx ? { ...r, [field]: value } : r))
  }

  const addResponseRule = () => {
    setResponseRules([...responseRules, { enabled: true, statusFrom: 100, statusTo: 599, contentType: '' }])
  }

  const removeResponseRule = (idx: number) => {
    setResponseRules(responseRules.filter((_, i) => i !== idx))
  }

  const updateResponseRule = (idx: number, field: keyof ResponseFilterRule, value: string | boolean | number) => {
    setResponseRules(responseRules.map((r, i) => i === idx ? { ...r, [field]: value } : r))
  }

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      intercept_requests: interceptRequests,
      intercept_responses: interceptResponses,
      request_filter_rules: requestRules,
      response_filter_rules: responseRules,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-2xl space-y-6">
      <div>
        <SectionTitle>Intercept Master Toggles</SectionTitle>
        <SettingRow label="Intercept Requests">
          <Toggle checked={interceptRequests} onChange={setInterceptRequests} />
        </SettingRow>
        <SettingRow label="Intercept Responses">
          <Toggle checked={interceptResponses} onChange={setInterceptResponses} />
        </SettingRow>
      </div>

      <div>
        <SectionTitle>Request Filter Rules</SectionTitle>
        <div className="space-y-2 mb-3">
          {requestRules.map((rule, i) => (
            <div key={i} className="flex items-center gap-2 bg-burp-bg border border-burp-border rounded p-2">
              <input
                type="checkbox"
                checked={rule.enabled}
                onChange={(e) => updateRequestRule(i, 'enabled', e.target.checked)}
                className="accent-burp-accent"
              />
              <select
                value={rule.method}
                onChange={(e) => updateRequestRule(i, 'method', e.target.value)}
                className="burp-input text-xs w-24"
              >
                <option value="">Any Method</option>
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
                <option value="PATCH">PATCH</option>
                <option value="OPTIONS">OPTIONS</option>
                <option value="HEAD">HEAD</option>
              </select>
              <input
                value={rule.host}
                onChange={(e) => updateRequestRule(i, 'host', e.target.value)}
                placeholder="Host"
                className="burp-input text-xs w-32"
              />
              <input
                value={rule.path}
                onChange={(e) => updateRequestRule(i, 'path', e.target.value)}
                placeholder="Path"
                className="burp-input text-xs w-32"
              />
              <input
                value={rule.contentType}
                onChange={(e) => updateRequestRule(i, 'contentType', e.target.value)}
                placeholder="Content-Type"
                className="burp-input text-xs w-32"
              />
              <button
                onClick={() => removeRequestRule(i)}
                className="text-burp-text-muted hover:text-burp-severity-high transition-colors text-sm px-2 py-0.5 rounded hover:bg-burp-selected"
                title="Remove rule"
              >
                ✕
              </button>
            </div>
          ))}
        </div>
        <button onClick={addRequestRule} className="burp-btn text-xs py-1 px-3">
          Add Rule
        </button>
      </div>

      <div>
        <SectionTitle>Response Filter Rules</SectionTitle>
        <div className="space-y-2 mb-3">
          {responseRules.map((rule, i) => (
            <div key={i} className="flex items-center gap-2 bg-burp-bg border border-burp-border rounded p-2">
              <input
                type="checkbox"
                checked={rule.enabled}
                onChange={(e) => updateResponseRule(i, 'enabled', e.target.checked)}
                className="accent-burp-accent"
              />
              <input
                type="number"
                value={rule.statusFrom}
                onChange={(e) => updateResponseRule(i, 'statusFrom', Number(e.target.value))}
                placeholder="From"
                min={100}
                max={599}
                className="burp-input text-xs w-20"
              />
              <span className="text-xs text-burp-text-muted">to</span>
              <input
                type="number"
                value={rule.statusTo}
                onChange={(e) => updateResponseRule(i, 'statusTo', Number(e.target.value))}
                placeholder="To"
                min={100}
                max={599}
                className="burp-input text-xs w-20"
              />
              <input
                value={rule.contentType}
                onChange={(e) => updateResponseRule(i, 'contentType', e.target.value)}
                placeholder="Content-Type"
                className="burp-input text-xs w-40"
              />
              <button
                onClick={() => removeResponseRule(i)}
                className="text-burp-text-muted hover:text-burp-severity-high transition-colors text-sm px-2 py-0.5 rounded hover:bg-burp-selected"
                title="Remove rule"
              >
                ✕
              </button>
            </div>
          ))}
        </div>
        <button onClick={addResponseRule} className="burp-btn text-xs py-1 px-3">
          Add Rule
        </button>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Logging Settings ─────────────────────────────────────────────────────────

function LoggingSettings() {
  const [logTraffic, setLogTraffic] = useState(false)
  const [logPath, setLogPath] = useState('~/.pry/traffic.log')
  const [logFormat, setLogFormat] = useState<'json' | 'plain'>('json')
  const [maxLogSize, setMaxLogSize] = useState(100)
  const [logRequestBodies, setLogRequestBodies] = useState(false)
  const [logResponseBodies, setLogResponseBodies] = useState(false)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.log_traffic !== undefined) setLogTraffic(s.log_traffic)
      if (s.log_path) setLogPath(s.log_path)
      if (s.log_format) setLogFormat(s.log_format as 'json' | 'plain')
      if (s.max_log_size) setMaxLogSize(s.max_log_size)
      if (s.log_request_bodies !== undefined) setLogRequestBodies(s.log_request_bodies)
      if (s.log_response_bodies !== undefined) setLogResponseBodies(s.log_response_bodies)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      log_traffic: logTraffic,
      log_path: logPath,
      log_format: logFormat,
      max_log_size: maxLogSize,
      log_request_bodies: logRequestBodies,
      log_response_bodies: logResponseBodies,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Traffic Logging</SectionTitle>

        <SettingRow label="Log all traffic to file">
          <Toggle checked={logTraffic} onChange={setLogTraffic} />
        </SettingRow>

        <SettingRow label="Log File Path">
          <input
            value={logPath}
            onChange={(e) => setLogPath(e.target.value)}
            className="burp-input text-xs w-72"
            disabled={!logTraffic}
          />
        </SettingRow>

        <SettingRow label="Log Format">
          <select
            value={logFormat}
            onChange={(e) => setLogFormat(e.target.value as 'json' | 'plain')}
            className="burp-input text-xs w-36"
            disabled={!logTraffic}
          >
            <option value="json">JSON</option>
            <option value="plain">Plain Text</option>
          </select>
        </SettingRow>

        <SettingRow label="Max Log Size (MB)">
          <input
            type="number"
            value={maxLogSize}
            onChange={(e) => setMaxLogSize(Number(e.target.value))}
            min={1}
            max={10000}
            className="burp-input text-xs w-24"
            disabled={!logTraffic}
          />
        </SettingRow>
      </div>

      <div>
        <SectionTitle>Body Logging</SectionTitle>

        <SettingRow label="Log Request Bodies">
          <Toggle checked={logRequestBodies} onChange={setLogRequestBodies} disabled={!logTraffic} />
        </SettingRow>

        <SettingRow label="Log Response Bodies">
          <Toggle checked={logResponseBodies} onChange={setLogResponseBodies} disabled={!logTraffic} />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── AI Settings ──────────────────────────────────────────────────────────────

function AISettings() {
  const { config, loadConfig, saveConfig, listModels } = useAiStore()
  const [activeTab, setActiveTab] = useState<string | null>(null)
  const [localConfig, setLocalConfig] = useState<AiConfig | null>(null)

  useEffect(() => {
    loadConfig().then(() => {
      const cfg = useAiStore.getState().config
      if (cfg) {
        setLocalConfig(JSON.parse(JSON.stringify(cfg)))
        setActiveTab(cfg.active_provider || 'ollama')
      }
    })
  }, [loadConfig])

  if (!localConfig) {
    return <div className="p-4 text-burp-text-muted text-xs font-mono">Loading AI configuration...</div>
  }

  const handleSave = async () => {
    if (localConfig) {
      await saveConfig(localConfig)
    }
  }

  const providers = Object.keys(localConfig.providers || {})

  const updateProvider = (id: string, field: keyof AiConfig['providers'][string], value: string) => {
    setLocalConfig((prev) => {
      if (!prev) return prev
      return {
        ...prev,
        providers: {
          ...prev.providers,
          [id]: {
            ...prev.providers[id],
            [field]: value
          }
        }
      }
    })
  }

  const addProvider = () => {
    const id = `provider_${Date.now()}`
    setLocalConfig((prev) => {
      if (!prev) return prev
      return {
        ...prev,
        providers: {
          ...prev.providers,
          [id]: {
            type: 'openai',
            base_url: 'http://localhost:8080/v1',
            api_key: '',
            model: 'gpt-4o'
          }
        }
      }
    })
    setActiveTab(id)
  }

  const removeProvider = (id: string) => {
    if (providers.length <= 1 || !localConfig) return
    const updated = { ...localConfig.providers }
    delete updated[id]
    setLocalConfig({
      ...localConfig,
      providers: updated,
      active_provider: localConfig.active_provider === id ? Object.keys(updated)[0] : localConfig.active_provider
    })
    if (activeTab === id) {
      setActiveTab(Object.keys(updated)[0])
    }
  }

  return (
    <div className="flex flex-col h-full space-y-6 max-w-4xl pb-8">
      <div className="flex gap-6 h-[450px]">
        {/* Provider Sidebar */}
        <div className="w-52 shrink-0 flex flex-col border border-burp-border rounded bg-burp-sidebar overflow-hidden shadow-inner">
          <div className="px-3 py-2 border-b border-burp-border bg-burp-panel flex items-center justify-between">
            <span className="text-[10px] font-bold text-burp-text-muted uppercase tracking-wider">AI Profiles</span>
            <button onClick={addProvider} className="text-burp-text-muted hover:text-burp-accent transition-colors">
              <Plus size={14} />
            </button>
          </div>
          <div className="flex-1 overflow-y-auto p-1.5 space-y-1">
            {providers.map(id => (
              <div key={id} className="relative group">
                <button
                  onClick={() => setActiveTab(id)}
                  className={clsx(
                    "w-full text-left px-3 py-2.5 rounded text-xs transition-all flex items-center justify-between border",
                    activeTab === id 
                      ? "bg-burp-accent border-burp-accent/30 text-white shadow-sm" 
                      : "text-burp-text border-transparent hover:bg-burp-panel hover:border-burp-border/50"
                  )}
                >
                  <span className="truncate pr-4 font-medium">{id.charAt(0).toUpperCase() + id.slice(1)}</span>
                  {localConfig.active_provider === id && (
                    <div className="w-2 h-2 rounded-full bg-white ring-4 ring-white/10" />
                  )}
                </button>
                {providers.length > 1 && (
                  <button 
                    onClick={(e) => { e.stopPropagation(); removeProvider(id) }}
                    className="absolute right-1 top-1/2 -translate-y-1/2 opacity-0 group-hover:opacity-100 p-1.5 text-burp-method-delete hover:bg-red-500/20 rounded transition-all"
                  >
                    <Trash2 size={12} />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Configuration Panel */}
        <div className="flex-1 flex flex-col border border-burp-border rounded bg-burp-panel overflow-hidden shadow-sm">
          {activeTab && localConfig.providers[activeTab] ? (
            <>
              <div className="px-4 py-3 border-b border-burp-border bg-burp-bg/50 flex items-center justify-between">
                <div>
                  <h4 className="text-sm font-bold text-burp-text-bright">
                    {activeTab.charAt(0).toUpperCase() + activeTab.slice(1)} Settings
                  </h4>
                  <p className="text-[10px] text-burp-text-muted">Configure backend endpoint and authentication</p>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={async () => {
                      try {
                        await listModels(activeTab)
                        useToastStore.getState().addToast(`Connected to ${activeTab} successfully`, 'success')
                      } catch (e) {
                        useToastStore.getState().addToast(`Failed to connect: ${e}`, 'error')
                      }
                    }}
                    className="burp-btn text-[10px] py-1 px-3 font-medium"
                  >
                    Test
                  </button>
                  <button
                    onClick={() => setLocalConfig({ ...localConfig, active_provider: activeTab })}
                    disabled={localConfig.active_provider === activeTab}
                    className="burp-btn-accent text-[10px] py-1 px-3 disabled:opacity-40 font-bold"
                  >
                    {localConfig.active_provider === activeTab ? 'Active' : 'Use as Engine'}
                  </button>
                </div>
              </div>
              <div className="flex-1 overflow-y-auto p-5 space-y-5">
                <SettingRow label="Provider Type">
                  <select
                    value={localConfig.providers[activeTab].type}
                    onChange={(e) => updateProvider(activeTab, 'type', e.target.value)}
                    className="burp-input text-xs w-full"
                  >
                    <option value="ollama">Ollama</option>
                    <option value="openai">OpenAI / Compatible</option>
                    <option value="anthropic">Anthropic</option>
                    <option value="google">Google Gemini</option>
                    <option value="llama.cpp">Llama.cpp</option>
                  </select>
                </SettingRow>

                <SettingRow label="Base URL">
                  <input
                    value={localConfig.providers[activeTab].base_url}
                    onChange={(e) => updateProvider(activeTab, 'base_url', e.target.value)}
                    className="burp-input text-xs w-full font-mono"
                    placeholder="http://localhost:11434"
                  />
                </SettingRow>

                <SettingRow label="API Key">
                  <input
                    type="password"
                    value={localConfig.providers[activeTab].api_key || ''}
                    onChange={(e) => updateProvider(activeTab, 'api_key', e.target.value)}
                    className="burp-input text-xs w-full font-mono"
                    placeholder="Optional token for authentication"
                  />
                </SettingRow>

                <SettingRow label="Default Model">
                  <input
                    value={localConfig.providers[activeTab].model}
                    onChange={(e) => updateProvider(activeTab, 'model', e.target.value)}
                    className="burp-input text-xs w-full font-mono"
                    placeholder="gpt-4o, qwen2.5-coder, etc."
                  />
                </SettingRow>
              </div>
            </>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center text-burp-text-muted gap-3 bg-burp-bg/20">
              <Brain size={32} className="opacity-20" />
              <p className="text-xs">Select an AI profile to configure</p>
            </div>
          )}
        </div>
      </div>

      <div className="space-y-6 pt-4 border-t border-burp-border">
        <div>
          <SectionTitle>Global Context Limits</SectionTitle>
          <div className="grid grid-cols-2 gap-x-12">
            <SettingRow label="Max Findings Context">
              <input
                type="number"
                value={localConfig.max_findings}
                onChange={(e) => setLocalConfig({ ...localConfig, max_findings: parseInt(e.target.value, 10) || 50 })}
                className="burp-input text-xs w-28"
                min={1} max={500}
              />
            </SettingRow>
            <SettingRow label="Max Traffic Context">
              <input
                type="number"
                value={localConfig.max_traffic}
                onChange={(e) => setLocalConfig({ ...localConfig, max_traffic: parseInt(e.target.value, 10) || 100 })}
                className="burp-input text-xs w-28"
                min={1} max={1000}
              />
            </SettingRow>
          </div>
        </div>

        <SettingRow label="Global System Prompt">
          <textarea
            value={localConfig.system_prompt}
            onChange={(e) => setLocalConfig({ ...localConfig, system_prompt: e.target.value })}
            rows={10}
            className="burp-input text-xs w-full font-mono resize-y mt-2 leading-relaxed"
            placeholder="Define the AI's core security persona..."
          />
        </SettingRow>
      </div>

      <div className="flex justify-end pt-4">
        <SaveButton onSave={handleSave} />
      </div>
    </div>
  )
}

// ─── DOM Editor Settings ──────────────────────────────────────────────────────

function DOMEditorSettings() {
  const [autoApply, setAutoApply] = useState(false)
  const [defaultRuleset, setDefaultRuleset] = useState('')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.dom_auto_apply !== undefined) setAutoApply(s.dom_auto_apply)
      if (s.dom_default_ruleset) setDefaultRuleset(s.dom_default_ruleset)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      dom_auto_apply: autoApply,
      dom_default_ruleset: defaultRuleset,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>DOM Editor Configuration</SectionTitle>

        <SettingRow label="Auto-apply to proxied responses">
          <Toggle checked={autoApply} onChange={setAutoApply} />
        </SettingRow>

        <SettingRow label="Default Rule Set Path">
          <input
            value={defaultRuleset}
            onChange={(e) => setDefaultRuleset(e.target.value)}
            className="burp-input text-xs w-72 font-mono"
            placeholder="~/.pry/dom-rules.json"
          />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Tracker Settings ─────────────────────────────────────────────────────────

function TrackerSettings() {
  const [dbPath, setDbPath] = useState('~/.pry/tracker.db')
  const [autoOpen, setAutoOpen] = useState(false)
  const [severityFilter, setSeverityFilter] = useState('all')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.tracker_db_path) setDbPath(s.tracker_db_path)
      if (s.tracker_auto_open !== undefined) setAutoOpen(s.tracker_auto_open)
      if (s.tracker_severity_filter) setSeverityFilter(s.tracker_severity_filter)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      tracker_db_path: dbPath,
      tracker_auto_open: autoOpen,
      tracker_severity_filter: severityFilter,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Tracker Configuration</SectionTitle>

        <SettingRow label="Database Path">
          <input
            value={dbPath}
            onChange={(e) => setDbPath(e.target.value)}
            className="burp-input text-xs w-72 font-mono"
            placeholder="~/.pry/tracker.db"
          />
        </SettingRow>

        <SettingRow label="Auto-open on startup">
          <Toggle checked={autoOpen} onChange={setAutoOpen} />
        </SettingRow>

        <SettingRow label="Default Severity Filter">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="burp-input text-xs w-36"
          >
            <option value="all">All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Crawler Settings ─────────────────────────────────────────────────────────

function CrawlerSettings() {
  const [maxDepth, setMaxDepth] = useState(5)
  const [maxPages, setMaxPages] = useState(500)
  const [concurrency, setConcurrency] = useState(5)
  const [userAgent, setUserAgent] = useState('pry/1.0')
  const [respectRobots, setRespectRobots] = useState(true)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.crawler_max_depth) setMaxDepth(s.crawler_max_depth)
      if (s.crawler_max_pages) setMaxPages(s.crawler_max_pages)
      if (s.crawler_concurrency) setConcurrency(s.crawler_concurrency)
      if (s.crawler_user_agent) setUserAgent(s.crawler_user_agent)
      if (s.crawler_respect_robots !== undefined) setRespectRobots(s.crawler_respect_robots)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      crawler_max_depth: maxDepth,
      crawler_max_pages: maxPages,
      crawler_concurrency: concurrency,
      crawler_user_agent: userAgent,
      crawler_respect_robots: respectRobots,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Crawler Configuration</SectionTitle>

        <SettingRow label="Max Depth">
          <input
            type="number"
            value={maxDepth}
            onChange={(e) => setMaxDepth(Number(e.target.value))}
            min={1}
            max={50}
            className="burp-input text-xs w-24"
          />
        </SettingRow>

        <SettingRow label="Max Pages">
          <input
            type="number"
            value={maxPages}
            onChange={(e) => setMaxPages(Number(e.target.value))}
            min={1}
            max={100000}
            className="burp-input text-xs w-24"
          />
        </SettingRow>

        <SettingRow label="Concurrency">
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={1}
              max={20}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              className="w-36 accent-burp-accent"
            />
            <span className="text-xs text-burp-text font-mono w-8 text-right">{concurrency}</span>
            <span className="text-xs text-burp-text-muted">threads</span>
          </div>
        </SettingRow>

        <SettingRow label="User-Agent">
          <input
            value={userAgent}
            onChange={(e) => setUserAgent(e.target.value)}
            className="burp-input text-xs w-72"
            placeholder="pry/1.0"
          />
        </SettingRow>

        <SettingRow label="Respect robots.txt">
          <Toggle checked={respectRobots} onChange={setRespectRobots} />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Extensions Settings ──────────────────────────────────────────────────────

function ExtensionsSettings() {
  const [extDirs, setExtDirs] = useState('~/.pry/extensions')
  const [autoUpdate, setAutoUpdate] = useState(false)
  const [marketplaceUrl, setMarketplaceUrl] = useState('')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.extensions_dirs && s.extensions_dirs.length > 0) setExtDirs(s.extensions_dirs.join('\n'))
      if (s.extensions_auto_update !== undefined) setAutoUpdate(s.extensions_auto_update)
      if (s.extensions_marketplace_url) setMarketplaceUrl(s.extensions_marketplace_url)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      extensions_dirs: extDirs.split('\n').map((d) => d.trim()).filter(Boolean),
      extensions_auto_update: autoUpdate,
      extensions_marketplace_url: marketplaceUrl,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Extensions Configuration</SectionTitle>

        <SettingRow label="Extension Directories">
          <textarea
            value={extDirs}
            onChange={(e) => setExtDirs(e.target.value)}
            rows={3}
            className="burp-input text-xs w-72 font-mono resize-y"
            placeholder="~/.pry/extensions"
          />
        </SettingRow>

        <SettingRow label="Auto-update Extensions">
          <Toggle checked={autoUpdate} onChange={setAutoUpdate} />
        </SettingRow>

        <SettingRow label="Marketplace URL">
          <input
            value={marketplaceUrl}
            onChange={(e) => setMarketplaceUrl(e.target.value)}
            className="burp-input text-xs w-72"
            placeholder="https://marketplace.example.com/api"
          />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Intruder Settings ────────────────────────────────────────────────────────

function IntruderSettings() {
  const [attackType, setAttackType] = useState('sniper')
  const [throttle, setThrottle] = useState(0)
  const [concurrency, setConcurrency] = useState(10)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.intruder_attack_type) setAttackType(s.intruder_attack_type)
      if (s.intruder_throttle !== undefined) setThrottle(s.intruder_throttle)
      if (s.intruder_concurrency) setConcurrency(s.intruder_concurrency)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      intruder_attack_type: attackType,
      intruder_throttle: throttle,
      intruder_concurrency: concurrency,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Intruder Configuration</SectionTitle>

        <SettingRow label="Default Attack Type">
          <select
            value={attackType}
            onChange={(e) => setAttackType(e.target.value)}
            className="burp-input text-xs w-48"
          >
            <option value="sniper">Sniper</option>
            <option value="battering_ram">Battering Ram</option>
            <option value="pitchfork">Pitchfork</option>
            <option value="cluster_bomb">Cluster Bomb</option>
          </select>
        </SettingRow>

        <SettingRow label="Throttle Delay (ms)">
          <input
            type="number"
            value={throttle}
            onChange={(e) => setThrottle(Number(e.target.value))}
            min={0}
            max={60000}
            className="burp-input text-xs w-24"
          />
        </SettingRow>

        <SettingRow label="Concurrency">
          <div className="flex items-center gap-3">
            <input
              type="range"
              min={1}
              max={50}
              value={concurrency}
              onChange={(e) => setConcurrency(Number(e.target.value))}
              className="w-36 accent-burp-accent"
            />
            <span className="text-xs text-burp-text font-mono w-8 text-right">{concurrency}</span>
            <span className="text-xs text-burp-text-muted">threads</span>
          </div>
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Macros Settings ──────────────────────────────────────────────────────────

function MacrosSettings() {
  const [stepTimeout, setStepTimeout] = useState(30)
  const [cookieJarPath, setCookieJarPath] = useState('')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.macro_step_timeout) setStepTimeout(s.macro_step_timeout)
      if (s.macro_cookie_jar_path) setCookieJarPath(s.macro_cookie_jar_path)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      macro_step_timeout: stepTimeout,
      macro_cookie_jar_path: cookieJarPath,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Macro Configuration</SectionTitle>

        <SettingRow label="Default Timeout per Step (s)">
          <input
            type="number"
            value={stepTimeout}
            onChange={(e) => setStepTimeout(Number(e.target.value))}
            min={1}
            max={300}
            className="burp-input text-xs w-24"
          />
        </SettingRow>

        <SettingRow label="Cookie Jar Path">
          <input
            value={cookieJarPath}
            onChange={(e) => setCookieJarPath(e.target.value)}
            className="burp-input text-xs w-72 font-mono"
            placeholder="~/.pry/cookies.json"
          />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}

// ─── Report Settings ──────────────────────────────────────────────────────────

function ReportSettings() {
  const [outputDir, setOutputDir] = useState('~/.pry/reports')
  const [template, setTemplate] = useState('html')
  const [executiveSummary, setExecutiveSummary] = useState(true)

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.report_output_dir) setOutputDir(s.report_output_dir)
      if (s.report_template) setTemplate(s.report_template)
      if (s.report_executive_summary !== undefined) setExecutiveSummary(s.report_executive_summary)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    const updated: AppSettings = {
      ...current,
      report_output_dir: outputDir,
      report_template: template,
      report_executive_summary: executiveSummary,
    }
    await saveAndSync(updated)
  }

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Report Configuration</SectionTitle>

        <SettingRow label="Default Output Directory">
          <input
            value={outputDir}
            onChange={(e) => setOutputDir(e.target.value)}
            className="burp-input text-xs w-72 font-mono"
            placeholder="~/.pry/reports"
          />
        </SettingRow>

        <SettingRow label="Default Template">
          <select
            value={template}
            onChange={(e) => setTemplate(e.target.value)}
            className="burp-input text-xs w-36"
          >
            <option value="html">HTML</option>
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
          </select>
        </SettingRow>

        <SettingRow label="Include Executive Summary">
          <Toggle checked={executiveSummary} onChange={setExecutiveSummary} />
        </SettingRow>
      </div>

      <SaveButton onSave={handleSave} />
    </div>
  )
}
