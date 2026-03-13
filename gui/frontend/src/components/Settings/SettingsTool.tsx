import { useState, useEffect } from 'react'
import clsx from 'clsx'
import { GetCACertPEM, GetCAFingerprint, ExportCACert, SaveSettings, LoadSettings } from '../../../wailsjs/go/main/App'
import { useProxyStore } from '../../store/proxyStore'
import { useToastStore } from '../../store/toastStore'

interface AppSettings {
  proxy_addr: string
  proxy_port: number
  scan_concurrency: number
  scan_timeout: number
  passive_scan: boolean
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
  [key: string]: unknown
}

type SettingsTab = 'proxy' | 'certificates' | 'scanner' | 'network' | 'sessions' | 'connections' | 'display'

export function SettingsTool() {
  const [activeTab, setActiveTab] = useState<SettingsTab>('proxy')

  const tabs: { id: SettingsTab; label: string }[] = [
    { id: 'proxy', label: 'Proxy' },
    { id: 'certificates', label: 'Certificates' },
    { id: 'scanner', label: 'Scanner' },
    { id: 'network', label: 'Network' },
    { id: 'sessions', label: 'Sessions' },
    { id: 'connections', label: 'Connections' },
    { id: 'display', label: 'Display' },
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

function ProxySettings() {
  const { status } = useProxyStore()
  const [addr, setAddr] = useState(status?.addr || '127.0.0.1')
  const [port, setPort] = useState(status?.port ? String(status.port) : '8888')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.proxy_addr) setAddr(s.proxy_addr)
      if (s.proxy_port) setPort(String(s.proxy_port))
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    await SaveSettings({
      ...current,
      proxy_addr: addr,
      proxy_port: parseInt(port) || 8888,
    })
  }

  return (
    <div className="max-w-xl space-y-6">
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
      </div>
      <SaveButton onSave={handleSave} />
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
  const [oobServerUrl, setOobServerUrl] = useState('')

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.scan_concurrency) setConcurrency(s.scan_concurrency)
      if (s.scan_timeout) setScanTimeout(s.scan_timeout)
      if (s.passive_scan !== undefined) setPassiveScan(s.passive_scan)
      if (s.oob_server_url) setOobServerUrl(s.oob_server_url)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    await SaveSettings({
      ...current,
      scan_concurrency: concurrency,
      scan_timeout: scanTimeout,
      passive_scan: passiveScan,
      oob_server_url: oobServerUrl,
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

        <SettingRow label="OOB Server URL">
          <input
            value={oobServerUrl}
            onChange={(e) => setOobServerUrl(e.target.value)}
            placeholder="https://oast.example.com"
            className="burp-input text-xs w-72"
          />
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
    await SaveSettings({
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

  useEffect(() => {
    (LoadSettings() as Promise<AppSettings>).then((s) => {
      if (s.cookie_jar !== undefined) setCookieJar(s.cookie_jar)
      if (s.session_tokens) setTokens(s.session_tokens)
    }).catch(() => {})
  }, [])

  const handleSave = async () => {
    const current = await LoadSettings() as AppSettings
    await SaveSettings({
      ...current,
      cookie_jar: cookieJar,
      session_tokens: tokens,
    })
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
    await SaveSettings({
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
    await SaveSettings({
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
