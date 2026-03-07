import { useState, useEffect } from 'react'
import clsx from 'clsx'
import { GetCACertPEM, GetCAFingerprint } from '../../../wailsjs/go/main/App'
import { useProxyStore } from '../../store/proxyStore'

type SettingsTab = 'proxy' | 'certificates' | 'network' | 'display'

export function SettingsTool() {
  const [activeTab, setActiveTab] = useState<SettingsTab>('proxy')

  const tabs: { id: SettingsTab; label: string }[] = [
    { id: 'proxy', label: 'Proxy' },
    { id: 'certificates', label: 'Certificates' },
    { id: 'network', label: 'Network' },
    { id: 'display', label: 'Display' },
  ]

  return (
    <div className="flex flex-col h-full">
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
      <div className="flex-1 overflow-y-auto p-6">
        {activeTab === 'proxy' && <ProxySettings />}
        {activeTab === 'certificates' && <CertificatesSettings />}
        {activeTab === 'network' && <NetworkSettings />}
        {activeTab === 'display' && <DisplaySettings />}
      </div>
    </div>
  )
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="text-sm font-semibold text-burp-text-bright mb-4 pb-2 border-b border-burp-border">
      {children}
    </h3>
  )
}

function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center mb-3">
      <label className="text-xs text-burp-text-muted w-40 shrink-0">{label}</label>
      <div className="flex-1">{children}</div>
    </div>
  )
}

function ProxySettings() {
  const { status } = useProxyStore()
  const [listenAddr, setListenAddr] = useState(status?.addr || '127.0.0.1')
  const [listenPort, setListenPort] = useState(String(status?.port || 8080))
  const [upstreamProxy, setUpstreamProxy] = useState('')

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Proxy Listener</SectionTitle>
        <FieldRow label="Listen Address">
          <input value={listenAddr} onChange={(e) => setListenAddr(e.target.value)} className="burp-input text-xs w-48" />
        </FieldRow>
        <FieldRow label="Listen Port">
          <input type="number" value={listenPort} onChange={(e) => setListenPort(e.target.value)} className="burp-input text-xs w-24" />
        </FieldRow>
      </div>
      <div>
        <SectionTitle>Upstream Proxy</SectionTitle>
        <FieldRow label="Proxy URL">
          <input
            value={upstreamProxy}
            onChange={(e) => setUpstreamProxy(e.target.value)}
            className="burp-input text-xs w-72"
            placeholder="http://proxy.example.com:8080"
          />
        </FieldRow>
      </div>
    </div>
  )
}

function CertificatesSettings() {
  const [pem, setPem] = useState('')
  const [fingerprint, setFingerprint] = useState('')

  useEffect(() => {
    Promise.all([GetCACertPEM(), GetCAFingerprint()])
      .then(([p, fp]) => { setPem(p); setFingerprint(fp) })
      .catch(() => {})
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
            onClick={() => {
              const blob = new Blob([pem], { type: 'text/plain' })
              const url = URL.createObjectURL(blob)
              const a = document.createElement('a')
              a.href = url; a.download = 'proteus-ca.pem'; a.click()
              URL.revokeObjectURL(url)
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
            Settings → Privacy & Security → Certificates → View Certificates → Import<br />
            Import the exported .pem file, check "Trust this CA to identify websites"
          </div>
          <div className="bg-burp-panel border border-burp-border rounded p-3">
            <strong className="text-burp-accent block mb-1">Chrome / Edge</strong>
            Settings → Privacy & Security → Security → Manage certificates → Trusted Root Authorities → Import<br />
            Import the exported .pem file
          </div>
        </div>
      </div>
    </div>
  )
}

function NetworkSettings() {
  const [timeout, setTimeout_] = useState('30')
  const [followRedirects, setFollowRedirects] = useState(true)
  const [maxRedirects, setMaxRedirects] = useState('10')
  const [userAgent, setUserAgent] = useState('PROTEUS/1.0')

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Connection Settings</SectionTitle>
        <FieldRow label="Request Timeout (s)">
          <input type="number" value={timeout} onChange={(e) => setTimeout_(e.target.value)} className="burp-input text-xs w-24" />
        </FieldRow>
        <FieldRow label="Max Redirects">
          <input type="number" value={maxRedirects} onChange={(e) => setMaxRedirects(e.target.value)} className="burp-input text-xs w-24" />
        </FieldRow>
        <FieldRow label="Follow Redirects">
          <input
            type="checkbox"
            checked={followRedirects}
            onChange={(e) => setFollowRedirects(e.target.checked)}
            className="accent-burp-accent"
          />
        </FieldRow>
        <FieldRow label="User Agent">
          <input value={userAgent} onChange={(e) => setUserAgent(e.target.value)} className="burp-input text-xs w-72" />
        </FieldRow>
      </div>
    </div>
  )
}

function DisplaySettings() {
  const [fontSize, setFontSize] = useState('12')
  const [tableMode, setTableMode] = useState<'dense' | 'comfortable'>('dense')

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <SectionTitle>Display Preferences</SectionTitle>
        <FieldRow label="Editor Font Size">
          <div className="flex items-center gap-2">
            <input
              type="number"
              value={fontSize}
              onChange={(e) => setFontSize(e.target.value)}
              min="10"
              max="20"
              className="burp-input text-xs w-20"
            />
            <span className="text-xs text-burp-text-muted">px</span>
          </div>
        </FieldRow>
        <FieldRow label="Table Density">
          <div className="flex items-center gap-3">
            {(['dense', 'comfortable'] as const).map((mode) => (
              <label key={mode} className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer capitalize">
                <input
                  type="radio"
                  name="tableMode"
                  value={mode}
                  checked={tableMode === mode}
                  onChange={() => setTableMode(mode)}
                  className="accent-burp-accent"
                />
                {mode}
              </label>
            ))}
          </div>
        </FieldRow>
      </div>
      <div>
        <SectionTitle>Theme</SectionTitle>
        <p className="text-xs text-burp-text-muted">PROTEUS uses a fixed dark theme optimized for security work.</p>
      </div>
    </div>
  )
}
