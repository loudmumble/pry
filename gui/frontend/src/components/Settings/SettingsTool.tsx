import { useState, useEffect } from 'react'
import clsx from 'clsx'
import { GetCACertPEM, GetCAFingerprint, ExportCACert } from '../../../wailsjs/go/main/App'
import { useProxyStore } from '../../store/proxyStore'
import { useToastStore } from '../../store/toastStore'
type SettingsTab = 'proxy' | 'certificates'

export function SettingsTool() {
  const [activeTab, setActiveTab] = useState<SettingsTab>('proxy')

  const tabs: { id: SettingsTab; label: string }[] = [
    { id: 'proxy', label: 'Proxy' },
    { id: 'certificates', label: 'Certificates' },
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
        {activeTab === 'certificates' && <CertificateSettings />}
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

function SettingRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center mb-3">
      <label className="text-xs text-burp-text-muted w-40 shrink-0">{label}</label>
      <div className="flex-1">{children}</div>
    </div>
  )
}

function ProxySettings() {
  const { status } = useProxyStore()
  const [addr, setAddr] = useState(status?.addr || '127.0.0.1')
  const [port, setPort] = useState(status?.port ? String(status.port) : '8888')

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
    </div>
  )
}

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
            Import the exported .pem file, check "Trust this CA to identify websites"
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

// Network and Display settings not yet implemented —
// removed to avoid cosmetic-only UI that doesn't persist to the backend.
