import { useEffect, useRef, useState } from 'react'
import { Plus, Trash2, Shield, Globe } from 'lucide-react'
import { useToastStore } from '../../store/toastStore'

interface HostOverride {
  host: string
  target: string
}

interface ClientCertRule {
  host_pattern: string
  cert_pem: string
  key_pem?: string
}

function getFidelityApp() {
  const w = window as unknown as {
    go?: {
      main?: {
        App?: {
          GetInvisibleProxy?: () => Promise<boolean>
          SetInvisibleProxy?: (enabled: boolean) => Promise<void>
          GetHostOverrides?: () => Promise<HostOverride[]>
          SetHostOverrides?: (overrides: HostOverride[]) => Promise<void>
          GetClientCerts?: () => Promise<ClientCertRule[]>
          AddClientCert?: (rule: ClientCertRule) => Promise<void>
          RemoveClientCert?: (pattern: string) => Promise<void>
        }
      }
    }
  }
  return w.go?.main?.App ?? {}
}

export function NetworkFidelitySection() {
  const toast = useToastStore((s) => s.addToast)
  const [invisible, setInvisible] = useState(false)
  const [overrides, setOverrides] = useState<HostOverride[]>([])
  const overridesRef = useRef<HostOverride[]>([])
  const [overridesLoaded, setOverridesLoaded] = useState(false)
  const [overrideBusy, setOverrideBusy] = useState(false)
  const [newHost, setNewHost] = useState('')
  const [newTarget, setNewTarget] = useState('')
  const [certs, setCerts] = useState<ClientCertRule[]>([])
  const [certPattern, setCertPattern] = useState('')
  const [certPEM, setCertPEM] = useState('')
  const [keyPEM, setKeyPEM] = useState('')

  useEffect(() => {
    const app = getFidelityApp()
    if (app.GetInvisibleProxy) void app.GetInvisibleProxy().then(setInvisible).catch(() => {})
    if (app.GetHostOverrides) {
      void app.GetHostOverrides()
        .then((l) => {
          const list = l || []
          overridesRef.current = list
          setOverrides(list)
        })
        .catch(() => {})
        .finally(() => setOverridesLoaded(true))
    } else {
      setOverridesLoaded(true)
    }
    if (app.GetClientCerts) void app.GetClientCerts().then((l) => setCerts(l || [])).catch(() => {})
  }, [])

  const toggleInvisible = async () => {
    const app = getFidelityApp()
    const next = !invisible
    try {
      if (app.SetInvisibleProxy) await app.SetInvisibleProxy(next)
      setInvisible(next)
      toast(next ? 'Invisible proxy mode enabled (SNI & relative-URI)' : 'Invisible proxy mode disabled', 'success')
    } catch (e) {
      toast(`Failed to toggle invisible proxy: ${e}`, 'error')
    }
  }

  const addOverride = async () => {
    if (!overridesLoaded || overrideBusy) return
    const host = newHost.trim()
    const target = newTarget.trim()
    if (!host || !target) return
    setOverrideBusy(true)
    const next = [
      ...overridesRef.current.filter((o) => o.host.toLowerCase() !== host.toLowerCase()),
      { host, target },
    ]
    try {
      const app = getFidelityApp()
      if (app.SetHostOverrides) await app.SetHostOverrides(next)
      overridesRef.current = next
      setOverrides(next)
      setNewHost('')
      setNewTarget('')
      toast('Hostname override saved', 'success')
    } catch (e) {
      toast(`Failed to save host override: ${e}`, 'error')
    } finally {
      setOverrideBusy(false)
    }
  }

  const removeOverride = async (host: string) => {
    if (!overridesLoaded || overrideBusy) return
    setOverrideBusy(true)
    const next = overridesRef.current.filter((o) => o.host !== host)
    try {
      const app = getFidelityApp()
      if (app.SetHostOverrides) await app.SetHostOverrides(next)
      overridesRef.current = next
      setOverrides(next)
      toast('Hostname override removed', 'info')
    } catch (e) {
      toast(`Failed to remove host override: ${e}`, 'error')
    } finally {
      setOverrideBusy(false)
    }
  }

  const handleAddCert = async () => {
    if (!certPattern.trim() || !certPEM.trim() || !keyPEM.trim()) {
      toast('Provide host pattern, certificate PEM, and private key PEM', 'warn')
      return
    }
    try {
      const app = getFidelityApp()
      if (app.AddClientCert) {
        await app.AddClientCert({ host_pattern: certPattern.trim(), cert_pem: certPEM, key_pem: keyPEM })
      }
      const updated = app.GetClientCerts ? (await app.GetClientCerts()) || [] : [...certs, { host_pattern: certPattern.trim(), cert_pem: certPEM }]
      setCerts(updated)
      setCertPattern('')
      setCertPEM('')
      setKeyPEM('')
      toast('mTLS client certificate installed', 'success')
    } catch (e) {
      toast(`Invalid mTLS certificate: ${e}`, 'error')
    }
  }

  const handleRemoveCert = async (pattern: string) => {
    try {
      const app = getFidelityApp()
      if (app.RemoveClientCert) await app.RemoveClientCert(pattern)
      setCerts((prev) => prev.filter((c) => c.host_pattern !== pattern))
      toast('mTLS client certificate removed', 'info')
    } catch (e) {
      toast(`Remove failed: ${e}`, 'error')
    }
  }

  return (
    <section className="bg-burp-panel border border-burp-border rounded-lg p-4 space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-burp-text-bright flex items-center gap-1.5">
            <Globe size={14} className="text-burp-accent" />
            Network Fidelity (Invisible Proxy, Hostname Overrides & mTLS)
          </h3>
          <p className="text-xs text-burp-text-muted mt-0.5">
            Transparently intercept non-proxy-aware clients, override DNS per host, and present per-host mTLS client certificates.
          </p>
        </div>
        <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
          <input type="checkbox" checked={invisible} onChange={() => void toggleInvisible()} className="accent-burp-accent" />
          Invisible Proxy Mode
        </label>
      </div>

      {/* Hostname Overrides */}
      <div className="space-y-2 border-t border-burp-border pt-3">
        <div className="text-xs font-medium text-burp-text-bright">Hostname Resolution Overrides (in-app /etc/hosts)</div>
        <div className="flex gap-2">
          <input value={newHost} onChange={(e) => setNewHost(e.target.value)} placeholder="api.target.com" className="burp-input text-xs font-mono flex-1" />
          <input value={newTarget} onChange={(e) => setNewTarget(e.target.value)} placeholder="10.0.0.5 or 127.0.0.1:8443" className="burp-input text-xs font-mono flex-1" />
          <button onClick={() => void addOverride()} disabled={!overridesLoaded || overrideBusy} className="burp-btn-accent text-xs py-1 px-2.5 flex items-center gap-1 disabled:opacity-40">
            <Plus size={11} /> Add
          </button>
        </div>
        {overrides.length > 0 && (
          <div className="space-y-1">
            {overrides.map((o) => (
              <div key={o.host} className="flex items-center justify-between px-2.5 py-1 bg-burp-bg border border-burp-border rounded text-xs font-mono">
                <span><span className="text-burp-accent">{o.host}</span> → {o.target}</span>
                <button onClick={() => void removeOverride(o.host)} disabled={!overridesLoaded || overrideBusy} className="text-burp-text-muted hover:text-red-400 disabled:opacity-40">
                  <Trash2 size={11} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Per-Host mTLS Client Certificates */}
      <div className="space-y-2 border-t border-burp-border pt-3">
        <div className="text-xs font-medium text-burp-text-bright flex items-center gap-1">
          <Shield size={12} className="text-burp-accent" /> Per-Host mTLS Client Certificates
        </div>
        <input value={certPattern} onChange={(e) => setCertPattern(e.target.value)} placeholder="Host pattern (e.g. api.target.com or *.internal.corp)" className="burp-input text-xs font-mono w-full" />
        <div className="grid grid-cols-2 gap-2">
          <textarea value={certPEM} onChange={(e) => setCertPEM(e.target.value)} rows={3} placeholder="-----BEGIN CERTIFICATE-----" className="burp-input text-[11px] font-mono resize-none" />
          <textarea value={keyPEM} onChange={(e) => setKeyPEM(e.target.value)} rows={3} placeholder="-----BEGIN PRIVATE KEY-----" className="burp-input text-[11px] font-mono resize-none" />
        </div>
        <button onClick={() => void handleAddCert()} className="burp-btn text-xs py-1 px-3 flex items-center gap-1">
          <Plus size={11} /> Install Client Cert
        </button>
        {certs.length > 0 && (
          <div className="space-y-1">
            {certs.map((c) => (
              <div key={c.host_pattern} className="flex items-center justify-between px-2.5 py-1 bg-burp-bg border border-burp-border rounded text-xs font-mono">
                <span>{c.host_pattern}</span>
                <button onClick={() => void handleRemoveCert(c.host_pattern)} className="text-burp-text-muted hover:text-red-400">
                  <Trash2 size={11} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  )
}
