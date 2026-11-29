import { useEffect, useMemo, useState } from 'react'
import { useScannerStore } from '../../store/scannerStore'
import { useProxyStore } from '../../store/proxyStore'
import { useNavigationStore } from '../../store/navigationStore'

export function StatusBar() {
  const { status } = useProxyStore()
  const { findings, passiveScanEnabled, togglePassiveScan, autoFuzzEnabled, toggleAutoFuzz } = useScannerStore()
  const navigateTo = useNavigationStore((s) => s.navigateTo)
  const [version, setVersion] = useState('')

  useEffect(() => {
    const get = (window as any).go?.main?.App?.GetVersion
    if (typeof get !== 'function') return
    Promise.resolve(get()).then((v: unknown) => { if (typeof v === 'string') setVersion(v) }).catch(() => {})
  }, [])

  const findingCounts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const f of findings) {
      const sev = f.severity.toLowerCase() as keyof typeof c
      if (sev in c) c[sev]++
    }
    return c
  }, [findings])

  const totalFindings = findings.length

  return (
    <div className="flex items-center h-6 bg-burp-sidebar border-t border-burp-border px-3 gap-4 text-xs text-burp-text-muted shrink-0">
      <span className="font-mono">
        Proxy:{' '}
        <span className="text-burp-text">{status?.addr}:{status?.port}</span>
      </span>

      <div className="w-px h-3 bg-burp-border" />

      <span>
        Requests:{' '}
        <span className="text-burp-text font-mono">{status?.request_count?.toLocaleString() ?? '0'}</span>
      </span>

      <div className="w-px h-3 bg-burp-border" />

      <button
        onClick={() => navigateTo('scanner')}
        className="flex items-center gap-1.5 hover:text-burp-text transition-colors cursor-pointer"
        title="Click to open Scanner findings"
      >
        Findings:
        {findingCounts.critical > 0 && (
          <span className="text-red-400 font-semibold font-mono">{findingCounts.critical} Crit</span>
        )}
        {findingCounts.high > 0 && (
          <span className="text-orange-400 font-semibold font-mono">{findingCounts.high} High</span>
        )}
        {findingCounts.medium > 0 && (
          <span className="text-yellow-400 font-semibold font-mono">{findingCounts.medium} Med</span>
        )}
        {findingCounts.low > 0 && (
          <span className="text-blue-400 font-mono">{findingCounts.low} Low</span>
        )}
        {totalFindings === 0 && <span className="text-burp-text-muted font-mono">0</span>}
      </button>

      <div className="w-px h-3 bg-burp-border" />

      <label className="flex items-center gap-1.5 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={passiveScanEnabled}
          onChange={(e) => togglePassiveScan(e.target.checked)}
          className="w-3 h-3 accent-burp-accent"
        />
        <span>Passive Scan</span>
      </label>

      <div className="w-px h-3 bg-burp-border" />

      <label className="flex items-center gap-1.5 cursor-pointer select-none">
        <input
          type="checkbox"
          checked={autoFuzzEnabled}
          onChange={(e) => toggleAutoFuzz(e.target.checked)}
          className="w-3 h-3 accent-burp-accent"
        />
        <span>Auto Fuzz</span>
      </label>

      <div className="flex-1" />

      <span className="text-burp-text-muted">pry{version ? ` ${version.startsWith('v') ? version : `v${version}`}` : ''}</span>
    </div>
  )
}
