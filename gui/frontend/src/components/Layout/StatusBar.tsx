import { useScannerStore } from '../../store/scannerStore'
import { useProxyStore } from '../../store/proxyStore'

export function StatusBar() {
  const { status } = useProxyStore()
  const { passiveScanEnabled, togglePassiveScan, autoFuzzEnabled, toggleAutoFuzz } = useScannerStore()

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

      <span className="text-burp-text-muted">pry v1.0.0</span>
    </div>
  )
}
