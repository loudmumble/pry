import { useState, useEffect, useRef } from 'react'
import clsx from 'clsx'
import { Globe, Play, Square, Search } from 'lucide-react'
import { useReconStore } from '../../store/reconStore'
import { useToastStore } from '../../store/toastStore'

function TechBadge({ tech }: { tech: string }) {
  return <span className="text-[9px] px-1 py-0.5 rounded bg-burp-accent/10 text-burp-accent border border-burp-accent/20">{tech}</span>
}

function StatusCodeBadge({ code }: { code: number }) {
  const color = code >= 200 && code < 300 ? 'text-green-400'
    : code >= 300 && code < 400 ? 'text-blue-400'
    : code >= 400 && code < 500 ? 'text-yellow-400'
    : code >= 500 ? 'text-red-400'
    : 'text-burp-text-muted'
  return <span className={clsx('font-mono text-xs font-bold', color)}>{code}</span>
}

export function ReconPanel() {
  const { running, domain, result, subdomains, setDomain, startRecon, stopRecon, subscribe } = useReconStore()
  const toast = useToastStore((s) => s.addToast)
  const scrollRef = useRef<HTMLDivElement>(null)
  const [subdomainEnum, setSubdomainEnum] = useState(true)
  const [techDetect, setTechDetect] = useState(true)
  const [concurrency, setConcurrency] = useState(10)

  // Recon Wails event subscriptions are kept alive globally in App.tsx so
  // switching tabs mid-recon never drops subdomain or completion events.
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight
  }, [subdomains])

  const handleStart = async () => {
    if (!domain.trim()) { toast('Enter a domain', 'warn'); return }
    let d = domain.trim()
    if (!d.startsWith('http://') && !d.startsWith('https://')) {
      d = d.replace(/\/+$/, '')
      setDomain(d)
    }
    await startRecon(d, subdomainEnum, techDetect, concurrency)
    toast('Recon started', 'success')
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0">
        <Globe size={14} className="text-burp-accent shrink-0" />
        <input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" className="burp-input flex-1 text-xs font-mono" disabled={running} onKeyDown={(e) => e.key === 'Enter' && handleStart()} />
        <label className="flex items-center gap-1 text-[10px] text-burp-text cursor-pointer">
          <input type="checkbox" checked={subdomainEnum} onChange={(e) => setSubdomainEnum(e.target.checked)} disabled={running} className="accent-burp-accent" />
          Subdomains
        </label>
        <label className="flex items-center gap-1 text-[10px] text-burp-text cursor-pointer">
          <input type="checkbox" checked={techDetect} onChange={(e) => setTechDetect(e.target.checked)} disabled={running} className="accent-burp-accent" />
          Tech Detect
        </label>
        <input type="number" value={concurrency} onChange={(e) => setConcurrency(Number(e.target.value))} className="burp-input text-[10px] w-14" min={1} max={50} disabled={running} title="Concurrency" />
        {running ? (
          <button
            onClick={() => { void stopRecon(); toast('Recon stopped', 'info') }}
            className="burp-btn text-xs text-red-400 hover:bg-red-900/30 flex items-center gap-1"
            title="Stop active recon"
          >
            <Square size={10} /> Stop
          </button>
        ) : (
          <button onClick={handleStart} className="burp-btn-accent text-xs flex items-center gap-1"><Play size={10} /> Start Recon</button>
        )}
      </div>

      {result?.error && (
        <div className="px-3 py-2 bg-red-900/30 border-b border-red-800/50 text-xs text-red-300">{result.error}</div>
      )}

      {result && !result.error && (
        <div className="flex flex-wrap justify-center gap-4 px-3 py-2 border-b border-burp-border bg-burp-panel text-center text-xs">
          <div><span className="text-burp-text-muted">Subdomains:</span> <span className="text-burp-accent font-bold">{result.subdomains.length}</span></div>
          <div><span className="text-burp-text-muted">Live Hosts:</span> <span className="text-green-400 font-bold">{result.live_hosts.length}</span></div>
          <div><span className="text-burp-text-muted">Duration:</span> <span className="font-bold">{(result.duration_ms / 1000).toFixed(1)}s</span></div>
        </div>
      )}

      <div className="flex-1 min-h-0 overflow-y-auto" ref={scrollRef}>
        {subdomains.length > 0 && !result && (
          <div className="p-2 space-y-0.5">
            <div className="text-[10px] text-burp-text-muted px-2 py-1 font-semibold">Discovered Subdomains</div>
            {subdomains.map((sub, i) => (
              <div key={i} className="flex items-center gap-2 px-2 py-0.5 text-xs font-mono text-burp-text hover:bg-burp-panel">
                <Globe size={10} className="text-burp-accent shrink-0" />
                {sub}
              </div>
            ))}
          </div>
        )}

        {result && result.live_hosts.length > 0 && (
          <div className="p-2">
            <div className="text-[10px] text-burp-text-muted px-2 py-1 font-semibold">Live Hosts</div>
            <div className="border border-burp-border rounded overflow-hidden">
              <table className="w-full text-xs">
                <thead className="bg-burp-sidebar">
                  <tr>
                    <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Status</th>
                    <th className="text-left px-2 py-1 text-burp-text-muted font-medium">URL</th>
                    <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Title</th>
                    <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Server</th>
                    <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Technologies</th>
                  </tr>
                </thead>
                <tbody>
                  {result.live_hosts.map((host, i) => (
                    <tr key={i} className="border-t border-burp-border hover:bg-burp-panel">
                      <td className="px-2 py-1"><StatusCodeBadge code={host.status_code} /></td>
                      <td className="px-2 py-1 font-mono text-burp-text truncate max-w-[200px]">{host.url}</td>
                      <td className="px-2 py-1 text-burp-text-muted truncate max-w-[150px]">{host.title || '—'}</td>
                      <td className="px-2 py-1 text-burp-text-muted">{host.server || '—'}</td>
                      <td className="px-2 py-1 flex flex-wrap gap-0.5">
                        {(host.technologies || []).slice(0, 4).map(tech => <TechBadge key={tech} tech={tech} />)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {result && result.subdomains.length > 0 && (
          <div className="p-2">
            <div className="text-[10px] text-burp-text-muted px-2 py-1 font-semibold">All Subdomains ({result.subdomains.length})</div>
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-1">
              {result.subdomains.map((sub, i) => (
                <div key={i} className="flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono text-burp-text hover:bg-burp-panel rounded">
                  <Globe size={8} className="text-burp-accent shrink-0" />
                  <span className="truncate">{sub}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {!running && !result && subdomains.length === 0 && (
          <div className="flex flex-col items-center justify-center h-full text-burp-text-muted">
            <Search size={32} className="mb-2 opacity-30" />
            <p className="text-sm">Enter a domain and start recon</p>
            <p className="text-[10px] mt-1">Subdomain enumeration + live host probing + tech fingerprinting</p>
          </div>
        )}
      </div>
    </div>
  )
}
