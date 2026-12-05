import { useState } from 'react'
import clsx from 'clsx'
import { Terminal, Play, Square, Check, X, AlertTriangle } from 'lucide-react'
import { useReportStore } from '../../store/reportStore'
import { useToastStore } from '../../store/toastStore'

const PROFILES = ['quick', 'normal', 'deep', 'api', 'passive']
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

function SeverityBadge({ severity }: { severity: string }) {
  const color = severity === 'critical' ? 'text-red-400 border-red-400/40'
    : severity === 'high' ? 'text-orange-400 border-orange-400/40'
    : severity === 'medium' ? 'text-yellow-400 border-yellow-400/40'
    : severity === 'low' ? 'text-blue-400 border-blue-400/40'
    : 'text-burp-text-muted border-burp-border'
  return <span className={clsx('text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border', color)}>{severity}</span>
}

export function CIPanel() {
  const { ciRunning, ciResult, ciError, runCI, stopCI, clearCI } = useReportStore()
  const toast = useToastStore((s) => s.addToast)
  const [targetURL, setTargetURL] = useState('')
  const [profile, setProfile] = useState('normal')
  const [crawl, setCrawl] = useState(true)
  const [depth, setDepth] = useState(2)
  const [authHeader, setAuthHeader] = useState('')
  const [cookie, setCookie] = useState('')
  const [failOn, setFailOn] = useState('')

  const handleRun = async () => {
    if (!targetURL.trim()) { toast('Enter a target URL', 'warn'); return }
    await runCI(targetURL.trim(), profile, crawl, depth, authHeader, cookie, 'json', failOn, '')
    toast('CI scan complete', 'success')
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border bg-burp-panel shrink-0 flex-wrap">
        <Terminal size={14} className="text-burp-accent shrink-0" />
        <input value={targetURL} onChange={(e) => setTargetURL(e.target.value)} placeholder="https://target.com" className="burp-input flex-1 text-xs font-mono min-w-[200px]" disabled={ciRunning} onKeyDown={(e) => e.key === 'Enter' && handleRun()} />
        <select value={profile} onChange={(e) => setProfile(e.target.value)} className="burp-input text-xs w-24" disabled={ciRunning}>
          {PROFILES.map(p => <option key={p} value={p}>{p}</option>)}
        </select>
        <label className="flex items-center gap-1 text-[10px] text-burp-text cursor-pointer">
          <input type="checkbox" checked={crawl} onChange={(e) => setCrawl(e.target.checked)} disabled={ciRunning} className="accent-burp-accent" />
          Crawl
        </label>
        {crawl && <input type="number" value={depth} onChange={(e) => setDepth(Number(e.target.value))} className="burp-input text-[10px] w-12" min={1} max={10} disabled={ciRunning} title="Crawl depth" />}
        <select value={failOn} onChange={(e) => setFailOn(e.target.value)} className="burp-input text-xs w-28" disabled={ciRunning}>
          <option value="">No fail-on</option>
          {SEVERITIES.map(s => <option key={s} value={s}>Fail on {s}+</option>)}
        </select>
        {ciRunning ? (
          <button
            onClick={() => { void stopCI(); toast('CI scan cancelled', 'info') }}
            className="burp-btn text-xs text-red-400 hover:bg-red-900/30 flex items-center gap-1"
            title="Stop active CI scan"
          >
            <Square size={10} /> Stop
          </button>
        ) : (
          <button onClick={handleRun} className="burp-btn-accent text-xs flex items-center gap-1"><Play size={10} /> Run CI</button>
        )}
      </div>

      <div className="flex items-center gap-2 px-3 py-1.5 border-b border-burp-border bg-burp-sidebar shrink-0">
        <input value={authHeader} onChange={(e) => setAuthHeader(e.target.value)} placeholder="Authorization header..." className="burp-input text-[10px] flex-1" disabled={ciRunning} />
        <input value={cookie} onChange={(e) => setCookie(e.target.value)} placeholder="Cookie..." className="burp-input text-[10px] flex-1" disabled={ciRunning} />
      </div>

      {ciError && (
        <div className="px-3 py-2 bg-red-900/30 border-b border-red-800/50 text-xs text-red-300 flex items-center gap-2">
          <X size={12} /> {ciError}
          <button onClick={clearCI} className="ml-auto text-red-400 hover:text-red-300"><X size={10} /></button>
        </div>
      )}

      <div className="flex-1 overflow-y-auto">
        {ciResult && !ciResult.error && (
          <div className="p-4 space-y-4">
            <div className="flex flex-wrap justify-center gap-4 text-center text-xs">
              <div className="bg-burp-panel border border-burp-border rounded p-3">
                <div className="text-burp-text-muted text-[10px] uppercase">Crawled</div>
                <div className="text-xl font-bold text-burp-text-bright font-mono">{ciResult.crawled_urls}</div>
              </div>
              <div className="bg-burp-panel border border-burp-border rounded p-3">
                <div className="text-burp-text-muted text-[10px] uppercase">Findings</div>
                <div className="text-xl font-bold text-burp-text-bright font-mono">{ciResult.total_findings}</div>
              </div>
              <div className="bg-burp-panel border border-burp-border rounded p-3">
                <div className="text-burp-text-muted text-[10px] uppercase">Duration</div>
                <div className="text-xl font-bold text-burp-text-bright font-mono">{(ciResult.duration_ms / 1000).toFixed(1)}s</div>
              </div>
              {ciResult.passed !== undefined && (
                <div className={clsx('border rounded p-3', ciResult.passed ? 'bg-green-900/20 border-green-800/40' : 'bg-red-900/20 border-red-800/40')}>
                  <div className="text-[10px] uppercase">{ciResult.passed ? 'PASSED' : 'FAILED'}</div>
                  <div className="flex items-center gap-1 mt-1">
                    {ciResult.passed ? <Check size={16} className="text-green-400" /> : <AlertTriangle size={16} className="text-red-400" />}
                    <span className={clsx('text-lg font-bold', ciResult.passed ? 'text-green-400' : 'text-red-400')}>
                      {ciResult.fail_count || 0} findings at/above {ciResult.fail_on}
                    </span>
                  </div>
                </div>
              )}
            </div>

            {ciResult.findings.length > 0 && (
              <div>
                <div className="text-[10px] text-burp-text-muted uppercase font-semibold mb-2">Findings</div>
                <div className="border border-burp-border rounded overflow-hidden">
                  <table className="w-full text-xs">
                    <thead className="bg-burp-sidebar">
                      <tr>
                        <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Severity</th>
                        <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Check</th>
                        <th className="text-left px-2 py-1 text-burp-text-muted font-medium">URL</th>
                        <th className="text-left px-2 py-1 text-burp-text-muted font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ciResult.findings.map((f, i) => (
                        <tr key={i} className="border-t border-burp-border hover:bg-burp-panel">
                          <td className="px-2 py-1"><SeverityBadge severity={f.severity} /></td>
                          <td className="px-2 py-1 text-burp-text font-medium">{f.check_name}</td>
                          <td className="px-2 py-1 font-mono text-burp-text-muted truncate max-w-[200px]">{f.url}</td>
                          <td className="px-2 py-1 text-burp-text-muted truncate max-w-[300px]">{f.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {!ciResult && !ciRunning && (
          <div className="flex flex-col items-center justify-center h-full text-burp-text-muted">
            <Terminal size={32} className="mb-2 opacity-30" />
            <p className="text-sm">CI/CD Pipeline Scanner</p>
            <p className="text-[10px] mt-1">Crawl → Scan → Report in one step</p>
            <p className="text-[10px] mt-1">Supports SARIF/JSON output, fail-on thresholds, baseline diffing</p>
          </div>
        )}
      </div>
    </div>
  )
}
