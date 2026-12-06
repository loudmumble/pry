import { useState } from 'react'
import { Sparkles, Link2, Shield, Terminal, Wrench, Activity, FileText, X } from 'lucide-react'
import { useAiStore } from '../../store/aiStore'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'

type AiActionApp = {
  AiDiscoverChains?: (provider: string, cc: Record<string, unknown>) => Promise<unknown>
  AiTriageFinding?: (provider: string, tc: Record<string, unknown>) => Promise<unknown>
  AiGeneratePayloads?: (provider: string, pctx: Record<string, unknown>) => Promise<string[]>
  AiGenerateWAFBypasses?: (provider: string, wc: Record<string, unknown>) => Promise<unknown>
  AiGenerateRemediation?: (provider: string, rc: Record<string, unknown>) => Promise<unknown>
  AiAnalyzeTraffic?: () => Promise<unknown>
  AiListTraces?: () => Promise<unknown[]>
}

function getAiActionsApp(): AiActionApp {
  const w = window as unknown as { go?: { main?: { App?: AiActionApp } } }
  return w.go?.main?.App ?? {}
}

export function AiSecurityToolsDrawer({ onClose }: { onClose: () => void }) {
  const selectedProvider = useAiStore((s) => s.selectedProvider)
  const findings = useScannerStore((s) => s.findings)
  const selectedFinding = useScannerStore((s) => s.selectedFinding)
  const toast = useToastStore((s) => s.addToast)

  const [tool, setTool] = useState<'traffic' | 'chains' | 'triage' | 'payloads' | 'waf' | 'remediation' | 'traces'>('traffic')
  const [targetUrl, setTargetUrl] = useState('')
  const [vulnType, setVulnType] = useState('xss')
  const [payloadInput, setPayloadInput] = useState('')
  const [wafName, setWafName] = useState('Cloudflare')
  const [output, setOutput] = useState('')
  const [loading, setLoading] = useState(false)

  const run = async () => {
    const app = getAiActionsApp()
    setLoading(true)
    setOutput('')
    try {
      let res: unknown
      if (tool === 'traffic') {
        if (!app.AiAnalyzeTraffic) throw new Error('AiAnalyzeTraffic unavailable')
        res = await app.AiAnalyzeTraffic()
      } else if (tool === 'chains') {
        if (!app.AiDiscoverChains) throw new Error('AiDiscoverChains unavailable')
        const hostMap: Record<string, string[]> = {}
        const list = findings.slice(0, 20)
        for (const f of list) {
          try {
            const u = new URL(f.url)
            hostMap[u.host] = Array.from(new Set([...(hostMap[u.host] || []), u.pathname]))
          } catch {
            // ignore non-URL entries
          }
        }
        if (targetUrl.trim()) {
          try {
            const u = new URL(targetUrl.trim())
            hostMap[u.host] = Array.from(new Set([...(hostMap[u.host] || []), u.pathname]))
          } catch {
            hostMap[targetUrl.trim()] = hostMap[targetUrl.trim()] || ['/']
          }
        }
        res = await app.AiDiscoverChains(selectedProvider, {
          findings: list,
          host_map: hostMap,
        })
      } else if (tool === 'triage') {
        if (!app.AiTriageFinding) throw new Error('AiTriageFinding unavailable')
        const hasManualInput = Boolean(payloadInput.trim() || targetUrl.trim())
        const f = (!hasManualInput && selectedFinding) ? selectedFinding : {
          check_name: vulnType.trim() || 'manual-check',
          severity: 'Medium',
          url: targetUrl.trim(),
          description: payloadInput.trim() || `${vulnType.trim() || 'manual'} finding`,
        }
        res = await app.AiTriageFinding(selectedProvider, {
          finding: f,
          tech_stack: [],
          auth_mechanism: '',
          related_urls: targetUrl.trim() ? [targetUrl.trim()] : [],
        })
      } else if (tool === 'payloads') {
        if (!app.AiGeneratePayloads) throw new Error('AiGeneratePayloads unavailable')
        res = await app.AiGeneratePayloads(selectedProvider, {
          vuln_type: vulnType,
          target_url: targetUrl.trim(),
          parameter: payloadInput || 'q',
        })
      } else if (tool === 'waf') {
        if (!app.AiGenerateWAFBypasses) throw new Error('AiGenerateWAFBypasses unavailable')
        res = await app.AiGenerateWAFBypasses(selectedProvider, {
          waf_product: wafName,
          vuln_type: vulnType,
          target_url: targetUrl.trim(),
          blocked_payload: payloadInput || 'test-canary',
        })
      } else if (tool === 'remediation') {
        if (!app.AiGenerateRemediation) throw new Error('AiGenerateRemediation unavailable')
        const f = selectedFinding || {
          check_name: vulnType || 'vulnerability',
          severity: 'Medium',
          url: targetUrl.trim(),
          description: payloadInput || `${vulnType} finding`,
        }
        res = await app.AiGenerateRemediation(selectedProvider, {
          finding: f,
          detected_framework: '',
          detected_language: '',
        })
      } else {
        if (!app.AiListTraces) throw new Error('AiListTraces unavailable')
        res = await app.AiListTraces()
      }
      setOutput(typeof res === 'string' ? res : JSON.stringify(res, null, 2))
      toast('AI security tool complete', 'success')
    } catch (e) {
      setOutput(`Error: ${e}`)
      toast(`AI tool failed: ${e}`, 'error')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="border-b border-burp-border bg-burp-sidebar p-3 space-y-2 shrink-0">
      <div className="flex items-center gap-1.5 flex-wrap">
        <Sparkles size={13} className="text-burp-accent" />
        <span className="text-xs font-semibold text-burp-text-bright mr-2">AI Security Tools</span>
        {([
          ['traffic', 'Traffic Intel', <Activity key="t" size={10} />],
          ['chains', 'Attack Chains', <Link2 key="c" size={10} />],
          ['triage', 'Triage', <Sparkles key="tg" size={10} />],
          ['payloads', 'Payloads', <Terminal key="p" size={10} />],
          ['waf', 'WAF Bypass', <Shield key="w" size={10} />],
          ['remediation', 'Remediation', <Wrench key="r" size={10} />],
          ['traces', 'Traces', <FileText key="tr" size={10} />],
        ] as const).map(([id, label, icon]) => (
          <button
            key={id}
            onClick={() => {
              if (id !== tool) {
                setTool(id)
                setPayloadInput('')
                setOutput('')
              }
            }}
            className={`px-2 py-0.5 rounded text-[11px] flex items-center gap-1 border ${
              tool === id
                ? 'bg-burp-accent text-white border-burp-accent'
                : 'bg-burp-panel text-burp-text-muted border-burp-border hover:text-burp-text'
            }`}
          >
            {icon} {label}
          </button>
        ))}
        <button onClick={onClose} className="ml-auto text-burp-text-muted hover:text-burp-text" title="Close">
          <X size={13} />
        </button>
      </div>

      <div className="flex items-center gap-2 flex-wrap">
        {tool !== 'traffic' && tool !== 'traces' && (
          <input
            value={targetUrl}
            onChange={(e) => setTargetUrl(e.target.value)}
            placeholder="Target URL (optional)"
            className="burp-input text-xs font-mono flex-1 min-w-[160px]"
          />
        )}
        {(tool === 'payloads' || tool === 'waf' || tool === 'remediation' || tool === 'triage') && (
          <input
            value={vulnType}
            onChange={(e) => setVulnType(e.target.value)}
            placeholder="Check type (xss, sqli, ssrf...)"
            className="burp-input text-xs w-36"
          />
        )}
        {tool === 'waf' && (
          <input
            value={wafName}
            onChange={(e) => setWafName(e.target.value)}
            placeholder="WAF (Cloudflare, AWS WAF...)"
            className="burp-input text-xs w-36"
          />
        )}
        {(tool === 'payloads' || tool === 'waf' || tool === 'remediation' || tool === 'triage') && (
          <input
            value={payloadInput}
            onChange={(e) => setPayloadInput(e.target.value)}
            placeholder={tool === 'payloads' ? 'Parameter name' : tool === 'waf' ? 'Blocked input' : 'Finding description'}
            className="burp-input text-xs font-mono flex-1 min-w-[160px]"
          />
        )}
        <button
          onClick={run}
          disabled={loading}
          className="burp-btn-accent text-xs py-1 px-3 disabled:opacity-50"
        >
          {loading ? 'Running…' : 'Run'}
        </button>
      </div>

      {output && (
        <pre className="max-h-48 overflow-auto bg-burp-bg border border-burp-border rounded p-2 text-[11px] font-mono text-burp-text whitespace-pre-wrap">
          {output}
        </pre>
      )}
    </div>
  )
}
