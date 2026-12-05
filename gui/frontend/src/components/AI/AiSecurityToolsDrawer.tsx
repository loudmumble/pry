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
  const toast = useToastStore((s) => s.addToast)

  const [tool, setTool] = useState<'traffic' | 'chains' | 'payloads' | 'waf' | 'remediation' | 'traces'>('traffic')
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
        const mapped = findings.slice(0, 20).map((f) => ({
          name: f.check_name,
          severity: f.severity,
          url: f.url,
          description: f.description,
        }))
        res = await app.AiDiscoverChains(selectedProvider, { target_url: targetUrl, findings: mapped })
      } else if (tool === 'payloads') {
        if (!app.AiGeneratePayloads) throw new Error('AiGeneratePayloads unavailable')
        res = await app.AiGeneratePayloads(selectedProvider, {
          vuln_type: vulnType,
          url: targetUrl,
          parameter: payloadInput || 'q',
          count: 15,
        })
      } else if (tool === 'waf') {
        if (!app.AiGenerateWAFBypasses) throw new Error('AiGenerateWAFBypasses unavailable')
        res = await app.AiGenerateWAFBypasses(selectedProvider, {
          waf_name: wafName,
          vuln_type: vulnType,
          blocked_payload: payloadInput || '<script>alert(1)</script>',
        })
      } else if (tool === 'remediation') {
        if (!app.AiGenerateRemediation) throw new Error('AiGenerateRemediation unavailable')
        res = await app.AiGenerateRemediation(selectedProvider, {
          vuln_type: vulnType,
          url: targetUrl,
          description: payloadInput || `${vulnType} vulnerability`,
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
          ['payloads', 'Payloads', <Terminal key="p" size={10} />],
          ['waf', 'WAF Bypass', <Shield key="w" size={10} />],
          ['remediation', 'Remediation', <Wrench key="r" size={10} />],
          ['traces', 'Traces', <FileText key="tr" size={10} />],
        ] as const).map(([id, label, icon]) => (
          <button
            key={id}
            onClick={() => { setTool(id); setOutput('') }}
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
        {(tool === 'payloads' || tool === 'waf' || tool === 'remediation') && (
          <input
            value={vulnType}
            onChange={(e) => setVulnType(e.target.value)}
            placeholder="Vuln type (xss, sqli, ssrf...)"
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
        {(tool === 'payloads' || tool === 'waf' || tool === 'remediation') && (
          <input
            value={payloadInput}
            onChange={(e) => setPayloadInput(e.target.value)}
            placeholder={tool === 'payloads' ? 'Parameter name' : tool === 'waf' ? 'Blocked payload' : 'Finding description'}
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
