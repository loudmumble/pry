import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import { Search, ScanSearch, ExternalLink, FileCode, ChevronRight } from 'lucide-react'
import { useScannerStore } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { SeverityBadge } from '../Common/SeverityBadge'
import { Modal } from '../Common/Modal'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import {
  clipboardSection, sep, copyAsSubmenu, sendToSection, openInBrowserItem,
} from '../../utils/contextMenuItems'
import { scanner } from '../../../wailsjs/go/models'

const severities = ['all', 'critical', 'high', 'medium', 'low', 'info']

const allCategories = [
  'xss', 'sqli', 'traversal', 'cmdi', 'redirect', 'ssti', 'header', 'cors',
  'info', 'ssrf', 'xxe', 'authz', 'misconfig', 'csrf', 'cache', 'smuggling',
  'jwt', 'ratelimit', 'graphql', 'nosqli', 'injection', 'rce', 'upload',
  'transform', 'idor', 'passive',
]

export function ScannerTool() {
  const {
    findings,
    passiveScanEnabled,
    togglePassiveScan,
    selectedFinding,
    setSelectedFinding,
    severityFilter,
    setSeverityFilter,
    scanURL,
    scanning,
    profiles,
    selectedProfile,
    setSelectedProfile,
    fetchProfiles,
    scanWithProfile,
  } = useScannerStore()

  const [scanUrlInput, setScanUrlInput] = useState('')
  const [showScanModal, setShowScanModal] = useState(false)
  const [scanConcurrency, setScanConcurrency] = useState(4)
  const [scanTimeout, setScanTimeout] = useState(10)
  const [scanFollowRedirect, setScanFollowRedirect] = useState(true)
  const [scanMaxRedirects, setScanMaxRedirects] = useState(5)
  const [scanUserAgent, setScanUserAgent] = useState('Proteus/1.0 Security Scanner')
  const [scanRateLimit, setScanRateLimit] = useState(0)
  const [scanVerifyTLS, setScanVerifyTLS] = useState(false)
  const [scanCustomHeaders, setScanCustomHeaders] = useState('')
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [exportFormat, setExportFormat] = useState<'html' | 'json' | 'csv'>('html')
  const [enabledCategories, setEnabledCategories] = useState<string[]>([...allCategories])
  const [extensionsEnabled, setExtensionsEnabled] = useState(true)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; finding: scanner.Finding } | null>(null)

  const getFindingContextItems = useCallback((finding: scanner.Finding): ContextMenuItem[] => {
    const rawReq = `GET ${(() => { try { return new URL(finding.url).pathname } catch { return '/' } })()} HTTP/1.1\r\nHost: ${(() => { try { return new URL(finding.url).host } catch { return '' } })()}\r\n\r\n`
    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu('GET', finding.url),
      sep(),
      ...sendToSection(rawReq, finding.url, 'GET'),
      sep(),
      openInBrowserItem(finding.url),
    ]
  }, [])

  useEffect(() => {
    fetchProfiles()
  }, [fetchProfiles])

  const filteredFindings =
    severityFilter === 'all'
      ? findings
      : findings.filter((f) => f.severity.toLowerCase() === severityFilter)

  const countBySeverity = (sev: string) =>
    findings.filter((f) => f.severity.toLowerCase() === sev).length

  const handleScan = async () => {
    if (!scanUrlInput.trim()) return
    if (selectedProfile) {
      await scanWithProfile(scanUrlInput.trim(), selectedProfile)
    } else {
      await scanURL(scanUrlInput.trim())
    }
    setShowScanModal(false)
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        {/* Severity chips */}
        <div className="flex items-center gap-1">
          {severities.map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={clsx(
                'px-2.5 py-0.5 rounded-full text-xs font-medium transition-all capitalize',
                severityFilter === sev
                  ? 'bg-burp-accent text-white'
                  : 'bg-burp-selected text-burp-text-muted hover:text-burp-text border border-burp-border'
              )}
            >
              {sev === 'all' ? `All (${findings.length})` : `${sev} (${countBySeverity(sev)})`}
            </button>
          ))}
        </div>

        <div className="flex-1" />

        <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
          <input
            type="checkbox"
            checked={passiveScanEnabled}
            onChange={(e) => togglePassiveScan(e.target.checked)}
            className="accent-burp-accent"
          />
          Passive Scan
        </label>

        <div className="flex items-center gap-1">
          <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value as 'html' | 'json' | 'csv')} className="burp-input text-xs py-1">
            <option value="html">HTML</option>
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
          </select>
          <button
            onClick={async () => {
              try {
                const w = window as unknown as { go: { main: { App: { ExportReport: (fmt: string) => Promise<string> } } } }
                const path = await w.go.main.App.ExportReport(exportFormat)
                if (path) {
                  useToastStore.getState().addToast(`Report exported to ${path}`, 'success')
                }
              } catch (e) {
                useToastStore.getState().addToast(`Export failed: ${e}`, 'error')
              }
            }}
            disabled={findings.length === 0}
            className="burp-btn flex items-center gap-1.5 text-xs py-1"
          >
            <FileCode size={12} />
            Export
          </button>
        </div>

        <button
          onClick={() => setShowScanModal(true)}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1"
        >
          <ScanSearch size={12} />
          Scan URL
        </button>
      </div>

      {/* Split: findings list + detail */}
      <div className="flex-1 min-h-0">
        <SplitPane defaultSizes={[45, 55]}>
          {/* Findings list */}
          <div className="h-full flex flex-col">
            <div className="section-header">
              Findings — {filteredFindings.length}
            </div>
            <div className="flex-1 overflow-y-auto">
              <table className="w-full text-xs border-collapse">
                <thead className="sticky top-0 z-10 bg-burp-sidebar">
                  <tr>
                    <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Severity</th>
                    <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Issue</th>
                    <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Host</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.map((finding, i) => (
                    <tr
                      key={i}
                      className={clsx(
                        'border-b border-burp-border/30 cursor-pointer transition-colors hover:bg-burp-selected/60',
                        selectedFinding === finding && 'bg-burp-selected border-l-2 border-l-burp-accent'
                      )}
                      onClick={() => setSelectedFinding(finding)}
                      onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY, finding }) }}
                    >
                      <td className="px-3 py-1.5">
                        <SeverityBadge severity={finding.severity} />
                      </td>
                      <td className="px-3 py-1.5 text-burp-text truncate max-w-[200px]">
                        {finding.check_name}
                      </td>
                      <td className="px-3 py-1.5 text-burp-text-muted truncate max-w-[150px] font-mono">
                        {(() => {
                          try { return new URL(finding.url).hostname } catch { return finding.url }
                        })()}
                      </td>
                    </tr>
                  ))}
                  {filteredFindings.length === 0 && (
                    <tr>
                      <td colSpan={3} className="text-center py-8 text-burp-text-muted">
                        {scanning ? (
                          <div className="flex flex-col items-center gap-2">
                            <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                            Scanning...
                          </div>
                        ) : (
                          'No findings yet. Enable passive scan or scan a URL.'
                        )}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Finding detail */}
          <div className="h-full flex flex-col">
            {selectedFinding ? (
              <FindingDetail finding={selectedFinding} />
            ) : (
              <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                Select a finding to view details
              </div>
            )}
          </div>
        </SplitPane>
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getFindingContextItems(contextMenu.finding)}
          onClose={() => setContextMenu(null)}
        />
      )}

      {/* Scan URL modal */}
      <Modal isOpen={showScanModal} onClose={() => setShowScanModal(false)} title="Configure Scan">
        <div className="space-y-3 max-h-[70vh] overflow-y-auto">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Target URL</label>
            <input
              value={scanUrlInput}
              onChange={(e) => setScanUrlInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && handleScan()}
              placeholder="https://example.com"
              className="burp-input w-full text-xs"
              autoFocus
            />
          </div>

          {profiles.length > 0 && (
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Scan Profile</label>
              <select
                value={selectedProfile ?? ''}
                onChange={(e) => setSelectedProfile(e.target.value || null)}
                className="burp-input w-full text-xs"
              >
                <option value="">Default — all {147} checks</option>
                {profiles.map((p) => (
                  <option key={p.Name} value={p.Name}>{p.Name}{p.Description ? ` — ${p.Description}` : ''}</option>
                ))}
              </select>
              {selectedProfile && (
                <p className="text-[10px] text-burp-text-muted mt-0.5">
                  {profiles.find((p) => p.Name === selectedProfile)?.Description ?? ''}
                </p>
              )}
            </div>
          )}

          <details className="group">
            <summary className="text-xs font-semibold text-burp-text-bright cursor-pointer flex items-center gap-1">
              <ChevronRight size={12} className="group-open:rotate-90 transition-transform" />
              Check Categories ({enabledCategories.length}/{allCategories.length})
            </summary>
            <div className="grid grid-cols-3 gap-1 mt-2 pl-4">
              {allCategories.map(cat => (
                <label key={cat} className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enabledCategories.includes(cat)}
                    onChange={() =>
                      setEnabledCategories(prev =>
                        prev.includes(cat) ? prev.filter(c => c !== cat) : [...prev, cat]
                      )
                    }
                    className="accent-burp-accent"
                  />
                  {cat}
                </label>
              ))}
            </div>
            <div className="flex gap-2 mt-2 pl-4">
              <button onClick={() => setEnabledCategories([...allCategories])} className="text-[10px] text-burp-accent hover:underline">Select All</button>
              <button onClick={() => setEnabledCategories([])} className="text-[10px] text-burp-accent hover:underline">Deselect All</button>
            </div>
          </details>

          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={extensionsEnabled}
              onChange={(e) => setExtensionsEnabled(e.target.checked)}
              className="accent-burp-accent"
            />
            Run BChecks + JS extensions during scan
          </label>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Concurrency</label>
              <div className="flex items-center gap-2">
                <input type="range" min={1} max={20} value={scanConcurrency} onChange={(e) => setScanConcurrency(Number(e.target.value))} className="flex-1 accent-burp-accent" />
                <span className="text-xs font-mono text-burp-text-bright w-6 text-right">{scanConcurrency}</span>
              </div>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Timeout (seconds)</label>
              <input type="number" min={1} max={120} value={scanTimeout} onChange={(e) => setScanTimeout(Number(e.target.value))} className="burp-input w-full text-xs" />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
              <input type="checkbox" checked={scanFollowRedirect} onChange={(e) => setScanFollowRedirect(e.target.checked)} className="accent-burp-accent" />
              Follow redirects
              {scanFollowRedirect && (
                <input type="number" min={1} max={20} value={scanMaxRedirects} onChange={(e) => setScanMaxRedirects(Number(e.target.value))} className="burp-input w-12 text-xs ml-auto" title="Max redirects" />
              )}
            </label>
            <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
              <input type="checkbox" checked={scanVerifyTLS} onChange={(e) => setScanVerifyTLS(e.target.checked)} className="accent-burp-accent" />
              Verify TLS certificates
            </label>
          </div>

          <button
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="text-xs text-burp-accent hover:text-burp-text-bright transition-colors flex items-center gap-1"
          >
            {showAdvanced ? '▾' : '▸'} Advanced Options
          </button>

          {showAdvanced && (
            <div className="space-y-3 pl-2 border-l-2 border-burp-accent/30">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">User-Agent</label>
                <input value={scanUserAgent} onChange={(e) => setScanUserAgent(e.target.value)} className="burp-input w-full text-xs" />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Rate Limit (req/sec, 0 = unlimited)</label>
                <input type="number" min={0} max={100} value={scanRateLimit} onChange={(e) => setScanRateLimit(Number(e.target.value))} className="burp-input w-32 text-xs" />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Custom Headers (one per line, Name: Value)</label>
                <textarea
                  value={scanCustomHeaders}
                  onChange={(e) => setScanCustomHeaders(e.target.value)}
                  placeholder={"Authorization: Bearer token123\nX-Custom: value"}
                  className="burp-input w-full text-xs font-mono h-16 resize-y"
                />
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2 border-t border-burp-border">
            <button onClick={() => setShowScanModal(false)} className="burp-btn text-xs py-1.5">Cancel</button>
            <button
              onClick={handleScan}
              disabled={scanning || !scanUrlInput.trim()}
              className="burp-btn-accent text-xs py-1.5 flex items-center gap-1.5 disabled:opacity-60"
            >
              {scanning ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Search size={12} />
              )}
              {selectedProfile ? `Scan (${selectedProfile})` : `Scan (${147} checks)`}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  )
}

function FindingDetail({ finding }: { finding: scanner.Finding }) {
  return (
    <div className="h-full overflow-y-auto p-4 space-y-4">
      <div className="flex items-start justify-between">
        <div>
          <h2 className="text-sm font-semibold text-burp-text-bright">{finding.check_name}</h2>
          <div className="flex items-center gap-3 mt-1">
            <SeverityBadge severity={finding.severity} />
          </div>
        </div>
      </div>

      <div className="space-y-3">
        <div>
          <label className="block text-xs text-burp-text-muted mb-1 font-semibold uppercase tracking-wider">URL</label>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded px-2 py-1 break-all flex-1">
              {finding.url}
            </span>
            <button
              onClick={() => navigator.clipboard.writeText(finding.url)}
              className="burp-btn text-xs py-1 px-2 shrink-0"
            >
              <ExternalLink size={12} />
            </button>
          </div>
        </div>

        {finding.parameter && (
          <div>
            <label className="block text-xs text-burp-text-muted mb-1 font-semibold uppercase tracking-wider">Parameter</label>
            <span className="text-xs font-mono text-burp-accent">{finding.parameter}</span>
          </div>
        )}

        {finding.payload && (
          <div>
            <label className="block text-xs text-burp-text-muted mb-1 font-semibold uppercase tracking-wider">Payload</label>
            <span className="text-xs font-mono text-burp-method-post break-all">{finding.payload}</span>
          </div>
        )}

        <div>
          <label className="block text-xs text-burp-text-muted mb-1 font-semibold uppercase tracking-wider">Description</label>
          <p className="text-xs text-burp-text leading-relaxed">{finding.description}</p>
        </div>

        {finding.evidence && (
          <div>
            <label className="block text-xs text-burp-text-muted mb-1 font-semibold uppercase tracking-wider">Evidence</label>
            <pre className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded p-3 whitespace-pre-wrap break-all max-h-48 overflow-auto">
              {finding.evidence}
            </pre>
          </div>
        )}
      </div>
    </div>
  )
}
