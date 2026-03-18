import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import { Search, ScanSearch, ExternalLink, Send, Copy, Terminal, FileCode, Globe, Shield, ShieldOff, ArrowLeftRight } from 'lucide-react'
import { useScannerStore } from '../../store/scannerStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useComparerStore } from '../../store/comparerStore'
import { useScopeStore } from '../../store/scopeStore'
import { SeverityBadge } from '../Common/SeverityBadge'
import { Modal } from '../Common/Modal'
import { SplitPane } from '../Common/SplitPane'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { copyAsCurl, copyAsPython, copyAsFetch, copyAsWget, copyAsPowershell, writeClipboard } from '../../utils/copyAs'
import { scanner } from '../../../wailsjs/go/models'

const severities = ['all', 'critical', 'high', 'medium', 'low', 'info']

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
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; finding: scanner.Finding } | null>(null)

  const getFindingContextItems = useCallback((finding: scanner.Finding): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const highlight = useNavigationStore.getState().highlightTool
    const { addTab: addRepeaterTab } = useRepeaterStore.getState()
    const { setTemplate: setIntruderTemplate } = useIntruderStore.getState()
    const rawReq = `GET ${(() => { try { return new URL(finding.url).pathname } catch { return '/' } })()} HTTP/1.1\r\nHost: ${(() => { try { return new URL(finding.url).host } catch { return '' } })()}\r\n\r\n`
    return [
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          addRepeaterTab({ rawRequest: rawReq, url: finding.url, method: 'GET' })
          highlight('repeater')
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Intruder',
        icon: <ExternalLink size={12} />,
        action: () => {
          setIntruderTemplate(rawReq)
          highlight('intruder')
          toast('Sent to Intruder', 'success')
        },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(rawReq); highlight('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(finding.url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsCurl('GET', finding.url)); toast('Copied as curl', 'success') },
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => { writeClipboard(copyAsFetch('GET', finding.url)); toast('Copied as fetch', 'success') },
      },
      {
        label: 'Copy as wget',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsWget(finding.url)); toast('Copied as wget', 'success') },
      },
      {
        label: 'Copy as PowerShell',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsPowershell('GET', finding.url)); toast('Copied as PowerShell', 'success') },
      },
      {
        label: 'Copy as Python',
        icon: <FileCode size={12} />,
        action: () => { writeClipboard(copyAsPython('GET', finding.url)); toast('Copied as Python', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Add to scope',
        icon: <Shield size={12} />,
        action: () => {
          useScopeStore.getState().addToScope(finding.url)
          toast('Added to scope', 'success')
        },
      },
      {
        label: 'Exclude from scope',
        icon: <ShieldOff size={12} />,
        action: () => {
          useScopeStore.getState().excludeFromScope(finding.url)
          toast('Excluded from scope', 'success')
        },
      },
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

        <button
          onClick={async () => {
            try {
              const w = window as unknown as { go: { main: { App: { ExportReport: (fmt: string) => Promise<string> } } } }
              const path = await w.go.main.App.ExportReport('html')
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
          Export Report
        </button>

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
      <Modal isOpen={showScanModal} onClose={() => setShowScanModal(false)} title="Scan URL">
        <div className="space-y-3">
          {profiles.length > 0 && (
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Scan Profile</label>
              <select
                value={selectedProfile ?? ''}
                onChange={(e) => setSelectedProfile(e.target.value || null)}
                className="burp-input w-full text-xs"
              >
                <option value="">— Default (all checks) —</option>
                {profiles.map((p) => (
                  <option key={p.Name} value={p.Name} title={p.Description}>
                    {p.Name}{p.Description ? ` — ${p.Description}` : ''}
                  </option>
                ))}
              </select>
              {selectedProfile && (
                <p className="text-[10px] text-burp-text-muted mt-0.5">
                  {profiles.find((p) => p.Name === selectedProfile)?.Description ?? ''}
                </p>
              )}
            </div>
          )}
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Target URL</label>
            <div className="flex gap-2">
              <input
                value={scanUrlInput}
                onChange={(e) => setScanUrlInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleScan()}
                placeholder="https://example.com"
                className="burp-input flex-1 text-xs"
                autoFocus
              />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setShowScanModal(false)} className="burp-btn text-xs py-1">Cancel</button>
            <button
              onClick={handleScan}
              disabled={scanning || !scanUrlInput.trim()}
              className="burp-btn-accent text-xs py-1 flex items-center gap-1.5 disabled:opacity-60"
            >
              {scanning ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Search size={12} />
              )}
              {selectedProfile ? `Scan with ${selectedProfile}` : 'Scan'}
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
