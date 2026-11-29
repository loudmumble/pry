import { useState } from 'react'
import clsx from 'clsx'
import { FileBarChart, Download, Trash2, RefreshCw, FileText, Shield, ClipboardCheck, Eye, EyeOff } from 'lucide-react'
import { useReportStore, type ReportFormat, type ReportConfig } from '../../store/reportStore'
import { useSettingsStore } from '../../store/settingsStore'
import { CIPanel } from './CIPanel'

const FORMAT_OPTIONS: { value: ReportFormat; label: string; mime: string; ext: string; icon: string }[] = [
  { value: 'html', label: 'HTML', mime: 'text/html', ext: 'html', icon: '🌐' },
  { value: 'json', label: 'JSON', mime: 'application/json', ext: 'json', icon: '📋' },
  { value: 'csv', label: 'CSV', mime: 'text/csv', ext: 'csv', icon: '📊' },
]

interface TemplatePreset {
  id: string
  name: string
  icon: React.ReactNode
  description: string
  defaults: Partial<ReportConfig>
}

const TEMPLATES: TemplatePreset[] = [
  {
    id: 'executive',
    name: 'Executive Summary',
    icon: <FileBarChart size={14} />,
    description: 'High-level overview for stakeholders. Critical/high findings only, no raw evidence.',
    defaults: {
      title: 'Executive Security Summary',
      description: 'High-level security assessment overview for executive stakeholders.',
      include_evidence: false,
      include_requests: false,
      severity_filter: ['critical', 'high'],
    },
  },
  {
    id: 'technical',
    name: 'Technical Report',
    icon: <FileText size={14} />,
    description: 'Full technical detail with evidence, requests, and remediation guidance.',
    defaults: {
      title: 'Technical Security Assessment',
      description: 'Detailed technical findings with evidence and remediation steps.',
      include_evidence: true,
      include_requests: true,
      severity_filter: [],
    },
  },
  {
    id: 'compliance',
    name: 'Compliance Report',
    icon: <ClipboardCheck size={14} />,
    description: 'Findings mapped to compliance requirements. Medium+ severity.',
    defaults: {
      title: 'Security Compliance Report',
      description: 'Findings relevant to regulatory and compliance requirements.',
      include_evidence: true,
      include_requests: false,
      severity_filter: ['critical', 'high', 'medium'],
    },
  },
]

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

const SEV_COLORS: Record<string, string> = {
  critical: 'text-red-400 border-red-400/40',
  high: 'text-orange-400 border-orange-400/40',
  medium: 'text-yellow-400 border-yellow-400/40',
  low: 'text-blue-400 border-blue-400/40',
  info: 'text-burp-text-muted border-burp-border',
}

type ReportTab = 'report' | 'ci'

export function ReportTool() {
  const { reportContent, format, loading, error, clearReport, generateReportEx } = useReportStore()

  const [activeTab, setActiveTab] = useState<ReportTab>('report')
  const [title, setTitle] = useState('Security Assessment Report')
  const [author, setAuthor] = useState('')
  const [target, setTarget] = useState('')
  const [description, setDescription] = useState('')
  const [selectedFormat, setSelectedFormat] = useState<ReportFormat>('html')
  const [previewTab, setPreviewTab] = useState<'preview' | 'source'>('preview')
  const [includeEvidence, setIncludeEvidence] = useState(true)
  const [includeRequests, setIncludeRequests] = useState(true)
  const [severityFilter, setSeverityFilter] = useState<string[]>([])
  const [activeTemplate, setActiveTemplate] = useState<string>(() => useSettingsStore.getState().settings.report_template)

  const applyTemplate = (tpl: TemplatePreset) => {
    setActiveTemplate(tpl.id)
    if (tpl.defaults.title) setTitle(tpl.defaults.title)
    if (tpl.defaults.description !== undefined) setDescription(tpl.defaults.description)
    if (tpl.defaults.include_evidence !== undefined) setIncludeEvidence(tpl.defaults.include_evidence)
    if (tpl.defaults.include_requests !== undefined) setIncludeRequests(tpl.defaults.include_requests)
    if (tpl.defaults.severity_filter !== undefined) setSeverityFilter(tpl.defaults.severity_filter)
  }

  const toggleSeverity = (sev: string) => {
    setSeverityFilter(prev =>
      prev.includes(sev) ? prev.filter(s => s !== sev) : [...prev, sev]
    )
  }

  const handleGenerate = async () => {
    const config: ReportConfig = {
      title, author, target, description,
      include_evidence: includeEvidence,
      include_requests: includeRequests,
      severity_filter: severityFilter,
    }
    await generateReportEx(config, selectedFormat)
  }

  const handleDownload = () => {
    if (!reportContent) return
    const fmtOpt = FORMAT_OPTIONS.find(f => f.value === format) ?? FORMAT_OPTIONS[0]
    const blob = new Blob([reportContent], { type: fmtOpt.mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `pry-report-${target.replace(/[^a-z0-9]/gi, '-').slice(0, 30)}.${fmtOpt.ext}`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
        {(['report', 'ci'] as const).map((tab) => (
          <button key={tab} onClick={() => setActiveTab(tab)} className={clsx('tool-tab', activeTab === tab && 'active')}>
            {tab === 'report' ? 'Report' : 'CI Pipeline'}
          </button>
        ))}
      </div>

      {activeTab === 'ci' ? (
        <div className="flex-1 min-h-0"><CIPanel /></div>
      ) : (
        <>
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <FileBarChart size={14} className="text-burp-accent shrink-0" />
        <span className="text-xs font-semibold text-burp-text-bright">Report Generator</span>
        <div className="flex-1" />

        {reportContent && (
          <>
            <button onClick={clearReport} className="burp-btn flex items-center gap-1.5 text-xs py-1">
              <Trash2 size={12} /> Clear
            </button>
            {/* Download button for the generated format */}
            <button
              onClick={() => handleDownload()}
              className="burp-btn flex items-center gap-1.5 text-xs py-1 text-burp-status-2xx border border-burp-status-2xx/40 hover:bg-burp-status-2xx/10"
              title={`Download as ${format.toUpperCase()}`}
            >
              <Download size={12} /> {format.toUpperCase()}
            </button>
          </>
        )}

        <button
          onClick={handleGenerate}
          disabled={loading || !target.trim()}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
        >
          {loading ? (
            <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
          ) : (
            <RefreshCw size={12} />
          )}
          Generate
        </button>
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      <div className="flex flex-1 min-h-0">
        {/* Config panel */}
        <div className="w-72 shrink-0 border-r border-burp-border flex flex-col overflow-y-auto">

          {/* Template presets */}
          <div className="section-header">Template</div>
          <div className="p-3 space-y-1.5">
            {TEMPLATES.map(tpl => (
              <button
                key={tpl.id}
                onClick={() => applyTemplate(tpl)}
                className={clsx(
                  'w-full text-left px-3 py-2.5 rounded border transition-all',
                  activeTemplate === tpl.id
                    ? 'border-burp-accent bg-burp-accent/10 text-burp-text-bright'
                    : 'border-burp-border text-burp-text-muted hover:border-burp-accent/50 hover:text-burp-text'
                )}
              >
                <div className="flex items-center gap-2 text-xs font-medium">
                  <span className={activeTemplate === tpl.id ? 'text-burp-accent' : 'text-burp-text-muted'}>{tpl.icon}</span>
                  {tpl.name}
                </div>
                <div className="text-[10px] text-burp-text-muted mt-1 leading-snug">{tpl.description}</div>
              </button>
            ))}
          </div>

          {/* Report details */}
          <div className="section-header">Details</div>
          <div className="p-3 space-y-3">
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Title</label>
              <input value={title} onChange={e => setTitle(e.target.value)}
                className="burp-input w-full text-xs" placeholder="Security Assessment Report" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Author</label>
              <input value={author} onChange={e => setAuthor(e.target.value)}
                className="burp-input w-full text-xs" placeholder="Your Name / Team" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Target *</label>
              <input value={target} onChange={e => setTarget(e.target.value)}
                className="burp-input w-full text-xs font-mono" placeholder="https://example.com" />
            </div>
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Description</label>
              <textarea value={description} onChange={e => setDescription(e.target.value)}
                className="burp-input w-full text-xs resize-y" rows={2}
                placeholder="Brief scope description..." />
            </div>
          </div>

          {/* Section toggles */}
          <div className="section-header">Sections</div>
          <div className="p-3 space-y-2">
            <label className="flex items-center gap-2 cursor-pointer text-xs text-burp-text">
              <input type="checkbox" checked={includeEvidence}
                onChange={e => setIncludeEvidence(e.target.checked)}
                className="accent-burp-accent" />
              <Eye size={12} className="text-burp-text-muted" />
              Include evidence
            </label>
            <label className="flex items-center gap-2 cursor-pointer text-xs text-burp-text">
              <input type="checkbox" checked={includeRequests}
                onChange={e => setIncludeRequests(e.target.checked)}
                className="accent-burp-accent" />
              <Shield size={12} className="text-burp-text-muted" />
              Include HTTP requests
            </label>
          </div>

          {/* Severity filter */}
          <div className="section-header">Severity Filter</div>
          <div className="p-3">
            <div className="flex items-center gap-1 mb-2">
              <span className="text-[10px] text-burp-text-muted flex-1">
                {severityFilter.length === 0 ? 'All severities' : `${severityFilter.length} selected`}
              </span>
              {severityFilter.length > 0 && (
                <button onClick={() => setSeverityFilter([])}
                  className="text-[10px] text-burp-accent hover:text-burp-text">Clear</button>
              )}
            </div>
            <div className="flex flex-wrap gap-1">
              {SEVERITIES.map(sev => (
                <button
                  key={sev}
                  onClick={() => toggleSeverity(sev)}
                  className={clsx(
                    'text-[10px] font-mono px-2 py-1 rounded border capitalize transition-colors',
                    severityFilter.includes(sev)
                      ? SEV_COLORS[sev] + ' bg-burp-selected'
                      : 'border-burp-border text-burp-text-muted hover:text-burp-text'
                  )}
                >
                  {severityFilter.includes(sev) ? <Eye size={9} className="inline mr-1" /> : <EyeOff size={9} className="inline mr-1" />}
                  {sev}
                </button>
              ))}
            </div>
          </div>

          {/* Format selection */}
          <div className="section-header">Export Format</div>
          <div className="p-3">
            <div className="flex gap-1">
              {FORMAT_OPTIONS.map(opt => (
                <button
                  key={opt.value}
                  onClick={() => setSelectedFormat(opt.value)}
                  className={clsx(
                    'flex-1 text-center text-[10px] py-1.5 rounded border transition-colors font-medium',
                    selectedFormat === opt.value
                      ? 'border-burp-accent bg-burp-accent/10 text-burp-accent'
                      : 'border-burp-border text-burp-text-muted hover:text-burp-text'
                  )}
                >
                  {opt.icon} {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Preview area */}
        <div className="flex-1 min-w-0 flex flex-col">
          {reportContent ? (
            <>
              {/* Preview tabs */}
              <div className="flex border-b border-burp-border bg-burp-sidebar shrink-0">
                {(['preview', 'source'] as const).map(tab => (
                  <button key={tab} onClick={() => setPreviewTab(tab)}
                    className={clsx('tool-tab capitalize', previewTab === tab && 'active')}>
                    {tab === 'preview' ? 'Preview' : 'Source'}
                  </button>
                ))}
                <div className="flex items-center ml-auto px-3 gap-3 text-[10px] text-burp-text-muted">
                  <span>{format.toUpperCase()}</span>
                  <span>{reportContent.length.toLocaleString()} chars</span>
                </div>
              </div>

              <div className="flex-1 min-h-0 overflow-hidden">
                {previewTab === 'preview' && format === 'html' ? (
                  <iframe
                    srcDoc={`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:;">${reportContent}`}
                    className="w-full h-full bg-white"
                    title="Report Preview"
                    sandbox=""
                  />
                ) : (
                  <pre className="h-full overflow-auto p-4 text-xs font-mono text-burp-text bg-burp-bg whitespace-pre-wrap break-all">
                    {reportContent}
                  </pre>
                )}
              </div>
            </>
          ) : (
            <div className="flex flex-col items-center justify-center h-full text-burp-text-muted gap-4">
              <FileBarChart size={48} className="opacity-15" />
              {loading ? (
                <div className="flex flex-col items-center gap-3">
                  <div className="w-6 h-6 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                  <span className="text-sm">Generating report...</span>
                </div>
              ) : (
                <div className="text-center space-y-2">
                  <div className="text-sm font-medium text-burp-text">Select a template and configure</div>
                  <div className="text-xs text-burp-text-muted max-w-xs">
                    Choose a report template, set your target URL, adjust sections and severity filters, then click Generate.
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
        </>
      )}
    </div>
  )
}
