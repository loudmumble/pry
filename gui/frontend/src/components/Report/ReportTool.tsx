import { useState } from 'react'
import clsx from 'clsx'
import { FileBarChart, Download, Trash2, RefreshCw } from 'lucide-react'
import { useReportStore, type ReportFormat } from '../../store/reportStore'

const FORMAT_OPTIONS: { value: ReportFormat; label: string; mime: string; ext: string }[] = [
  { value: 'html', label: 'HTML Report', mime: 'text/html', ext: 'html' },
  { value: 'json', label: 'JSON Data', mime: 'application/json', ext: 'json' },
  { value: 'csv', label: 'CSV Export', mime: 'text/csv', ext: 'csv' },
]

export function ReportTool() {
  const { reportContent, format, loading, error, generateReport, clearReport } = useReportStore()

  const [title, setTitle] = useState('Security Assessment Report')
  const [author, setAuthor] = useState('')
  const [target, setTarget] = useState('')
  const [selectedFormat, setSelectedFormat] = useState<ReportFormat>('html')
  const [previewTab, setPreviewTab] = useState<'preview' | 'source'>('preview')

  const handleGenerate = async () => {
    await generateReport(title, author, target, selectedFormat)
  }

  const handleDownload = () => {
    if (!reportContent) return
    const fmt = FORMAT_OPTIONS.find((f) => f.value === format) ?? FORMAT_OPTIONS[0]
    const blob = new Blob([reportContent], { type: fmt.mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `proteus-report.${fmt.ext}`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <FileBarChart size={14} className="text-burp-accent shrink-0" />
        <span className="text-xs font-semibold text-burp-text-bright">Report Generator</span>

        <div className="flex-1" />

        {reportContent && (
          <>
            <button
              onClick={clearReport}
              className="burp-btn flex items-center gap-1.5 text-xs py-1"
            >
              <Trash2 size={12} /> Clear
            </button>
            <button
              onClick={handleDownload}
              className="burp-btn flex items-center gap-1.5 text-xs py-1 text-burp-status-2xx border border-burp-status-2xx/40 hover:bg-burp-status-2xx/10"
            >
              <Download size={12} /> Download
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
        <div className="w-64 shrink-0 border-r border-burp-border flex flex-col overflow-y-auto">
          <div className="section-header">Report Settings</div>
          <div className="p-3 space-y-3 flex-1">
            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Title</label>
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="burp-input w-full text-xs"
                placeholder="Security Assessment Report"
              />
            </div>

            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Author</label>
              <input
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                className="burp-input w-full text-xs"
                placeholder="Your Name / Team"
              />
            </div>

            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Target URL *</label>
              <input
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="burp-input w-full text-xs font-mono"
                placeholder="https://example.com"
              />
            </div>

            <div>
              <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-2">Format</label>
              <div className="space-y-1.5">
                {FORMAT_OPTIONS.map((opt) => (
                  <label
                    key={opt.value}
                    className={clsx(
                      'flex items-center gap-2.5 px-3 py-2 rounded border cursor-pointer transition-all',
                      selectedFormat === opt.value
                        ? 'border-burp-accent bg-burp-accent/10 text-burp-text-bright'
                        : 'border-burp-border hover:border-burp-border text-burp-text-muted hover:text-burp-text hover:bg-burp-selected/50'
                    )}
                  >
                    <input
                      type="radio"
                      name="format"
                      value={opt.value}
                      checked={selectedFormat === opt.value}
                      onChange={() => setSelectedFormat(opt.value)}
                      className="accent-burp-accent"
                    />
                    <div>
                      <div className="text-xs font-medium">{opt.label}</div>
                      <div className="text-[10px] text-burp-text-muted font-mono">.{opt.ext}</div>
                    </div>
                  </label>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Preview area */}
        <div className="flex-1 min-w-0 flex flex-col">
          {reportContent ? (
            <>
              {/* Preview tabs */}
              <div className="flex border-b border-burp-border bg-burp-sidebar shrink-0">
                {(['preview', 'source'] as const).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setPreviewTab(tab)}
                    className={clsx('tool-tab capitalize', previewTab === tab && 'active')}
                  >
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
                    srcDoc={reportContent}
                    className="w-full h-full bg-white"
                    title="Report Preview"
                    sandbox="allow-same-origin"
                  />
                ) : (
                  <pre className="h-full overflow-auto p-4 text-xs font-mono text-burp-text bg-burp-bg whitespace-pre-wrap break-all">
                    {reportContent}
                  </pre>
                )}
              </div>
            </>
          ) : (
            <div className="flex flex-col items-center justify-center h-full text-burp-text-muted gap-3">
              <FileBarChart size={40} className="opacity-20" />
              <div className="text-sm">
                {loading ? (
                  <div className="flex flex-col items-center gap-2">
                    <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                    <span>Generating report...</span>
                  </div>
                ) : (
                  'Configure settings and click Generate'
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
