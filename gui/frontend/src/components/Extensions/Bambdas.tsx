import { useState, useRef, useCallback } from 'react'
import { Plus, Save, Trash2, CheckCircle, XCircle, Download, Upload, Sparkles } from 'lucide-react'
import { useBambdaStore, BAMBDA_TEMPLATE, Bambda } from '../../store/bambdaStore'
import { useToastStore } from '../../store/toastStore'
import clsx from 'clsx'

function highlightJS(code: string): string {
  return code
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/\/\/.*/g, '<span class="text-burp-text-muted">$&</span>')
    .replace(/\b(function|return|if|else|for|while|const|let|var|true|false|null)\b/g, '<span class="text-burp-method-get">$&</span>')
    .replace(/'[^']*'|"[^"]*"/g, '<span class="text-burp-status-2xx">$&</span>')
    .replace(/\b(\d+)\b/g, '<span class="text-burp-accent">$&</span>')
}

const GENERATE_TEMPLATES: { label: string; code: string }[] = [
  { label: 'Filter by Status Code', code: 'function bambda(request, response) {\n  return response.status >= 400;\n}' },
  { label: 'Filter by Host', code: "function bambda(request, response) {\n  return request.host.includes('target.com');\n}" },
  { label: 'Filter by Content Type', code: "function bambda(request, response) {\n  return response.headers['content-type']?.includes('json');\n}" },
  { label: 'Flag Large Responses', code: 'function bambda(request, response) {\n  return response.body.length > 10000;\n}' },
  { label: 'Flag Sensitive Data', code: "function bambda(request, response) {\n  const body = response.body || '';\n  const ssn = /\\b\\d{3}-\\d{2}-\\d{4}\\b/;\n  const email = /[\\w.-]+@[\\w.-]+\\.[a-z]{2,}/i;\n  const cc = /\\b(?:\\d[ -]*?){13,16}\\b/;\n  return ssn.test(body) || email.test(body) || cc.test(body);\n}" },
]

export function Bambdas() {
  const { bambdas, selectedId, addBambda, updateBambda, deleteBambda, toggleBambda, setSelectedId } = useBambdaStore()
  const addToast = useToastStore((s) => s.addToast)
  const [editName, setEditName] = useState('')
  const [editCode, setEditCode] = useState('')
  const [showGenerate, setShowGenerate] = useState(false)
  const importRef = useRef<HTMLInputElement>(null)

  const selected = bambdas.find((b) => b.id === selectedId) || null

  const handleNew = () => {
    const name = `Bambda ${bambdas.length + 1}`
    addBambda(name, BAMBDA_TEMPLATE)
    setEditName(name)
    setEditCode(BAMBDA_TEMPLATE)
  }

  const handleSelect = (id: string) => {
    setSelectedId(id)
    const b = bambdas.find((x) => x.id === id)
    if (b) {
      setEditName(b.name)
      setEditCode(b.code)
    }
  }

  const handleSave = () => {
    if (!selectedId) return
    updateBambda(selectedId, { name: editName, code: editCode })
    addToast('Bambda saved', 'success')
  }

  const handleDelete = (id: string) => {
    deleteBambda(id)
    if (selectedId === id) {
      setEditName('')
      setEditCode('')
    }
    addToast('Bambda deleted', 'info')
  }

  const handleExport = useCallback(() => {
    const data = JSON.stringify(bambdas, null, 2)
    const blob = new Blob([data], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'proteus-bambdas.json'
    a.click()
    URL.revokeObjectURL(url)
    addToast('Bambdas exported', 'success')
  }, [bambdas, addToast])

  const handleImport = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      try {
        const parsed = JSON.parse(reader.result as string) as Bambda[]
        if (!Array.isArray(parsed)) throw new Error('Expected array')
        let count = 0
        for (const b of parsed) {
          if (b.name && b.code) {
            addBambda(b.name, b.code)
            count++
          }
        }
        addToast(`Imported ${count} bambda(s)`, 'success')
      } catch {
        addToast('Invalid bambda file format', 'error')
      }
    }
    reader.readAsText(file)
    e.target.value = ''
  }, [addBambda, addToast])

  const handleGenerate = useCallback((tmpl: { label: string; code: string }) => {
    const name = tmpl.label
    addBambda(name, tmpl.code)
    setEditName(name)
    setEditCode(tmpl.code)
    setShowGenerate(false)
    addToast(`Generated: ${name}`, 'success')
  }, [addBambda, addToast])

  return (
    <div className="flex h-full">
      <div className="w-64 shrink-0 border-r border-burp-border flex flex-col bg-burp-panel">
        <div className="flex items-center gap-2 px-3 py-2 border-b border-burp-border flex-wrap">
          <button
            onClick={handleNew}
            className="burp-btn flex items-center gap-1.5 text-xs py-1"
          >
            <Plus size={12} />
            New
          </button>
          <button onClick={handleExport} className="burp-btn text-xs py-1 flex items-center gap-1">
            <Download size={12} /> Export
          </button>
          <button onClick={() => importRef.current?.click()} className="burp-btn text-xs py-1 flex items-center gap-1">
            <Upload size={12} /> Import
          </button>
          <input ref={importRef} type="file" accept=".json,.js" className="hidden" onChange={handleImport} />
          <span className="ml-auto text-xs text-burp-text-muted">{bambdas.length}</span>
        </div>

        <div className="flex-1 overflow-y-auto">
          {bambdas.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full gap-3 px-4 text-center">
              <div className="text-xs text-burp-text-muted">No bambdas yet</div>
              <button
                onClick={handleNew}
                className="burp-btn-accent text-xs py-1 flex items-center gap-1.5"
              >
                <Plus size={12} />
                Create One
              </button>
            </div>
          ) : (
            <div className="py-1">
              {bambdas.map((b) => (
                <div
                  key={b.id}
                  className={clsx(
                    'flex items-center gap-2 px-3 py-2 cursor-pointer hover:bg-burp-selected/60 transition-colors',
                    selectedId === b.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
                  )}
                  onClick={() => handleSelect(b.id)}
                >
                  <input
                    type="checkbox"
                    checked={b.enabled}
                    onChange={(e) => { e.stopPropagation(); toggleBambda(b.id) }}
                    className="accent-burp-accent shrink-0"
                  />
                  <div className="flex-1 min-w-0">
                    <div className="text-xs font-medium text-burp-text truncate">{b.name}</div>
                    <div className="flex items-center gap-1 mt-0.5">
                      {b.enabled ? (
                        <CheckCircle size={10} className="text-burp-status-2xx" />
                      ) : (
                        <XCircle size={10} className="text-burp-text-muted" />
                      )}
                      <span className="text-[10px] text-burp-text-muted">
                        {b.enabled ? 'Active' : 'Inactive'}
                      </span>
                    </div>
                  </div>
                  <button
                    onClick={(e) => { e.stopPropagation(); handleDelete(b.id) }}
                    className="text-burp-text-muted hover:text-burp-method-delete p-0.5 shrink-0"
                  >
                    <Trash2 size={11} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="flex-1 flex flex-col min-w-0">
        {selected ? (
          <>
            <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
              <input
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                className="burp-input text-xs py-1 px-2 flex-1"
                placeholder="Bambda name"
              />
              <div className="relative">
                <button
                  onClick={() => setShowGenerate(!showGenerate)}
                  className="burp-btn text-xs py-1 flex items-center gap-1"
                >
                  <Sparkles size={12} /> Generate
                </button>
                {showGenerate && (
                  <div className="absolute right-0 top-full mt-1 z-20 bg-burp-panel border border-burp-border rounded shadow-lg w-56">
                    {GENERATE_TEMPLATES.map((t) => (
                      <button
                        key={t.label}
                        onClick={() => handleGenerate(t)}
                        className="block w-full text-left px-3 py-1.5 text-xs text-burp-text hover:bg-burp-selected transition-colors"
                      >
                        {t.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <button
                onClick={handleSave}
                className="burp-btn-accent flex items-center gap-1.5 text-xs py-1"
              >
                <Save size={12} />
                Save
              </button>
            </div>
            <div className="flex-1 relative min-h-0">
              <pre
                className="absolute inset-0 font-mono text-xs p-3 whitespace-pre-wrap break-words overflow-auto pointer-events-none"
                aria-hidden
                dangerouslySetInnerHTML={{ __html: highlightJS(editCode) + '\n' }}
              />
              <textarea
                value={editCode}
                onChange={(e) => setEditCode(e.target.value)}
                className="absolute inset-0 w-full h-full bg-transparent text-transparent caret-burp-text font-mono text-xs p-3 resize-none outline-none border-none"
                spellCheck={false}
                placeholder="Write your bambda code here..."
              />
            </div>
          </>
        ) : (
          <div className="flex flex-col items-center justify-center h-full gap-3 text-center px-8">
            <div className="text-burp-text-muted text-sm">Select a bambda or create a new one</div>
            <p className="text-xs text-burp-text-muted/70 max-w-md leading-relaxed">
              Bambdas are JavaScript snippets that filter and highlight proxy traffic.
              They receive request and response objects and return true/false.
            </p>
            <button
              onClick={handleNew}
              className="burp-btn-accent text-xs py-1 flex items-center gap-1.5"
            >
              <Plus size={12} />
              New Bambda
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
