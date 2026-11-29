import { useState, useRef, useCallback } from 'react'
import { Plus, Save, Trash2, CheckCircle, XCircle, Download, Upload, Sparkles } from 'lucide-react'
import { useBambdaStore, BAMBDA_TEMPLATE } from '../../store/bambdaStore'
import { useToastStore } from '../../store/toastStore'
import clsx from 'clsx'

function escapeHTML(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

function highlightJS(code: string): string {
  const tokenRe = /(\/\/[^\n]*)|('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")|\b(function|return|if|else|for|while|const|let|var|true|false|null)\b|\b(\d+)\b/g
  let out = ''
  let last = 0
  for (const m of code.matchAll(tokenRe)) {
    const idx = m.index ?? 0
    if (idx > last) out += escapeHTML(code.slice(last, idx))
    const raw = escapeHTML(m[0])
    if (m[1]) out += `<span class="text-burp-text-muted">${raw}</span>`
    else if (m[2]) out += `<span class="text-burp-status-2xx">${raw}</span>`
    else if (m[3]) out += `<span class="text-burp-method-get">${raw}</span>`
    else if (m[4]) out += `<span class="text-burp-accent">${raw}</span>`
    else out += raw
    last = idx + m[0].length
  }
  if (last < code.length) out += escapeHTML(code.slice(last))
  return out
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
  const importDirRef = useRef<HTMLInputElement>(null)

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
    a.download = 'pry-bambdas.json'
    a.click()
    URL.revokeObjectURL(url)
    addToast('Bambdas exported', 'success')
  }, [bambdas, addToast])

  const handleImport = useCallback((e: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files || [])
    if (!files.length) return
    let totalCount = 0

    const processFile = (file: File) => new Promise<void>((resolve) => {
      const reader = new FileReader()
      reader.onload = () => {
        const raw = reader.result as string
        const name = file.name.replace(/\.[^.]+$/, '') // strip extension for default name

        // .js file → treat raw content as bambda code directly (Burp native format)
        if (file.name.endsWith('.js') || file.name.endsWith('.bambda')) {
          if (raw.trim()) {
            addBambda(name, raw.trim())
            totalCount++
          }
          resolve()
          return
        }

        // JSON file → try multiple structures
        try {
          const parsed = JSON.parse(raw)
          // Array of bambdas: [{name, code}]
          if (Array.isArray(parsed)) {
            for (const b of parsed) {
              const bname = b.name || b.displayName || b.title || name
              const bcode = b.code || b.script || b.content || b.body
              if (bname && bcode) {
                addBambda(bname, bcode)
                totalCount++
              }
            }
          // Burp export wrapper: {bambdas: [...]} or {items: [...]}
          } else if (parsed && typeof parsed === 'object') {
            const arr = parsed.bambdas || parsed.items || parsed.filters
            if (Array.isArray(arr)) {
              for (const b of arr) {
                const bname = b.name || b.displayName || name
                const bcode = b.code || b.script || b.content
                if (bname && bcode) {
                  addBambda(bname, bcode)
                  totalCount++
                }
              }
            // Single bambda object: {name, code}
            } else {
              const bcode = parsed.code || parsed.script || parsed.content
              const bname = parsed.name || parsed.displayName || name
              if (bcode) {
                addBambda(bname, bcode)
                totalCount++
              }
            }
          }
        } catch {
          // Not valid JSON — if it looks like a JS function, import as code
          if (raw.includes('function') || raw.includes('=>') || raw.includes('bambda')) {
            addBambda(name, raw.trim())
            totalCount++
          } else {
            addToast(`Could not parse ${file.name}`, 'error')
          }
        }
        resolve()
      }
      reader.readAsText(file)
    })

    Promise.all(files.map(processFile)).then(() => {
      if (totalCount > 0) addToast(`Imported ${totalCount} bambda(s)`, 'success')
      else addToast('No valid bambdas found in selected file(s)', 'warn')
    })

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
            <Upload size={12} /> Import Files
          </button>
          <button onClick={() => importDirRef.current?.click()} className="burp-btn text-xs py-1 flex items-center gap-1">
            <Upload size={12} /> Import Dir
          </button>
          <input ref={importRef} type="file" accept=".json,.js,.bambda" multiple className="hidden" onChange={handleImport} />
          <input ref={importDirRef} type="file" multiple className="hidden" onChange={handleImport} {...{ webkitdirectory: '', directory: '' } as Record<string, string>} />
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
