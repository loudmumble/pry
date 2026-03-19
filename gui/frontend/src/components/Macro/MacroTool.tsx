import { useState, useEffect, useCallback } from 'react'
import clsx from 'clsx'
import {
  Workflow,
  Play,
  Plus,
  Trash2,
  Save,
  FolderOpen,
  ChevronUp,
  ChevronDown,
  CheckCircle,
  XCircle,
  Crosshair,
  X,
  Library,
} from 'lucide-react'
import { useMacroStore, type MacroStep, type Macro, type StepResult } from '../../store/macroStore'
import { useProxyStore } from '../../store/proxyStore'

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']

const defaultStep = (): MacroStep => ({
  Name: 'New Step',
  Method: 'GET',
  URL: '',
  Headers: {},
  Body: '',
  Extractions: [],
  Validations: [],
})

function StatusCodeColor(code: number): string {
  if (code >= 500) return 'text-burp-status-5xx'
  if (code >= 400) return 'text-burp-status-4xx'
  if (code >= 300) return 'text-burp-status-3xx'
  if (code >= 200) return 'text-burp-status-2xx'
  return 'text-burp-text-muted'
}

function StepEditor({
  step,
  onChange,
}: {
  step: MacroStep
  onChange: (s: MacroStep) => void
}) {
  const [headersText, setHeadersText] = useState(
    Object.entries(step.Headers || {})
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n')
  )

  const syncHeaders = (text: string) => {
    setHeadersText(text)
    const headers: Record<string, string> = {}
    text.split('\n').forEach((line) => {
      const idx = line.indexOf(':')
      if (idx > 0) {
        const key = line.slice(0, idx).trim()
        const val = line.slice(idx + 1).trim()
        if (key) headers[key] = val
      }
    })
    onChange({ ...step, Headers: headers })
  }

  return (
    <div className="flex flex-col h-full overflow-y-auto p-3 space-y-3">
      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Step Name</label>
        <input
          value={step.Name}
          onChange={(e) => onChange({ ...step, Name: e.target.value })}
          className="burp-input w-full text-xs"
          placeholder="Login Step"
        />
      </div>

      <div className="flex gap-2">
        <div className="w-28">
          <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Method</label>
          <select
            value={step.Method}
            onChange={(e) => onChange({ ...step, Method: e.target.value })}
            className="burp-input w-full text-xs"
          >
            {HTTP_METHODS.map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
        </div>
        <div className="flex-1">
          <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">URL</label>
          <input
            value={step.URL}
            onChange={(e) => onChange({ ...step, URL: e.target.value })}
            className="burp-input w-full text-xs font-mono"
            placeholder="https://example.com/api/login"
          />
        </div>
      </div>

      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">
          Headers (one per line: Key: Value)
        </label>
        <textarea
          value={headersText}
          onChange={(e) => syncHeaders(e.target.value)}
          rows={3}
          className="burp-input w-full text-xs font-mono resize-none"
          placeholder="Content-Type: application/json&#10;Authorization: Bearer {{token}}"
        />
      </div>

      <div>
        <label className="block text-[10px] text-burp-text-muted uppercase tracking-wider mb-1">Body</label>
        <textarea
          value={step.Body}
          onChange={(e) => onChange({ ...step, Body: e.target.value })}
          rows={4}
          className="burp-input w-full text-xs font-mono resize-none"
          placeholder='{"username": "{{user}}", "password": "{{pass}}"}'
        />
      </div>

      <div>
        <div className="flex items-center justify-between mb-1">
          <label className="text-[10px] text-burp-text-muted uppercase tracking-wider">Extractions</label>
          <button
            onClick={() =>
              onChange({
                ...step,
                Extractions: [...(step.Extractions || []), { name: '', pattern: '', group: 1 }],
              })
            }
            className="burp-btn text-[10px] py-0.5 px-1.5 flex items-center gap-1"
          >
            <Plus size={10} /> Add
          </button>
        </div>
        <div className="space-y-1.5">
          {(step.Extractions || []).map((ext, i) => (
            <div key={i} className="flex gap-1.5 items-center">
              <select
                value={ext.type || 'regex'}
                onChange={(e) => {
                  const exts = [...step.Extractions]
                  exts[i] = { ...exts[i], type: e.target.value }
                  onChange({ ...step, Extractions: exts })
                }}
                className="burp-input text-[10px] py-0.5 w-20"
              >
                <option value="regex">Regex</option>
                <option value="jsonpath">JSONPath</option>
              </select>
              <input
                value={ext.name}
                onChange={(e) => {
                  const exts = [...step.Extractions]
                  exts[i] = { ...exts[i], name: e.target.value }
                  onChange({ ...step, Extractions: exts })
                }}
                placeholder="var_name"
                className="burp-input text-[10px] w-24 font-mono"
              />
              <input
                value={ext.pattern}
                onChange={(e) => {
                  const exts = [...step.Extractions]
                  exts[i] = { ...exts[i], pattern: e.target.value }
                  onChange({ ...step, Extractions: exts })
                }}
                placeholder={(ext.type || 'regex') === 'jsonpath' ? '$.data.token' : 'regex pattern'}
                className="burp-input text-[10px] flex-1 font-mono"
              />
              <input
                type="number"
                value={ext.group}
                onChange={(e) => {
                  const exts = [...step.Extractions]
                  exts[i] = { ...exts[i], group: Number(e.target.value) }
                  onChange({ ...step, Extractions: exts })
                }}
                className="burp-input text-[10px] w-12 text-center"
                min={0}
              />
              <button
                onClick={() => {
                  const exts = step.Extractions.filter((_, j) => j !== i)
                  onChange({ ...step, Extractions: exts })
                }}
                className="text-burp-status-5xx hover:opacity-80"
              >
                <Trash2 size={12} />
              </button>
            </div>
          ))}
          {step.Extractions?.length === 0 && (
            <div className="text-[10px] text-burp-text-muted italic">No extractions</div>
          )}
        </div>
      </div>

      <div>
        <details className="mt-2">
          <summary className="text-xs text-burp-text-muted cursor-pointer">
            Validations ({step.Validations?.length || 0})
          </summary>
          <div className="space-y-1 mt-1 pl-2">
            {(step.Validations || []).map((v, i) => (
              <div key={i} className="flex items-center gap-2 text-xs">
                <select
                  value={v.type}
                  onChange={(e) => {
                    const vals = [...(step.Validations || [])]
                    vals[i] = { ...vals[i], type: e.target.value }
                    onChange({ ...step, Validations: vals })
                  }}
                  className="burp-input text-xs py-0.5"
                >
                  <option value="status_code">Status Code</option>
                  <option value="body_contains">Body Contains</option>
                  <option value="header_contains">Header Contains</option>
                  <option value="body_not_contains">Body Not Contains</option>
                </select>
                <input
                  value={v.value}
                  onChange={(e) => {
                    const vals = [...(step.Validations || [])]
                    vals[i] = { ...vals[i], value: e.target.value }
                    onChange({ ...step, Validations: vals })
                  }}
                  className="burp-input text-xs py-0.5 flex-1"
                  placeholder="Expected value"
                />
                <button
                  onClick={() => {
                    const vals = (step.Validations || []).filter((_, j) => j !== i)
                    onChange({ ...step, Validations: vals })
                  }}
                  className="text-burp-text-muted hover:text-burp-method-delete"
                >
                  <Trash2 size={11} />
                </button>
              </div>
            ))}
            <button
              onClick={() => {
                const vals = [...(step.Validations || []), { type: 'status_code', value: '200' }]
                onChange({ ...step, Validations: vals })
              }}
              className="text-[10px] text-burp-accent hover:underline"
            >
              + Add Validation
            </button>
          </div>
        </details>
      </div>
    </div>
  )
}

interface SavedMacroLibrary {
  [name: string]: Macro
}

const MACRO_STORAGE_KEY = 'proteus-macros'

function loadMacroLibrary(): SavedMacroLibrary {
  try {
    return JSON.parse(localStorage.getItem(MACRO_STORAGE_KEY) || '{}') as SavedMacroLibrary
  } catch {
    return {}
  }
}

function saveMacroToLibrary(name: string, macro: Macro) {
  const lib = loadMacroLibrary()
  lib[name] = macro
  localStorage.setItem(MACRO_STORAGE_KEY, JSON.stringify(lib))
}

function deleteMacroFromLibrary(name: string) {
  const lib = loadMacroLibrary()
  delete lib[name]
  localStorage.setItem(MACRO_STORAGE_KEY, JSON.stringify(lib))
}

function RecordFromProxyModal({
  onClose,
  onConfirm,
}: {
  onClose: () => void
  onConfirm: (steps: MacroStep[]) => void
}) {
  const { history, fetchHistory } = useProxyStore()
  const [selected, setSelected] = useState<Set<string>>(new Set())

  useEffect(() => {
    fetchHistory()
  }, [fetchHistory])

  const recentHistory = history.slice(-20).reverse()

  const toggleEntry = useCallback((id: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const handleConfirm = () => {
    const steps: MacroStep[] = recentHistory
      .filter((e) => selected.has(e.id))
      .map((e) => {
        const headers: Record<string, string> = {}
        if (e.request_headers) {
          Object.entries(e.request_headers).forEach(([k, vals]) => {
            if (vals && vals.length > 0) headers[k] = vals[0]
          })
        }
        return {
          Name: `${e.method} ${e.path || '/'}`,
          Method: e.method,
          URL: e.url,
          Headers: headers,
          Body: e.request_body ? new TextDecoder().decode(new Uint8Array(e.request_body)) : '',
          Extractions: [],
          Validations: [],
        }
      })
    onConfirm(steps)
    onClose()
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60">
      <div className="bg-burp-panel border border-burp-border rounded-lg shadow-xl w-[700px] max-h-[80vh] flex flex-col">
        <div className="flex items-center justify-between px-4 py-3 border-b border-burp-border">
          <span className="text-sm font-semibold text-burp-text-bright">Record from Proxy History</span>
          <button onClick={onClose} className="text-burp-text-muted hover:text-burp-text"><X size={16} /></button>
        </div>
        <div className="flex-1 overflow-y-auto">
          {recentHistory.length === 0 ? (
            <div className="p-6 text-center text-xs text-burp-text-muted">No proxy history entries available</div>
          ) : (
            <table className="w-full text-xs">
              <thead className="bg-burp-sidebar sticky top-0">
                <tr className="text-left text-burp-text-muted">
                  <th className="px-3 py-2 w-8"></th>
                  <th className="px-3 py-2 w-16">Method</th>
                  <th className="px-3 py-2">URL</th>
                  <th className="px-3 py-2 w-16">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-burp-border/40">
                {recentHistory.map((entry) => (
                  <tr
                    key={entry.id}
                    onClick={() => toggleEntry(entry.id)}
                    className={clsx(
                      'cursor-pointer transition-colors',
                      selected.has(entry.id) ? 'bg-burp-selected' : 'hover:bg-burp-selected/50'
                    )}
                  >
                    <td className="px-3 py-1.5">
                      <input
                        type="checkbox"
                        checked={selected.has(entry.id)}
                        onChange={() => toggleEntry(entry.id)}
                        className="accent-burp-accent"
                      />
                    </td>
                    <td className="px-3 py-1.5 font-mono font-bold text-burp-accent">{entry.method}</td>
                    <td className="px-3 py-1.5 font-mono text-burp-text truncate max-w-[400px]">{entry.url}</td>
                    <td className="px-3 py-1.5 font-mono">{entry.response_status || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div className="flex items-center justify-between px-4 py-3 border-t border-burp-border">
          <span className="text-xs text-burp-text-muted">{selected.size} selected</span>
          <div className="flex gap-2">
            <button onClick={onClose} className="burp-btn text-xs py-1">Cancel</button>
            <button
              onClick={handleConfirm}
              disabled={selected.size === 0}
              className="burp-btn-accent text-xs py-1 disabled:opacity-50"
            >
              Add as Steps
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}

function ResultsPanel({ results }: { results: StepResult[] }) {
  return (
    <div className="flex flex-col h-full">
      <div className="section-header shrink-0">Execution Results</div>
      <div className="flex-1 overflow-y-auto divide-y divide-burp-border/50">
        {results.map((r, i) => (
          <div key={i} className="p-3 space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {r.ValidationsPassed ? (
                  <CheckCircle size={13} className="text-burp-status-2xx" />
                ) : (
                  <XCircle size={13} className="text-burp-status-5xx" />
                )}
                <span className="text-xs font-semibold text-burp-text-bright">{r.StepName}</span>
              </div>
              <div className="flex items-center gap-3">
                <span className={clsx('text-xs font-mono font-bold', StatusCodeColor(r.StatusCode))}>
                  {r.StatusCode}
                </span>
                <span className="text-[10px] text-burp-text-muted font-mono">{r.DurationMs}ms</span>
              </div>
            </div>
            {r.Error && (
              <div className="text-[10px] text-burp-status-5xx font-mono bg-burp-status-5xx/5 rounded px-2 py-1">
                {r.Error}
              </div>
            )}
            {r.ExtractedValues && Object.keys(r.ExtractedValues).length > 0 && (
              <div className="grid grid-cols-2 gap-1">
                {Object.entries(r.ExtractedValues).map(([k, v]) => (
                  <div key={k} className="text-[10px] font-mono">
                    <span className="text-burp-accent">{k}</span>
                    <span className="text-burp-text-muted"> = </span>
                    <span className="text-burp-text-bright truncate">{v}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
        {results.length === 0 && (
          <div className="flex items-center justify-center h-full text-burp-text-muted text-xs">
            No results yet
          </div>
        )}
      </div>
    </div>
  )
}

export function MacroTool() {
  const {
    macro,
    result,
    loading,
    error,
    createMacro,
    executeMacro,
    saveMacro,
    loadMacro,
    addStep,
    removeStep,
    updateStep,
    reorderSteps,
  } = useMacroStore()

  const [selectedStepIdx, setSelectedStepIdx] = useState<number | null>(null)
  const [newMacroName, setNewMacroName] = useState('My Macro')
  const [savePath, setSavePath] = useState('')
  const [activeResultTab, setActiveResultTab] = useState<'steps' | 'vars'>('steps')
  const [showRecordModal, setShowRecordModal] = useState(false)
  const [libraryNames, setLibraryNames] = useState<string[]>([])
  const [selectedLibraryMacro, setSelectedLibraryMacro] = useState('')

  useEffect(() => {
    setLibraryNames(Object.keys(loadMacroLibrary()))
  }, [])

  const refreshLibrary = () => {
    setLibraryNames(Object.keys(loadMacroLibrary()))
  }

  const handleSaveToLibrary = () => {
    if (!macro) return
    saveMacroToLibrary(macro.Name, macro)
    refreshLibrary()
  }

  const handleLoadFromLibrary = () => {
    if (!selectedLibraryMacro) return
    const lib = loadMacroLibrary()
    const loaded = lib[selectedLibraryMacro]
    if (loaded) {
      useMacroStore.getState().setMacro(loaded)
      setSelectedStepIdx(null)
    }
  }

  const handleDeleteFromLibrary = () => {
    if (!selectedLibraryMacro) return
    deleteMacroFromLibrary(selectedLibraryMacro)
    setSelectedLibraryMacro('')
    refreshLibrary()
  }

  const handleRecordConfirm = (steps: MacroStep[]) => {
    if (!macro) {
      createMacro(newMacroName || 'Recorded Macro')
    }
    steps.forEach((step) => addStep(step))
  }

  const selectedStep =
    selectedStepIdx !== null && macro ? macro.Steps[selectedStepIdx] : null

  const handleAddStep = () => {
    addStep(defaultStep())
    setSelectedStepIdx((macro?.Steps.length) ?? 0)
  }

  const handleStepChange = (updated: MacroStep) => {
    if (selectedStepIdx !== null) updateStep(selectedStepIdx, updated)
  }

  const handleMoveUp = (idx: number) => {
    if (idx === 0) return
    reorderSteps(idx, idx - 1)
    setSelectedStepIdx(idx - 1)
  }

  const handleMoveDown = (idx: number) => {
    if (!macro || idx === macro.Steps.length - 1) return
    reorderSteps(idx, idx + 1)
    setSelectedStepIdx(idx + 1)
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-3 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <Workflow size={14} className="text-burp-accent shrink-0" />
        <span className="text-xs font-semibold text-burp-text-bright">Macros</span>

        {!macro && (
          <>
            <input
              value={newMacroName}
              onChange={(e) => setNewMacroName(e.target.value)}
              className="burp-input text-xs py-1 w-36"
              placeholder="Macro name"
            />
            <button
              onClick={() => createMacro(newMacroName)}
              disabled={loading}
              className="burp-btn-accent flex items-center gap-1.5 text-xs py-1"
            >
              <Plus size={12} /> New Macro
            </button>
            <button
              onClick={() => setShowRecordModal(true)}
              className="burp-btn text-xs py-1 flex items-center gap-1"
            >
              <Crosshair size={12} /> Record from Proxy
            </button>
          </>
        )}

        <div className="flex items-center gap-1.5">
          <Library size={12} className="text-burp-text-muted" />
          <select
            value={selectedLibraryMacro}
            onChange={(e) => setSelectedLibraryMacro(e.target.value)}
            className="burp-input text-xs py-1 w-36"
          >
            <option value="">Load Macro...</option>
            {libraryNames.map((name) => (
              <option key={name} value={name}>{name}</option>
            ))}
          </select>
          <button
            onClick={handleLoadFromLibrary}
            disabled={!selectedLibraryMacro}
            className="burp-btn text-xs py-1 disabled:opacity-50"
          >
            Load
          </button>
          {macro && (
            <button
              onClick={handleSaveToLibrary}
              className="burp-btn text-xs py-1"
            >
              Save to Library
            </button>
          )}
          {selectedLibraryMacro && (
            <button
              onClick={handleDeleteFromLibrary}
              className="burp-btn text-xs py-1 text-burp-status-5xx"
            >
              Delete
            </button>
          )}
        </div>

        {macro && (
          <>
            <span className="text-xs text-burp-text font-semibold">{macro.Name}</span>
            <div className="flex-1" />
            <div className="flex items-center gap-1.5">
              <input
                value={savePath}
                onChange={(e) => setSavePath(e.target.value)}
                className="burp-input text-xs py-1 w-48 font-mono"
                placeholder="/path/to/macro.json"
              />
              <button
                onClick={() => saveMacro(savePath)}
                disabled={loading || !savePath.trim()}
                className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
              >
                <Save size={12} /> Save
              </button>
              <button
                onClick={() => loadMacro(savePath)}
                disabled={loading || !savePath.trim()}
                className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
              >
                <FolderOpen size={12} /> Load
              </button>
            </div>
            <button
              onClick={() => setShowRecordModal(true)}
              className="burp-btn text-xs py-1 flex items-center gap-1"
            >
              <Crosshair size={12} /> Record from Proxy
            </button>
            <button
              onClick={executeMacro}
              disabled={loading || !macro.Steps.length}
              className="burp-btn-accent flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
            >
              {loading ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Play size={12} />
              )}
              Execute
            </button>
          </>
        )}
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-3 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      {!macro ? (
        <div className="flex flex-col items-center justify-center flex-1 text-burp-text-muted gap-3">
          <Workflow size={40} className="opacity-20" />
          <div className="text-sm">Create a new macro to get started</div>
        </div>
      ) : (
        <div className="flex flex-1 min-h-0">
          {/* Steps list */}
          <div className="flex flex-col w-56 shrink-0 border-r border-burp-border">
            <div className="flex items-center justify-between section-header shrink-0">
              <span>Steps ({macro.Steps.length})</span>
              <button
                onClick={handleAddStep}
                className="text-burp-accent hover:opacity-80"
                title="Add step"
              >
                <Plus size={14} />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto divide-y divide-burp-border/40">
              {macro.Steps.map((step, i) => (
                <div
                  key={i}
                  onClick={() => setSelectedStepIdx(i)}
                  className={clsx(
                    'flex items-center gap-2 px-3 py-2 cursor-pointer transition-colors group',
                    selectedStepIdx === i
                      ? 'bg-burp-selected border-l-2 border-l-burp-accent'
                      : 'hover:bg-burp-selected/50'
                  )}
                >
                  <div className="flex-1 min-w-0">
                    <div className="text-xs font-medium text-burp-text truncate">{step.Name}</div>
                    <div className="text-[10px] text-burp-text-muted font-mono">
                      {step.Method} {step.URL ? new URL(step.URL).pathname : '—'}
                    </div>
                  </div>
                  <div className="flex flex-col gap-0.5 opacity-0 group-hover:opacity-100 transition-opacity">
                    <button
                      onClick={(e) => { e.stopPropagation(); handleMoveUp(i) }}
                      className="text-burp-text-muted hover:text-burp-text"
                    >
                      <ChevronUp size={12} />
                    </button>
                    <button
                      onClick={(e) => { e.stopPropagation(); handleMoveDown(i) }}
                      className="text-burp-text-muted hover:text-burp-text"
                    >
                      <ChevronDown size={12} />
                    </button>
                    <button
                      onClick={(e) => {
                        e.stopPropagation()
                        removeStep(i)
                        if (selectedStepIdx === i) setSelectedStepIdx(null)
                      }}
                      className="text-burp-status-5xx hover:opacity-80"
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                </div>
              ))}
              {macro.Steps.length === 0 && (
                <div className="px-3 py-4 text-center text-xs text-burp-text-muted">
                  No steps yet. Click + to add.
                </div>
              )}
            </div>
          </div>

          {/* Step editor + results */}
          <div className="flex flex-1 min-w-0 flex-col">
            {selectedStep ? (
              <div className="flex flex-1 min-h-0">
                <div className="flex-1 min-w-0 border-r border-burp-border">
                  <div className="section-header shrink-0">Edit Step — {selectedStep.Name}</div>
                  <div className="flex-1 overflow-y-auto" style={{ height: 'calc(100% - 32px)' }}>
                    <StepEditor step={selectedStep} onChange={handleStepChange} />
                  </div>
                </div>
                {result && (
                  <div className="w-80 shrink-0 flex flex-col">
                    <div className="flex border-b border-burp-border bg-burp-sidebar shrink-0">
                      {(['steps', 'vars'] as const).map((tab) => (
                        <button
                          key={tab}
                          onClick={() => setActiveResultTab(tab)}
                          className={clsx('tool-tab capitalize', activeResultTab === tab && 'active')}
                        >
                          {tab === 'steps' ? 'Step Results' : 'Variables'}
                        </button>
                      ))}
                    </div>
                    <div className="flex-1 overflow-y-auto">
                      {activeResultTab === 'steps' ? (
                        <ResultsPanel results={result.Steps} />
                      ) : (
                        <div className="p-3 space-y-1">
                          {Object.entries(result.Variables).map(([k, v]) => (
                            <div key={k} className="text-xs font-mono">
                              <span className="text-burp-accent">{k}</span>
                              <span className="text-burp-text-muted"> = </span>
                              <span className="text-burp-text-bright break-all">{v}</span>
                            </div>
                          ))}
                          {Object.keys(result.Variables).length === 0 && (
                            <div className="text-xs text-burp-text-muted">No variables extracted</div>
                          )}
                          <div className="mt-3 pt-3 border-t border-burp-border">
                            <div className="text-[10px] text-burp-text-muted">Total Duration</div>
                            <div className="text-sm font-mono text-burp-text-bright">{result.TotalDurationMs}ms</div>
                          </div>
                          <div className="flex items-center gap-2">
                            {result.Success ? (
                              <CheckCircle size={13} className="text-burp-status-2xx" />
                            ) : (
                              <XCircle size={13} className="text-burp-status-5xx" />
                            )}
                            <span className={clsx('text-xs font-semibold', result.Success ? 'text-burp-status-2xx' : 'text-burp-status-5xx')}>
                              {result.Success ? 'Success' : 'Failed'}
                            </span>
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="flex flex-col items-center justify-center flex-1 text-burp-text-muted gap-3">
                <div className="text-sm">Select a step to edit</div>
                {result && (
                  <div className="w-full max-w-md border-t border-burp-border pt-4">
                    <ResultsPanel results={result.Steps} />
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {showRecordModal && (
        <RecordFromProxyModal
          onClose={() => setShowRecordModal(false)}
          onConfirm={handleRecordConfirm}
        />
      )}
    </div>
  )
}
