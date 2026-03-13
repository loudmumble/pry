import { useState } from 'react'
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
} from 'lucide-react'
import { useMacroStore, type MacroStep, type StepResult } from '../../store/macroStore'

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
                placeholder="regex pattern"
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
          </>
        )}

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
    </div>
  )
}
