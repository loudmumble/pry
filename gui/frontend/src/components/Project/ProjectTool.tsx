import { useState, useEffect } from 'react'
import clsx from 'clsx'
import { FolderOpen, FolderPlus, FolderX, Save, RefreshCw, Info, Calendar, Database, FileText } from 'lucide-react'
import { useProjectStore, type ProjectInfo } from '../../store/projectStore'
import { NotebookPanel } from './NotebookPanel'

function ProjectInfoCard({ info }: { info: ProjectInfo }) {
  return (
    <div className="bg-burp-sidebar border border-burp-border rounded-lg p-4 space-y-3">
      <div className="flex items-center gap-2">
        <FolderOpen size={16} className="text-burp-accent shrink-0" />
        <span className="text-sm font-semibold text-burp-text-bright truncate">{info.name}</span>
      </div>

      <div className="grid grid-cols-1 gap-2">
        <div className="flex items-start gap-2">
          <Info size={12} className="text-burp-text-muted mt-0.5 shrink-0" />
          <div>
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider">Path</div>
            <div className="text-xs font-mono text-burp-text break-all">{info.path}</div>
          </div>
        </div>

        <div className="flex items-start gap-2">
          <Calendar size={12} className="text-burp-text-muted mt-0.5 shrink-0" />
          <div>
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider">Created</div>
            <div className="text-xs font-mono text-burp-text">
              {info.created_at
                ? (() => {
                    try { return new Date(info.created_at).toLocaleString() }
                    catch { return info.created_at }
                  })()
                : '—'}
            </div>
          </div>
        </div>

        <div className="flex items-start gap-2">
          <Database size={12} className="text-burp-text-muted mt-0.5 shrink-0" />
          <div>
            <div className="text-[10px] text-burp-text-muted uppercase tracking-wider">Entries</div>
            <div className="text-xs font-mono text-burp-text">{info.entry_count.toLocaleString()}</div>
          </div>
        </div>
      </div>
    </div>
  )
}

type DialogMode = 'new' | 'open' | null

function ProjectDialog({
  mode,
  onSubmit,
  onCancel,
  loading,
}: {
  mode: DialogMode
  onSubmit: (path: string, name: string) => void
  onCancel: () => void
  loading: boolean
}) {
  const [path, setPath] = useState('')
  const [name, setName] = useState('')

  if (!mode) return null

  const isNew = mode === 'new'

  const handleSubmit = () => {
    if (!path.trim()) return
    if (isNew && !name.trim()) return
    onSubmit(path.trim(), name.trim())
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60">
      <div className="bg-burp-panel border border-burp-border rounded-lg w-96 shadow-2xl">
        <div className="px-4 py-3 border-b border-burp-border flex items-center justify-between">
          <h2 className="text-sm font-semibold text-burp-text-bright">
            {isNew ? 'New Project' : 'Open Project'}
          </h2>
          <button onClick={onCancel} className="text-burp-text-muted hover:text-burp-text transition-colors text-lg leading-none">
            ×
          </button>
        </div>

        <div className="p-4 space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">
              {isNew ? 'Project Directory' : 'Project File Path'}
            </label>
            <input
              value={path}
              onChange={(e) => setPath(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && !isNew && handleSubmit()}
              placeholder={isNew ? '/home/user/projects/my-project' : '/home/user/projects/my-project.db'}
              className="burp-input w-full text-xs"
              autoFocus
            />
          </div>

          {isNew && (
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Project Name</label>
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && handleSubmit()}
                placeholder="My Assessment"
                className="burp-input w-full text-xs"
              />
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <button onClick={onCancel} className="burp-btn text-xs py-1">Cancel</button>
            <button
              onClick={handleSubmit}
              disabled={loading || !path.trim() || (isNew && !name.trim())}
              className="burp-btn-accent text-xs py-1 flex items-center gap-1.5 disabled:opacity-60"
            >
              {loading ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : isNew ? (
                <FolderPlus size={12} />
              ) : (
                <FolderOpen size={12} />
              )}
              {isNew ? 'Create' : 'Open'}
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}

type ProjectTab = 'project' | 'notebook'

export function ProjectTool() {
  const {
    projectInfo,
    isOpen,
    loading,
    error,
    createProject,
    openProject,
    closeProject,
    getInfo,
    saveHistory,
  } = useProjectStore()

  const [dialogMode, setDialogMode] = useState<DialogMode>(null)
  const [savingHistory, setSavingHistory] = useState(false)
  const [activeTab, setActiveTab] = useState<ProjectTab>('project')

  useEffect(() => {
    getInfo()
  }, [])

  const handleDialogSubmit = async (path: string, name: string) => {
    if (dialogMode === 'new') {
      await createProject(path, name)
    } else if (dialogMode === 'open') {
      await openProject(path)
    }
    setDialogMode(null)
  }

  const handleSaveHistory = async () => {
    setSavingHistory(true)
    await saveHistory()
    setSavingHistory(false)
  }

  return (
    <div className="flex flex-col h-full">
      <div className="flex border-b border-burp-border bg-burp-panel shrink-0">
        {(['project', 'notebook'] as const).map((tab) => (
          <button key={tab} onClick={() => setActiveTab(tab)} className={clsx('tool-tab', activeTab === tab && 'active')}>
            {tab === 'project' ? 'Project' : 'Notebook'}
          </button>
        ))}
      </div>

      {activeTab === 'notebook' ? (
        <div className="flex-1 min-h-0"><NotebookPanel /></div>
      ) : (
        <>
          {/* Status bar */}
      <div className="flex items-center gap-3 px-4 py-2.5 bg-burp-panel border-b border-burp-border shrink-0">
        <div className="flex items-center gap-2">
          <div
            className={clsx(
              'w-2 h-2 rounded-full shrink-0',
              isOpen ? 'bg-burp-status-2xx' : 'bg-burp-text-muted'
            )}
          />
          <span className="text-xs text-burp-text">
            {isOpen && projectInfo
              ? <><span className="text-burp-text-bright font-medium">{projectInfo.name}</span> — <span className="font-mono text-burp-text-muted">{projectInfo.path}</span></>
              : <span className="text-burp-text-muted">No project open</span>}
          </span>
        </div>

        {isOpen && projectInfo && (
          <span className="text-xs text-burp-text-muted ml-2">
            {projectInfo.entry_count.toLocaleString()} entries
          </span>
        )}

        <div className="flex-1" />

        {/* Refresh project info */}
        <button
          onClick={getInfo}
          disabled={loading}
          className="burp-btn py-1 px-2"
          title="Refresh project info"
        >
          <RefreshCw size={12} className={clsx(loading && 'animate-spin')} />
        </button>
      </div>

      {/* Error banner */}
      {error && (
        <div className="px-4 py-2 bg-burp-status-5xx/10 border-b border-burp-status-5xx/30 text-xs text-burp-status-5xx shrink-0">
          {error}
        </div>
      )}

      {/* Main content */}
      <div className="flex-1 overflow-y-auto p-6">
        <div className="max-w-xl mx-auto space-y-6">

          {/* Action buttons */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <button
              onClick={() => setDialogMode('new')}
              disabled={loading}
              className="burp-btn-accent flex flex-col items-center gap-2 py-4 text-xs disabled:opacity-60"
            >
              <FolderPlus size={20} />
              New Project
            </button>

            <button
              onClick={() => setDialogMode('open')}
              disabled={loading}
              className="burp-btn flex flex-col items-center gap-2 py-4 text-xs disabled:opacity-60"
            >
              <FolderOpen size={20} />
              Open Project
            </button>

            <button
              onClick={closeProject}
              disabled={loading || !isOpen}
              className="burp-btn flex flex-col items-center gap-2 py-4 text-xs disabled:opacity-60"
            >
              <FolderX size={20} />
              Close Project
            </button>

            <button
              onClick={handleSaveHistory}
              disabled={loading || !isOpen || savingHistory}
              className="burp-btn flex flex-col items-center gap-2 py-4 text-xs disabled:opacity-60"
            >
              {savingHistory ? (
                <div className="w-5 h-5 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
              ) : (
                <Save size={20} />
              )}
              Save History
            </button>
          </div>

          {/* Project info card */}
          {isOpen && projectInfo ? (
            <ProjectInfoCard info={projectInfo} />
          ) : (
            <div className="flex flex-col items-center justify-center py-16 text-burp-text-muted gap-4">
              <FolderOpen size={48} className="opacity-15" />
              <div className="text-center space-y-1">
                <div className="text-sm">No project open</div>
                <div className="text-xs">Create a new project or open an existing one to persist your session data.</div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Dialog */}
      <ProjectDialog
        mode={dialogMode}
        onSubmit={handleDialogSubmit}
        onCancel={() => setDialogMode(null)}
        loading={loading}
      />
        </>
      )}
    </div>
  )
}
