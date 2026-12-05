import { useEffect, useRef, useState } from 'react'
import { Upload, Trash2, CheckCircle, XCircle, Layers, Copy, Save, Eye } from 'lucide-react'
import { useExtensionStore, ExtensionLog } from '../../store/extensionStore'
import { useToastStore } from '../../store/toastStore'
import { SplitPane } from '../Common/SplitPane'
import { LoadExtensionDialog } from '../../../wailsjs/go/main/App'
import { showPrompt } from '../../store/promptStore'
import clsx from 'clsx'

export function Installed() {
  const {
    extensions,
    profiles,
    customProfiles,
    activeProfile,
    logs,
    selectedExtension,
    setSelectedExtension,
    fetchExtensions,
    fetchProfiles,
    applyProfile,
    unloadExtension,
    toggleExtension,
    saveCustomProfile,
    loading,
  } = useExtensionStore()

  const addToast = useToastStore((s) => s.addToast)
  const logRef = useRef<HTMLDivElement>(null)
  const [showAll, setShowAll] = useState(true)

  useEffect(() => {
    fetchExtensions()
    fetchProfiles()
  }, [])

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight
    }
  }, [logs])

  const handleLoadExtension = async () => {
    try {
      const name = await LoadExtensionDialog()
      if (name) {
        await fetchExtensions()
      }
    } catch (e) {
      addToast('Failed to load extension', 'error')
    }
  }

  const handleDedupe = () => {
    const seen = new Map<string, typeof extensions[number]>()
    const dupes: string[] = []
    for (const ext of extensions) {
      if (seen.has(ext.id)) {
        const existing = seen.get(ext.id)
        if (existing && existing.builtin && !ext.builtin) {
          dupes.push(ext.id)
        } else if (existing && !existing.builtin && ext.builtin) {
          dupes.push(existing.id)
          seen.set(ext.id, ext)
        } else {
          dupes.push(ext.id)
        }
      } else {
        seen.set(ext.id, ext)
      }
    }
    if (dupes.length === 0) {
      addToast('No duplicates found', 'info')
      return
    }
    for (const id of dupes) {
      unloadExtension(id)
    }
    addToast(`Removed ${dupes.length} duplicate(s)`, 'success')
    fetchExtensions()
  }

  const handleSaveProfile = async () => {
    const name = await showPrompt('Save Extension Profile', 'Enter a name for this profile:', '', {
      placeholder: 'e.g. API Testing',
      confirmLabel: 'Save',
    })
    if (!name || !name.trim()) return
    saveCustomProfile(name.trim())
    addToast(`Profile "${name.trim()}" saved`, 'success')
  }

  const handleProfileChange = (value: string) => {
    if (value) {
      applyProfile(value)
    }
  }

  const getLevelColor = (level: string) => {
    switch (level?.toLowerCase()) {
      case 'error': return 'text-burp-method-delete'
      case 'warn': return 'text-burp-method-put'
      case 'info': return 'text-burp-method-get'
      default: return 'text-burp-text-muted'
    }
  }

  const displayExtensions = showAll
    ? extensions
    : extensions.filter((ext) => ext.enabled)

  const allProfiles = [...profiles, ...customProfiles]

  return (
    <div className="flex flex-col h-full">
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <button
          onClick={handleLoadExtension}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
        >
          <Upload size={12} />
          Load Extension
        </button>

        <button
          onClick={handleDedupe}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
          title="Remove user-installed duplicates where a built-in with the same ID exists"
        >
          <Copy size={12} />
          De-duplicate
        </button>

        <label className="flex items-center gap-1.5 text-xs text-burp-text-muted cursor-pointer select-none">
          <Eye size={12} />
          <input
            type="checkbox"
            checked={showAll}
            onChange={(e) => setShowAll(e.target.checked)}
            className="accent-burp-accent"
          />
          Show All
        </label>

        {allProfiles.length > 0 && (
          <div className="flex items-center gap-1.5">
            <Layers size={12} className="text-burp-text-muted" />
            <select
              value={activeProfile || ''}
              onChange={(e) => handleProfileChange(e.target.value)}
              className="burp-input text-xs py-1 px-2 min-w-[160px]"
              title="Apply extension profile"
            >
              <option value="">Profile: Custom</option>
              {allProfiles.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
            <button
              onClick={handleSaveProfile}
              className="burp-btn flex items-center gap-1.5 text-xs py-1"
              title="Save current state as a custom profile"
            >
              <Save size={12} />
              Save Profile
            </button>
          </div>
        )}

        {allProfiles.length === 0 && (
          <button
            onClick={handleSaveProfile}
            className="burp-btn flex items-center gap-1.5 text-xs py-1"
            title="Save current state as a custom profile"
          >
            <Save size={12} />
            Save Profile
          </button>
        )}

        <span className="ml-auto text-xs text-burp-text-muted">
          {displayExtensions.length}{!showAll ? ` / ${extensions.length}` : ''} extension{extensions.length !== 1 ? 's' : ''} loaded
        </span>
      </div>

      <div className="flex-1 min-h-0">
        <SplitPane vertical defaultSizes={[60, 40]}>
          <div className="h-full flex flex-col overflow-hidden">
            <div className="flex-1 overflow-y-auto">
            <table className="w-full text-xs border-collapse">
              <thead className="sticky top-0 z-10 bg-burp-sidebar">
                <tr>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium w-8">On</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Name</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Version</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Author</th>
                  <th className="text-left px-3 py-1.5 text-burp-text-muted font-medium">Status</th>
                  <th className="text-right px-3 py-1.5 text-burp-text-muted font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="overflow-auto">
                {displayExtensions.map((ext) => (
                  <tr
                    key={ext.id}
                    className={clsx(
                      'border-b border-burp-border/30 cursor-pointer hover:bg-burp-selected/60 transition-colors',
                      selectedExtension?.id === ext.id && 'bg-burp-selected border-l-2 border-l-burp-accent'
                    )}
                    onClick={() => setSelectedExtension(ext)}
                  >
                    <td className="px-3 py-2">
                      <input
                        type="checkbox"
                        checked={ext.enabled}
                        onChange={(e) => { e.stopPropagation(); toggleExtension(ext.id, e.target.checked) }}
                        className="accent-burp-accent"
                      />
                    </td>
                    <td className="px-3 py-2">
                      <div className="text-burp-text font-medium">
                        {ext.name}
                        {ext.builtin && (
                          <span className="ml-1.5 px-1 py-0.5 text-[10px] bg-burp-accent/20 text-burp-accent rounded">
                            built-in
                          </span>
                        )}
                      </div>
                      {ext.description && (
                        <div className="text-[11px] text-burp-text-muted truncate max-w-[400px]">
                          {ext.description.length > 80 ? ext.description.slice(0, 80) + '…' : ext.description}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2 text-burp-text-muted font-mono">{ext.version}</td>
                    <td className="px-3 py-2 text-burp-text-muted">{ext.author}</td>
                    <td className="px-3 py-2">
                      {ext.has_errors ? (
                        <span className="flex items-center gap-1 text-burp-method-delete">
                          <XCircle size={12} /> Error
                        </span>
                      ) : ext.enabled ? (
                        <span className="flex items-center gap-1 text-burp-status-2xx">
                          <CheckCircle size={12} /> Running
                        </span>
                      ) : (
                        <span className="text-burp-text-muted">Disabled</span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={(e) => { e.stopPropagation(); unloadExtension(ext.id) }}
                        className="text-burp-method-delete hover:opacity-70 p-1"
                        title="Unload"
                      >
                        <Trash2 size={12} />
                      </button>
                    </td>
                  </tr>
                ))}
                {displayExtensions.length === 0 && !loading && (
                  <tr>
                    <td colSpan={6} className="text-center py-8 text-burp-text-muted">
                      {showAll
                        ? 'No extensions loaded. Click "Load Extension" to add one.'
                        : 'No enabled extensions. Toggle "Show All" to see disabled ones.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
            </div>

            {selectedExtension && (
              <div className="border-t border-burp-border p-3 bg-burp-panel">
                <div className="text-xs text-burp-text-muted mb-1 font-semibold uppercase tracking-wider">
                  {selectedExtension.name} — Details
                </div>
                <p className="text-xs text-burp-text">{selectedExtension.description || 'No description'}</p>
                {selectedExtension.has_errors && (
                  <div className="mt-2 text-xs text-burp-method-delete bg-red-950/20 border border-red-900/50 rounded p-2">
                    Extension has errors. Check the output log below.
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="h-full flex flex-col bg-burp-bg">
            <div className="section-header">Extension Output</div>
            <div
              ref={logRef}
              className="flex-1 overflow-y-auto p-2 font-mono text-xs space-y-0.5"
            >
              {logs.length === 0 ? (
                <div className="text-burp-text-muted text-center py-4">No output yet</div>
              ) : (
                logs.map((log: ExtensionLog) => (
                  <div key={log.id} className="flex gap-2">
                    <span className="text-burp-text-muted shrink-0">
                      {log.timestamp.toLocaleTimeString()}
                    </span>
                    <span className="text-burp-text-muted shrink-0 w-12 uppercase text-[10px]">
                      {log.extensionId.substring(0, 8)}
                    </span>
                    <span className={getLevelColor(log.level)}>[{log.level}]</span>
                    <span className="text-burp-text break-all">{log.message}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </SplitPane>
      </div>
    </div>
  )
}

