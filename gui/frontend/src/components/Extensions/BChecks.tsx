import { useState, useEffect, useCallback } from 'react'
import { Upload, FolderOpen, CheckCircle, RefreshCw } from 'lucide-react'
import { GetBChecks, ImportBCheckFiles, ImportBCheckDir, ToggleBCheck, DeleteBCheck } from '../../../wailsjs/go/main/App'
import { useToastStore } from '../../store/toastStore'
import clsx from 'clsx'

interface BCheckInfo {
  name: string
  author: string
  description: string
  tags: string[]
  enabled: boolean
  file_path: string
}

export function BChecks() {
  const [bchecks, setBchecks] = useState<BCheckInfo[]>([])
  const [selectedBCheck, setSelectedBCheck] = useState<BCheckInfo | null>(null)
  const [loading, setLoading] = useState(false)
  const addToast = useToastStore((s) => s.addToast)

  const refresh = useCallback(async () => {
    try {
      const items = await GetBChecks()
      setBchecks(items || [])
    } catch (e) {
      addToast(`Failed to load BChecks: ${e}`, 'error')
    }
  }, [addToast])

  useEffect(() => { refresh() }, [refresh])

  const handleImportResult = async (result: { imported: number; failed: number; errors: string[] } | null) => {
    if (!result) return
    if (result.imported > 0) {
      addToast(`Imported ${result.imported} BCheck file(s)`, 'success')
    }
    if (result.failed > 0) {
      const detail = result.errors?.length > 0
        ? result.errors.slice(0, 3).join('\n') + (result.errors.length > 3 ? `\n...and ${result.errors.length - 3} more` : '')
        : `${result.failed} file(s) could not be parsed`
      addToast(`Failed to import ${result.failed} file(s):\n${detail}`, 'error')
    }
    if (result.imported === 0 && result.failed === 0) {
      addToast('No BCheck files selected', 'warn')
    }
    await refresh()
  }

  const handleImportFiles = async () => {
    setLoading(true)
    try {
      const result = await ImportBCheckFiles()
      await handleImportResult(result)
    } catch (e) {
      addToast(`Import failed: ${e}`, 'error')
    } finally {
      setLoading(false)
    }
  }

  const handleImportDir = async () => {
    setLoading(true)
    try {
      const result = await ImportBCheckDir()
      await handleImportResult(result)
    } catch (e) {
      addToast(`Import failed: ${e}`, 'error')
    } finally {
      setLoading(false)
    }
  }

  const handleToggle = async (name: string, enabled: boolean) => {
    try {
      await ToggleBCheck(name, !enabled)
      await refresh()
    } catch (e) {
      addToast(`Toggle failed: ${e}`, 'error')
    }
  }

  const handleDelete = async (name: string) => {
    try {
      await DeleteBCheck(name)
      if (selectedBCheck?.name === name) setSelectedBCheck(null)
      await refresh()
      addToast('BCheck deleted', 'success')
    } catch (e) {
      addToast(`Delete failed: ${e}`, 'error')
    }
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <button
          onClick={handleImportFiles}
          disabled={loading}
          className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-50"
        >
          <Upload size={12} />
          Import Files
        </button>
        <button
          onClick={handleImportDir}
          disabled={loading}
          className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-50"
        >
          <FolderOpen size={12} />
          Import Directory
        </button>
        <button
          onClick={() => refresh()}
          disabled={loading}
          className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-50"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
          Refresh
        </button>
        <span className="ml-auto text-xs text-burp-text-muted">{bchecks.length} BChecks</span>
      </div>

      {/* List */}
      <div className="flex-1 overflow-y-auto">
        {bchecks.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full gap-4 text-burp-text-muted">
            <div className="text-sm">No BChecks loaded</div>
            <div className="text-xs">Import YAML-based active scan checks</div>
            <button
              onClick={handleImportFiles}
              disabled={loading}
              className="burp-btn-accent text-xs py-1 flex items-center gap-1.5 disabled:opacity-50"
            >
              <Upload size={12} />
              Import BCheck Files
            </button>
          </div>
        ) : (
          <div className="p-3 space-y-2">
            {bchecks.map((bc) => (
              <div
                key={bc.name}
                className={clsx(
                  'bg-burp-panel border rounded-lg p-3 cursor-pointer transition-colors hover:border-burp-accent/40',
                  selectedBCheck?.name === bc.name ? 'border-burp-accent' : 'border-burp-border'
                )}
                onClick={() => setSelectedBCheck(bc)}
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={bc.enabled}
                      onChange={(e) => { e.stopPropagation(); handleToggle(bc.name, bc.enabled) }}
                      className="accent-burp-accent mt-0.5"
                    />
                    <div>
                      <div className="text-xs font-semibold text-burp-text-bright">{bc.name}</div>
                      <div className="text-xs text-burp-text-muted">by {bc.author}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {bc.enabled && <CheckCircle size={14} className="text-burp-status-2xx" />}
                    <button
                      onClick={(e) => { e.stopPropagation(); handleDelete(bc.name) }}
                      className="text-xs text-burp-text-muted hover:text-burp-method-delete"
                    >
                      ×
                    </button>
                  </div>
                </div>
                {bc.description && (
                  <p className="text-xs text-burp-text-muted mt-1 ml-6">{bc.description}</p>
                )}
                {bc.tags && bc.tags.length > 0 && (
                  <div className="flex gap-1 mt-2 ml-6">
                    {bc.tags.map((tag) => (
                      <span key={tag} className="px-1.5 py-0.5 bg-burp-selected rounded text-[10px] text-burp-text-muted">
                        {tag}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
