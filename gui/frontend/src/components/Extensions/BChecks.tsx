import { useState } from 'react'
import { Plus, Upload, CheckCircle } from 'lucide-react'
import { Modal } from '../Common/Modal'
import clsx from 'clsx'

interface BCheck {
  id: string
  name: string
  author: string
  description: string
  tags: string[]
  enabled: boolean
  content: string
}

const SAMPLE_BCHECK = `metadata:
  language: v2-beta
  name: "My BCheck"
  description: "Checks for XSS in URL parameters"
  author: "Proteus User"
  tags: xss

given request then
  if {latest.response} matches "alert(" then
    report issue:
      severity: high
      confidence: firm
      detail: "Possible XSS detected"
      remediation: "Sanitize user input"
  end if
`

export function BChecks() {
  const [bchecks, setBchecks] = useState<BCheck[]>([])
  const [showAddModal, setShowAddModal] = useState(false)
  const [newContent, setNewContent] = useState(SAMPLE_BCHECK)
  const [selectedBCheck, setSelectedBCheck] = useState<BCheck | null>(null)

  const handleAdd = () => {
    // Parse YAML name
    const nameMatch = newContent.match(/name:\s+"?([^"\n]+)"?/)
    const authorMatch = newContent.match(/author:\s+"?([^"\n]+)"?/)
    const descMatch = newContent.match(/description:\s+"?([^"\n]+)"?/)
    const tagsMatch = newContent.match(/tags:\s+([^\n]+)/)

    const bc: BCheck = {
      id: `bc-${Date.now()}`,
      name: nameMatch?.[1] || 'Untitled BCheck',
      author: authorMatch?.[1] || 'Unknown',
      description: descMatch?.[1] || '',
      tags: tagsMatch?.[1]?.split(',').map((t) => t.trim()) || [],
      enabled: true,
      content: newContent,
    }

    setBchecks((prev) => [...prev, bc])
    setShowAddModal(false)
    setNewContent(SAMPLE_BCHECK)
  }

  const toggleBCheck = (id: string) => {
    setBchecks((prev) =>
      prev.map((bc) => (bc.id === id ? { ...bc, enabled: !bc.enabled } : bc))
    )
  }

  const deleteBCheck = (id: string) => {
    setBchecks((prev) => prev.filter((bc) => bc.id !== id))
    if (selectedBCheck?.id === id) setSelectedBCheck(null)
  }

  const handleLoadFile = () => {
    const input = document.createElement('input')
    input.type = 'file'
    input.accept = '.yaml,.yml'
    input.onchange = (e) => {
      const file = (e.target as HTMLInputElement).files?.[0]
      if (file) {
        const reader = new FileReader()
        reader.onload = (ev) => {
          setNewContent(ev.target?.result as string || SAMPLE_BCHECK)
          setShowAddModal(true)
        }
        reader.readAsText(file)
      }
    }
    input.click()
  }

  return (
    <div className="flex flex-col h-full">
      {/* Toolbar */}
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <button
          onClick={() => { setNewContent(SAMPLE_BCHECK); setShowAddModal(true) }}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
        >
          <Plus size={12} />
          Add BCheck
        </button>
        <button
          onClick={handleLoadFile}
          className="burp-btn flex items-center gap-1.5 text-xs py-1"
        >
          <Upload size={12} />
          Load File
        </button>
        <span className="ml-auto text-xs text-burp-text-muted">{bchecks.length} BChecks</span>
      </div>

      {/* List */}
      <div className="flex-1 overflow-y-auto">
        {bchecks.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full gap-4 text-burp-text-muted">
            <div className="text-sm">No BChecks loaded</div>
            <div className="text-xs">Add YAML-based active scan checks</div>
            <button
              onClick={() => { setNewContent(SAMPLE_BCHECK); setShowAddModal(true) }}
              className="burp-btn-accent text-xs py-1 flex items-center gap-1.5"
            >
              <Plus size={12} />
              Add First BCheck
            </button>
          </div>
        ) : (
          <div className="p-3 space-y-2">
            {bchecks.map((bc) => (
              <div
                key={bc.id}
                className={clsx(
                  'bg-burp-panel border rounded-lg p-3 cursor-pointer transition-colors hover:border-burp-accent/40',
                  selectedBCheck?.id === bc.id ? 'border-burp-accent' : 'border-burp-border'
                )}
                onClick={() => setSelectedBCheck(bc)}
              >
                <div className="flex items-start justify-between">
                  <div className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={bc.enabled}
                      onChange={(e) => { e.stopPropagation(); toggleBCheck(bc.id) }}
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
                      onClick={(e) => { e.stopPropagation(); deleteBCheck(bc.id) }}
                      className="text-xs text-burp-text-muted hover:text-burp-method-delete"
                    >
                      ×
                    </button>
                  </div>
                </div>
                {bc.description && (
                  <p className="text-xs text-burp-text-muted mt-1 ml-6">{bc.description}</p>
                )}
                {bc.tags.length > 0 && (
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

      {/* Add BCheck modal */}
      <Modal
        isOpen={showAddModal}
        onClose={() => setShowAddModal(false)}
        title="Add BCheck"
        width="max-w-3xl"
      >
        <div className="space-y-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">BCheck YAML</label>
            <textarea
              value={newContent}
              onChange={(e) => setNewContent(e.target.value)}
              className="burp-input w-full h-64 text-xs font-mono resize-none"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setShowAddModal(false)} className="burp-btn text-xs py-1">Cancel</button>
            <button onClick={handleAdd} className="burp-btn-accent text-xs py-1">Add BCheck</button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
