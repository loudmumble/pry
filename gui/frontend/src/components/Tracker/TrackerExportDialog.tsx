import { useState } from 'react'
import { Modal } from '../Common/Modal'
import { useToastStore } from '../../store/toastStore'

/**
 * Exports the tracker's issues to an external issue tracker or reporting
 * platform. Connection details (not tokens or API keys) are remembered for
 * the next export; secrets stay in memory only.
 */

type Target = 'jira' | 'gitlab' | 'defectdojo' | 'faraday' | 'plextrac'

interface FieldDef {
  key: string
  label: string
  type?: 'number' | 'password'
  placeholder?: string
  secret?: boolean
}

const TARGETS: Record<Target, { label: string; binding: string; fields: FieldDef[] }> = {
  jira: {
    label: 'Jira',
    binding: 'TrackerExportToJira',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://yourcompany.atlassian.net' },
      { key: 'project', label: 'Project key', placeholder: 'SEC' },
      { key: 'username', label: 'Username / email' },
      { key: 'token', label: 'API token', type: 'password', secret: true },
    ],
  },
  gitlab: {
    label: 'GitLab',
    binding: 'TrackerExportToGitLab',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://gitlab.com' },
      { key: 'project_id', label: 'Project ID', type: 'number' },
      { key: 'token', label: 'Personal access token', type: 'password', secret: true },
    ],
  },
  defectdojo: {
    label: 'DefectDojo',
    binding: 'TrackerExportToDefectDojo',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://defectdojo.example' },
      { key: 'product_id', label: 'Product ID', type: 'number' },
      { key: 'engagement_id', label: 'Engagement ID', type: 'number' },
      { key: 'test_type', label: 'Test type', placeholder: 'Pry Scan' },
      { key: 'api_key', label: 'API key', type: 'password', secret: true },
    ],
  },
  faraday: {
    label: 'Faraday',
    binding: 'TrackerExportToFaraday',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://faraday.example' },
      { key: 'workspace', label: 'Workspace' },
      { key: 'api_key', label: 'API token', type: 'password', secret: true },
    ],
  },
  plextrac: {
    label: 'PlexTrac',
    binding: 'TrackerExportToPlexTrac',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://yourtenant.plextrac.com' },
      { key: 'client_id', label: 'Client ID', type: 'number' },
      { key: 'report_id', label: 'Report ID', type: 'number' },
      { key: 'api_key', label: 'API key', type: 'password', secret: true },
    ],
  },
}

const STORAGE_KEY = 'pry.trackerExport'

function loadSaved(): Record<string, Record<string, string>> {
  try { return JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}') } catch { return {} }
}

function save(target: Target, values: Record<string, string>) {
  try {
    const all = loadSaved()
    const kept: Record<string, string> = {}
    for (const f of TARGETS[target].fields) if (!f.secret && values[f.key]) kept[f.key] = values[f.key]
    all[target] = kept
    localStorage.setItem(STORAGE_KEY, JSON.stringify(all))
  } catch { /* storage unavailable */ }
}

export function TrackerExportDialog({ isOpen, onClose, issueCount }: { isOpen: boolean; onClose: () => void; issueCount: number }) {
  const [target, setTarget] = useState<Target>('jira')
  const [values, setValues] = useState<Record<string, string>>(() => loadSaved().jira || {})
  const [busy, setBusy] = useState(false)
  const toast = useToastStore((s) => s.addToast)
  const def = TARGETS[target]

  const choose = (t: Target) => {
    setTarget(t)
    setValues(loadSaved()[t] || {})
  }

  const missing = def.fields.filter((f) => f.key !== 'test_type' && !String(values[f.key] || '').trim())

  const run = async () => {
    const app = (window as unknown as { go?: { main?: { App?: Record<string, (cfg: unknown) => Promise<unknown>> } } }).go?.main?.App
    const fn = app?.[def.binding]
    if (!fn) { toast('Exporting needs a rebuilt application (run ./install.sh)', 'warn'); return }
    const cfg: Record<string, string | number> = {}
    for (const f of def.fields) {
      const v = String(values[f.key] || '').trim()
      cfg[f.key] = f.type === 'number' ? Number(v) || 0 : v
    }
    setBusy(true)
    try {
      const result = await fn(cfg)
      save(target, values)
      const n = Array.isArray(result) ? result.length : typeof result === 'number' ? result : issueCount
      toast(`Exported ${n} issue(s) to ${def.label}`, 'success')
      onClose()
    } catch (e) {
      toast(`${def.label} export failed: ${e}`, 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Export all tracker issues" width="max-w-lg">
      <div className="p-4 space-y-3">
        <div className="flex gap-1 flex-wrap">
          {(Object.keys(TARGETS) as Target[]).map((t) => (
            <button
              key={t}
              onClick={() => choose(t)}
              className={t === target ? 'burp-btn-accent text-xs px-2 py-1' : 'burp-btn text-xs px-2 py-1'}
            >
              {TARGETS[t].label}
            </button>
          ))}
        </div>
        {def.fields.map((f) => (
          <div key={f.key}>
            <label className="block text-[10px] text-burp-text-muted mb-1">{f.label}</label>
            <input
              type={f.type === 'password' ? 'password' : 'text'}
              inputMode={f.type === 'number' ? 'numeric' : undefined}
              value={values[f.key] || ''}
              placeholder={f.placeholder}
              onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
              className="burp-input w-full text-xs px-2 py-1"
              autoComplete="off"
            />
          </div>
        ))}
        <p className="text-[10px] text-burp-text-muted">
          Every issue in the tracker (not only the ones listed) is sent, each as a separate item. Connection details are remembered; tokens and API keys are not.
        </p>
        <div className="flex justify-end gap-2 pt-1">
          <button onClick={onClose} className="burp-btn text-xs px-3 py-1">Cancel</button>
          <button onClick={() => void run()} disabled={busy || missing.length > 0 || issueCount === 0} className="burp-btn-accent text-xs px-3 py-1 disabled:opacity-40" title={missing.length ? `Fill in: ${missing.map((m) => m.label).join(', ')}` : undefined}>
            {busy ? 'Exporting…' : `Export to ${def.label}`}
          </button>
        </div>
      </div>
    </Modal>
  )
}
