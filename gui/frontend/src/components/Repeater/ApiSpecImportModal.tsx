import { useState } from 'react'
import { FileCode, CheckSquare, Square, Send, Upload } from 'lucide-react'
import clsx from 'clsx'
import { Modal } from '../Common/Modal'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useToastStore } from '../../store/toastStore'
import { openTextFile } from '../../utils/files'

export interface GeneratedRepeaterItem {
  name: string
  method: string
  url: string
  headers?: Record<string, string>
  body?: string
  raw_request: string
}

interface ApiGenGoApp {
  ParseOpenAPIToRepeater?: (specJSON: string, baseURLOverride: string, authHeader: string) => Promise<GeneratedRepeaterItem[]>
  ParseGraphQLSchemaToRepeater?: (schemaJSON: string, endpointURL: string, authHeader: string) => Promise<GeneratedRepeaterItem[]>
}

function getApiGenApp(): ApiGenGoApp {
  const w = window as unknown as { go?: { main?: { App?: ApiGenGoApp } } }
  return w.go?.main?.App ?? {}
}

export function ApiSpecImportModal({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) {
  const [specType, setSpecType] = useState<'openapi' | 'graphql'>('openapi')
  const [specText, setSpecText] = useState('')
  const [targetUrl, setTargetUrl] = useState('')
  const [authHeader, setAuthHeader] = useState('')
  const [items, setItems] = useState<GeneratedRepeaterItem[]>([])
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const toast = useToastStore((s) => s.addToast)

  const handleLoadFile = async () => {
    const file = await openTextFile('.json,.yaml,.yml,.graphql')
    if (file?.content) {
      setSpecText(file.content)
      setError(null)
    }
  }

  const handleParse = async () => {
    if (!specText.trim()) {
      setError('Paste or load a specification JSON document first.')
      return
    }
    const app = getApiGenApp()
    setLoading(true)
    setError(null)
    try {
      let generated: GeneratedRepeaterItem[] = []
      if (specType === 'openapi') {
        if (!app.ParseOpenAPIToRepeater) throw new Error('OpenAPI generator not available')
        generated = (await app.ParseOpenAPIToRepeater(specText, targetUrl.trim(), authHeader.trim())) || []
      } else {
        if (!app.ParseGraphQLSchemaToRepeater) throw new Error('GraphQL generator not available')
        if (!targetUrl.trim()) throw new Error('GraphQL endpoint URL is required')
        generated = (await app.ParseGraphQLSchemaToRepeater(specText, targetUrl.trim(), authHeader.trim())) || []
      }
      setItems(generated)
      setSelected(new Set(generated.map((_, i) => i)))
      if (generated.length === 0) {
        setError('No operations found in the provided specification.')
      }
    } catch (e) {
      setError(String(e))
      setItems([])
      setSelected(new Set())
    } finally {
      setLoading(false)
    }
  }

  const toggleIdx = (idx: number) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(idx)) next.delete(idx)
      else next.add(idx)
      return next
    })
  }

  const handleImportSelected = () => {
    const addTab = useRepeaterStore.getState().addTab
    let count = 0
    items.forEach((item, idx) => {
      if (!selected.has(idx)) return
      addTab({
        name: item.name,
        rawRequest: item.raw_request,
        url: item.url,
        method: item.method,
      })
      count++
    })
    toast(`Opened ${count} request(s) in Repeater`, 'success')
    onClose()
  }

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Import OpenAPI / GraphQL to Repeater">
      <div className="space-y-3 w-[640px] max-w-[90vw]">
        <div className="flex items-center gap-2">
          <div className="flex rounded border border-burp-border overflow-hidden">
            {(['openapi', 'graphql'] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => { setSpecType(t); setItems([]); setError(null) }}
                className={clsx(
                  'px-3 py-1 text-xs font-medium transition-colors',
                  specType === t ? 'bg-burp-accent text-white' : 'bg-burp-sidebar text-burp-text-muted hover:text-burp-text',
                )}
              >
                {t === 'openapi' ? 'OpenAPI / Swagger JSON' : 'GraphQL Introspection JSON'}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={handleLoadFile}
            className="burp-btn text-xs py-1 flex items-center gap-1 ml-auto"
          >
            <Upload size={11} /> Load File
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2">
          <div>
            <label className="block text-[10px] text-burp-text-muted mb-1">
              {specType === 'openapi' ? 'Base URL override (optional)' : 'GraphQL Endpoint URL (required)'}
            </label>
            <input
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder={specType === 'openapi' ? 'https://api.example.com' : 'https://api.example.com/graphql'}
              className="burp-input w-full text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-[10px] text-burp-text-muted mb-1">Authorization Header (optional)</label>
            <input
              value={authHeader}
              onChange={(e) => setAuthHeader(e.target.value)}
              placeholder="Bearer eyJ..."
              className="burp-input w-full text-xs font-mono"
            />
          </div>
        </div>

        <div>
          <label className="block text-[10px] text-burp-text-muted mb-1">
            {specType === 'openapi' ? 'OpenAPI 3.x / Swagger 2.0 JSON' : 'GraphQL Introspection Result JSON'}
          </label>
          <textarea
            value={specText}
            onChange={(e) => setSpecText(e.target.value)}
            rows={6}
            className="burp-input w-full text-xs font-mono resize-y"
            placeholder={specType === 'openapi' ? '{"openapi":"3.0.0","paths":{...}}' : '{"data":{"__schema":{...}}}'}
          />
        </div>

        {error && (
          <div className="text-xs text-red-400 bg-red-950/30 border border-red-800/50 rounded px-2.5 py-1.5">
            {error}
          </div>
        )}

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleParse}
            disabled={loading}
            className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1.5"
          >
            <FileCode size={12} /> {loading ? 'Parsing…' : 'Parse Spec'}
          </button>
          {items.length > 0 && (
            <>
              <span className="text-xs text-burp-text-muted">
                {selected.size} / {items.length} operations selected
              </span>
              <button
                type="button"
                onClick={() => setSelected(selected.size === items.length ? new Set() : new Set(items.map((_, i) => i)))}
                className="burp-btn text-[10px] py-0.5 ml-auto"
              >
                {selected.size === items.length ? 'Deselect All' : 'Select All'}
              </button>
            </>
          )}
        </div>

        {items.length > 0 && (
          <div className="max-h-48 overflow-y-auto border border-burp-border rounded divide-y divide-burp-border/40 bg-burp-bg">
            {items.map((item, idx) => {
              const checked = selected.has(idx)
              return (
                <button
                  key={`${item.method}-${item.url}-${idx}`}
                  type="button"
                  onClick={() => toggleIdx(idx)}
                  className="w-full text-left px-2.5 py-1.5 text-xs flex items-center gap-2 hover:bg-burp-selected/40"
                >
                  {checked ? <CheckSquare size={12} className="text-burp-accent shrink-0" /> : <Square size={12} className="text-burp-text-muted shrink-0" />}
                  <span className="font-mono font-bold text-[10px] w-14 text-burp-accent shrink-0">{item.method}</span>
                  <span className="font-mono truncate flex-1 text-burp-text">{item.name || item.url}</span>
                </button>
              )
            })}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1 border-t border-burp-border">
          <button type="button" onClick={onClose} className="burp-btn text-xs py-1 px-3">Cancel</button>
          <button
            type="button"
            onClick={handleImportSelected}
            disabled={selected.size === 0}
            className="burp-btn-accent text-xs py-1 px-3 flex items-center gap-1.5 disabled:opacity-40"
          >
            <Send size={11} /> Open {selected.size || ''} in Repeater
          </button>
        </div>
      </div>
    </Modal>
  )
}
