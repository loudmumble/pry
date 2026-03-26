import { useState, useRef, useCallback, useMemo } from 'react'
import clsx from 'clsx'
import { Play, Wand2, X, Plus, ArrowLeftRight } from 'lucide-react'
import { useIntruderStore, autoMarkPositions } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { InspectorView } from '../Common/InspectorView'
import { parseRawRequest, extractUrlFromRaw, changeMethodInRaw } from '../../utils/copyAs'
import { clipboardSection, sep, copyAsSubmenu, sendToSection, scanSection } from '../../utils/contextMenuItems'

type AttackType = 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb'

const attackTypes: { id: AttackType; name: string; description: string }[] = [
  {
    id: 'sniper',
    name: 'Sniper',
    description: 'Single payload set. Attacks each position in turn.',
  },
  {
    id: 'battering_ram',
    name: 'Battering Ram',
    description: 'Single payload set. Same payload in all positions simultaneously.',
  },
  {
    id: 'pitchfork',
    name: 'Pitchfork',
    description: 'Multiple payload sets. Iterates through sets in parallel.',
  },
  {
    id: 'cluster_bomb',
    name: 'Cluster Bomb',
    description: 'Multiple payload sets. All combinations tested.',
  },
]

export function Positions() {
  const { template, scheme, setTemplate, attackType, setAttackType, startAttack, setActiveTab, syncPayloadSetCount } = useIntruderStore()
  const addToast = useToastStore((s) => s.addToast)
  const editorSelectionRef = useRef<{ start: number; end: number } | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number } | null>(null)
  const [rightTab, setRightTab] = useState<'type' | 'inspector'>('type')

  const parsedRequest = useMemo(() => {
    const p = parseRawRequest(template, undefined, scheme)
    const url = p.url || extractUrlFromRaw(template, scheme)
    const headers: Record<string, string[]> = {}
    for (const [k, v] of Object.entries(p.headers || {})) headers[k] = [v as string]
    return { method: p.method || 'GET', url, headers, body: p.body || '' }
  }, [template, scheme])

  const getEditorContextItems = useCallback((): ContextMenuItem[] => {
    const parsed = parseRawRequest(template, undefined, scheme)
    const url = parsed.url || extractUrlFromRaw(template, scheme)

    const methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD']
    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu(parsed.method, url),
      sep(),
      ...sendToSection(template, url, parsed.method),
      sep(),
      ...scanSection(url),
      sep(),
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: methods.map((m) => ({
          label: m,
          action: () => {
            const updated = changeMethodInRaw(template, m)
            setTemplate(updated)
            addToast(`Method changed to ${m}`, 'success')
          },
        })),
      },
    ]
  }, [template, scheme])

  const handleAutoMark = () => {
    // Client-side auto-detection: marks query params, POST body, cookies, JSON values
    const marked = autoMarkPositions(template)
    setTemplate(marked)
    updatePositionCount(marked)
  }

  const handleClearMarkers = () => {
    const cleaned = template.replace(/§/g, '')
    setTemplate(cleaned)
    syncPayloadSetCount(0)
  }

  const handleAddMarker = () => {
    const sel = editorSelectionRef.current
    if (sel && sel.start !== sel.end) {
      const before = template.substring(0, sel.start)
      const selected = template.substring(sel.start, sel.end)
      const after = template.substring(sel.end)
      const newTemplate = before + '§' + selected + '§' + after
      setTemplate(newTemplate)
      updatePositionCount(newTemplate)
    } else {
      const cursor = sel?.start ?? template.length
      const newTemplate = template.substring(0, cursor) + '§§' + template.substring(cursor)
      setTemplate(newTemplate)
      updatePositionCount(newTemplate)
    }
  }

  const updatePositionCount = (tmpl: string) => {
    const count = (tmpl.match(/§/g) || []).length / 2
    syncPayloadSetCount(count)
  }

  const handleTemplateChange = useCallback((value: string) => {
    setTemplate(value)
    const count = (value.match(/§/g) || []).length / 2
    syncPayloadSetCount(count)
  }, [setTemplate, syncPayloadSetCount])

  const handleStartAttack = async () => {
    await startAttack()
    setActiveTab('results')
  }

  const markerCount = (template.match(/§/g) || []).length / 2

  return (
    <div className="flex h-full">
      <div className="flex-1 flex flex-col min-w-0">
        <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
          <span className="text-xs text-burp-text-muted">
            Mark parameters with <span className="font-mono text-burp-accent">§value§</span> to create payload positions
          </span>
          <span className="ml-auto text-xs text-burp-text-muted">
            {markerCount} position{markerCount !== 1 ? 's' : ''} defined
          </span>
          <button
            onClick={handleAutoMark}
            disabled={false}
            className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
          >
            <Wand2 size={12} />
            'Auto §'
          </button>
          <button
            onClick={handleAddMarker}
            className="burp-btn flex items-center gap-1.5 text-xs py-1"
            title="Wrap selection in § markers (or insert empty §§ at cursor)"
          >
            <Plus size={12} />
            Add §
          </button>
          <button
            onClick={handleClearMarkers}
            className="burp-btn flex items-center gap-1.5 text-xs py-1"
            title="Remove all § markers from template"
          >
            <X size={12} />
            Clear §
          </button>
        </div>
        <div className="flex-1 min-h-0" onContextMenu={(e) => { e.preventDefault(); setContextMenu({ x: e.clientX, y: e.clientY }) }}>
          <MonacoEditor
            value={template}
            onChange={handleTemplateChange}
            onSelectionChange={(start, end) => {
              editorSelectionRef.current = { start, end }
            }}
            height="100%"
          />
        </div>
      </div>

      <div className="w-64 border-l border-burp-border flex flex-col bg-burp-sidebar">
        <div className="flex border-b border-burp-border shrink-0">
          {(['type', 'inspector'] as const).map((tab) => (
            <button
              key={tab}
              onClick={() => setRightTab(tab)}
              className={clsx(
                'flex-1 text-xs py-1.5 transition-colors',
                rightTab === tab
                  ? 'bg-burp-bg text-burp-text-bright border-b-2 border-burp-accent'
                  : 'text-burp-text-muted hover:text-burp-text'
              )}
            >
              {tab === 'type' ? 'Attack Type' : 'Inspector'}
            </button>
          ))}
        </div>

        {rightTab === 'type' && (
          <>
            <div className="p-3 space-y-2 flex-1 overflow-y-auto">
              {attackTypes.map((type) => (
                <button
                  key={type.id}
                  onClick={() => setAttackType(type.id)}
                  className={clsx(
                    'w-full text-left p-2.5 rounded border transition-all',
                    attackType === type.id
                      ? 'border-burp-accent bg-burp-selected text-burp-text-bright'
                      : 'border-burp-border bg-burp-bg text-burp-text hover:border-burp-accent/50'
                  )}
                >
                  <div className="font-semibold text-xs mb-1">{type.name}</div>
                  <div className="text-xs text-burp-text-muted leading-tight">{type.description}</div>
                </button>
              ))}
            </div>
            <div className="p-3 border-t border-burp-border shrink-0">
              <button
                onClick={handleStartAttack}
                className="burp-btn-accent w-full flex items-center justify-center gap-2 py-2 text-sm font-semibold"
              >
                <Play size={14} />
                Start Attack
              </button>
            </div>
          </>
        )}

        {rightTab === 'inspector' && (
          <div className="flex-1 min-h-0 overflow-hidden">
            <InspectorView
              method={parsedRequest.method}
              url={parsedRequest.url}
              protocol="HTTP/1.1"
              headers={parsedRequest.headers}
              body={parsedRequest.body}
            />
          </div>
        )}
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getEditorContextItems()}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  )
}
