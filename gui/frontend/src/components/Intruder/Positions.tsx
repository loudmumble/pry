import { useState, useRef, useCallback } from 'react'
import clsx from 'clsx'
import { Play, Wand2, X, Plus, ArrowLeftRight, Terminal, Copy, Send, Globe, Bug, FileCode } from 'lucide-react'
import { useIntruderStore } from '../../store/intruderStore'
import { useToastStore } from '../../store/toastStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useNavigationStore } from '../../store/navigationStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { ContextMenu, ContextMenuItem } from '../Common/ContextMenu'
import { useComparerStore } from '../../store/comparerStore'
import { changeMethodInRaw, copyAsCurl, copyAsFetch, copyAsWget, copyAsPowershell, copyAsFfuf, copyAsGobuster, copyAsPython, parseRawRequest, writeClipboard, extractUrlFromRaw } from '../../utils/copyAs'
import { GetIntruderPositions } from '../../../wailsjs/go/main/App'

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
  const { template, setTemplate, attackType, setAttackType, startAttack, setActiveTab, syncPayloadSetCount } = useIntruderStore()
  const [autoMarking, setAutoMarking] = useState(false)
  const editorSelectionRef = useRef<{ start: number; end: number } | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number } | null>(null)

  const getEditorContextItems = useCallback((): ContextMenuItem[] => {
    const toast = useToastStore.getState().addToast
    const parsed = parseRawRequest(template)
    const url = parsed.url || extractUrlFromRaw(template)
    const body = parsed.body || ''
    const hasBody = body.length > 0

    return [
      {
        label: 'Send to Repeater',
        icon: <Send size={12} />,
        action: () => {
          const { addTab } = useRepeaterStore.getState()
          addTab({ rawRequest: template, url, method: parsed.method })
          useNavigationStore.getState().highlightTool('repeater')
          toast('Sent to Repeater', 'success')
        },
      },
      {
        label: 'Send to Comparer',
        icon: <ArrowLeftRight size={12} />,
        action: () => { useComparerStore.getState().setTextA(template); useNavigationStore.getState().highlightTool('comparer'); toast('Sent to Comparer', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Copy URL',
        icon: <Copy size={12} />,
        action: () => { void navigator.clipboard.writeText(url); toast('URL copied', 'success') },
      },
      {
        label: 'Copy as curl',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsCurl(parsed.method, url, parsed.headers, body))
          toast('Copied as curl', 'success')
        },
      },
      {
        label: 'Copy as fetch',
        icon: <Globe size={12} />,
        action: () => {
          writeClipboard(copyAsFetch(parsed.method, url, parsed.headers, body))
          toast('Copied as fetch', 'success')
        },
      },
      {
        label: 'Copy as wget',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsWget(url, parsed.headers))
          toast('Copied as wget', 'success')
        },
      },
      {
        label: 'Copy as PowerShell',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsPowershell(parsed.method, url, parsed.headers, body))
          toast('Copied as PowerShell', 'success')
        },
      },
      {
        label: 'Copy as ffuf',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsFfuf(url))
          toast('Copied as ffuf', 'success')
        },
      },
      {
        label: 'Copy as gobuster',
        icon: <Terminal size={12} />,
        action: () => {
          writeClipboard(copyAsGobuster(url))
          toast('Copied as gobuster', 'success')
        },
      },
      {
        label: 'Copy as dirsearch',
        icon: <Terminal size={12} />,
        action: () => {
          const isHttps = url.toLowerCase().startsWith('https')
          const host = parsed.headers?.Host || new URL(url).host
          let cmd = `dirsearch -u '${isHttps ? 'https' : 'http'}://${host}/'`
          const cookie = parsed.headers?.Cookie
          if (cookie) cmd += ` --cookie='${cookie}'`
          const ua = parsed.headers?.['User-Agent']
          if (ua) cmd += ` --user-agent='${ua}'`
          void navigator.clipboard.writeText(cmd)
          toast('Copied as dirsearch', 'success')
        },
      },
      {
        label: 'Copy as sqlmap',
        icon: <Bug size={12} />,
        action: () => {
          let cmd = `sqlmap -u '${url}'`
          if (hasBody) cmd += ` --data='${body.replace(/'/g, "'\\''")}'`
          const cookie = parsed.headers?.Cookie
          if (cookie) cmd += ` --cookie='${cookie}'`
          cmd += ' --batch --random-agent'
          void navigator.clipboard.writeText(cmd)
          toast('Copied as sqlmap', 'success')
        },
      },
      {
        label: 'Copy as Python requests',
        icon: <FileCode size={12} />,
        action: () => {
          writeClipboard(copyAsPython(parsed.method, url, parsed.headers, body))
          toast('Copied as Python', 'success')
        },
      },
      {
        label: 'Copy request',
        icon: <Copy size={12} />,
        action: () => { writeClipboard(template); toast('Request copied', 'success') },
      },
      { label: '', action: () => {}, divider: true },
      {
        label: 'Change Request Method',
        icon: <ArrowLeftRight size={12} />,
        action: () => {},
        children: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'HEAD'].map((m) => ({
          label: m,
          action: () => {
            const updated = changeMethodInRaw(template, m)
            setTemplate(updated)
            toast(`Method changed to ${m}`, 'success')
          },
        })),
      },
    ]
  }, [template, setTemplate])

  const handleAutoMark = async () => {
    setAutoMarking(true)
    try {
      const positions = await GetIntruderPositions(template)
      let result = template
      for (const pos of [...positions].reverse()) {
        result =
          result.substring(0, pos.Index) +
          '§' +
          pos.Name +
          '§' +
          result.substring(pos.Index + pos.FullMatch.length)
      }
      setTemplate(result)
      updatePositionCount(result)
    } catch (e) {
      console.error(e)
    } finally {
      setAutoMarking(false)
    }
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
            disabled={autoMarking}
            className="burp-btn flex items-center gap-1.5 text-xs py-1 disabled:opacity-60"
          >
            <Wand2 size={12} />
            {autoMarking ? 'Marking...' : 'Auto §'}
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
        <div className="section-header">Attack Type</div>
        <div className="p-3 space-y-2 flex-1">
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

        <div className="p-3 border-t border-burp-border">
          <button
            onClick={handleStartAttack}
            className="burp-btn-accent w-full flex items-center justify-center gap-2 py-2 text-sm font-semibold"
          >
            <Play size={14} />
            Start Attack
          </button>
        </div>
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
