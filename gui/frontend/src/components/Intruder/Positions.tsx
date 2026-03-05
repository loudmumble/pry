import { useState } from 'react'
import clsx from 'clsx'
import { Play, Wand2 } from 'lucide-react'
import { useIntruderStore } from '../../store/intruderStore'
import { MonacoEditor } from '../Common/MonacoEditor'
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
  const { template, setTemplate, attackType, setAttackType, startAttack, setActiveTab } = useIntruderStore()
  const [autoMarking, setAutoMarking] = useState(false)

  const handleAutoMark = async () => {
    setAutoMarking(true)
    try {
      const positions = await GetIntruderPositions(template)
      // Wrap detected parameters in § markers
      let result = template
      // Process in reverse order to preserve indices
      for (const pos of [...positions].reverse()) {
        result =
          result.substring(0, pos.Index) +
          '§' +
          pos.Name +
          '§' +
          result.substring(pos.Index + pos.FullMatch.length)
      }
      setTemplate(result)
    } catch (e) {
      console.error(e)
    } finally {
      setAutoMarking(false)
    }
  }

  const handleStartAttack = async () => {
    await startAttack()
    setActiveTab('results')
  }

  // Count markers
  const markerCount = (template.match(/§/g) || []).length / 2

  return (
    <div className="flex h-full">
      {/* Editor */}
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
            onClick={() => setTemplate('GET / HTTP/1.1\r\nHost: §example.com§\r\nUser-Agent: PROTEUS/1.0\r\n\r\n')}
            className="burp-btn text-xs py-1"
          >
            Clear
          </button>
        </div>
        <div className="flex-1 min-h-0">
          <MonacoEditor
            value={template}
            onChange={setTemplate}
            height="100%"
          />
        </div>
      </div>

      {/* Attack type selector */}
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
    </div>
  )
}
