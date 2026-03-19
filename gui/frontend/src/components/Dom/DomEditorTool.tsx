import { useState, useEffect, useCallback, useRef, type ReactNode } from 'react'
import {
  Code2,
  Shield,
  Zap,
  Plus,
  Trash2,
  Pencil,
  Play,
  Search,
  ToggleLeft,
  ToggleRight,
  ChevronDown,
  ChevronUp,
  ChevronRight,
  Copy,
  AlertTriangle,
  TreePine,
  MousePointerClick,
  Download,
  Upload,
} from 'lucide-react'
import {
  DomGetRules,
  DomAddRule,
  DomUpdateRule,
  DomDeleteRule,
  DomToggleRule,
  DomGetPresets,
  DomApplyRules,
  DomDetectInjectionPoints,
  DomAddPreset,
} from '../../../wailsjs/go/main/App'
import { useToastStore } from '../../store/toastStore'
import { MonacoEditor } from '../Common/MonacoEditor'
import { SplitPane } from '../Common/SplitPane'
import { Modal } from '../Common/Modal'

// ─── Local type definitions (match Wails-generated Go struct shapes) ──────────

interface DomRule {
  id: number
  name: string
  description: string
  rule_type: string
  target_url_pattern: string
  css_selector: string
  action: string
  payload: string
  position: string
  enabled: boolean
}

interface DomPreset {
  name: string
  rule_type: string
  action: string
  payload: string
  position: string
  description: string
}

interface DomModification {
  rule: string
  type: string
}

interface DomApplyResult {
  html: string
  modifications: DomModification[]
}

interface DomInjectionPoint {
  type: string
  location: string
  parameter: string
  evidence: string
  confidence: string
}

// ─── UI constants ─────────────────────────────────────────────────────────────

const RULE_TYPES = [
  'inject_script',
  'modify_form',
  'replace_element',
  'inject_css',
  'strip_header',
  'modify_attribute',
  'hide_element',
  'enable_disabled',
  'remove_js',
  'remove_maxlength',
] as const

type RuleType = (typeof RULE_TYPES)[number]

const ACTIONS = ['inject', 'replace_action', 'replace', 'remove'] as const

type ActionType = (typeof ACTIONS)[number]

const POSITIONS = ['head', 'start', 'body', 'append'] as const

type PositionType = (typeof POSITIONS)[number]

const RULE_TYPE_LABELS: Record<RuleType, string> = {
  inject_script: 'Inject Script',
  modify_form: 'Modify Form',
  replace_element: 'Replace Element',
  inject_css: 'Inject CSS',
  strip_header: 'Strip Header',
  modify_attribute: 'Modify Attribute',
  hide_element: 'Hide Element',
  enable_disabled: 'Enable Disabled',
  remove_js: 'Remove JS',
  remove_maxlength: 'Remove Maxlength',
}

const NO_PAYLOAD_TYPES: ReadonlySet<RuleType> = new Set(['remove_js', 'remove_maxlength'])
const NEEDS_CSS_SELECTOR: ReadonlySet<RuleType> = new Set(['replace_element', 'modify_attribute', 'hide_element', 'enable_disabled'])

const ACTION_LABELS: Record<ActionType, string> = {
  inject: 'Inject',
  replace_action: 'Replace Action',
  replace: 'Replace',
  remove: 'Remove',
}

const CONFIDENCE_COLORS: Record<string, string> = {
  high: 'text-burp-method-delete',
  medium: 'text-yellow-400',
  low: 'text-burp-text-muted',
}

// ─── Form state ───────────────────────────────────────────────────────────────

interface RuleFormState {
  name: string
  description: string
  rule_type: RuleType
  target_url_pattern: string
  css_selector: string
  action: ActionType
  payload: string
  position: PositionType
  enabled: boolean
}

const DEFAULT_FORM: RuleFormState = {
  name: '',
  description: '',
  rule_type: 'inject_script',
  target_url_pattern: '',
  css_selector: '',
  action: 'inject',
  payload: '',
  position: 'head',
  enabled: true,
}

function ruleToForm(rule: DomRule): RuleFormState {
  const ruleType = RULE_TYPES.includes(rule.rule_type as RuleType)
    ? (rule.rule_type as RuleType)
    : 'inject_script'
  const action = ACTIONS.includes(rule.action as ActionType)
    ? (rule.action as ActionType)
    : 'inject'
  const position = POSITIONS.includes(rule.position as PositionType)
    ? (rule.position as PositionType)
    : 'head'
  return {
    name: rule.name,
    description: rule.description,
    rule_type: ruleType,
    target_url_pattern: rule.target_url_pattern,
    css_selector: rule.css_selector,
    action,
    payload: rule.payload,
    position,
    enabled: rule.enabled,
  }
}

// ─── Rule form component ──────────────────────────────────────────────────────

interface RuleFormProps {
  form: RuleFormState
  onChange: (updates: Partial<RuleFormState>) => void
}

function RuleForm({ form, onChange }: RuleFormProps) {
  const showCssSelector = NEEDS_CSS_SELECTOR.has(form.rule_type)
  const showPosition =
    form.rule_type === 'inject_script' || form.rule_type === 'inject_css'
  const isNoPayload = NO_PAYLOAD_TYPES.has(form.rule_type)
  const isModifyAttr = form.rule_type === 'modify_attribute'

  return (
    <div className="space-y-3">
      <div>
        <label className="block text-xs text-burp-text-muted mb-1">
          Name <span className="text-burp-method-delete">*</span>
        </label>
        <input
          value={form.name}
          onChange={(e) => onChange({ name: e.target.value })}
          className="burp-input w-full text-xs"
          placeholder="e.g. XSS Test Script"
        />
      </div>

      <div>
        <label className="block text-xs text-burp-text-muted mb-1">
          Description
        </label>
        <input
          value={form.description}
          onChange={(e) => onChange({ description: e.target.value })}
          className="burp-input w-full text-xs"
          placeholder="Optional description"
        />
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">
            Rule Type
          </label>
          <select
            value={form.rule_type}
            onChange={(e) => {
              const rt = e.target.value as RuleType
              const updates: Partial<RuleFormState> = { rule_type: rt }
              if (rt === 'enable_disabled' && !form.css_selector) {
                updates.css_selector = '*'
              }
              onChange(updates)
            }}
            className="burp-input w-full text-xs"
          >
            {RULE_TYPES.map((rt) => (
              <option key={rt} value={rt}>
                {RULE_TYPE_LABELS[rt]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">
            Action
          </label>
          <select
            value={form.action}
            onChange={(e) => onChange({ action: e.target.value as ActionType })}
            className="burp-input w-full text-xs"
          >
            {ACTIONS.map((a) => (
              <option key={a} value={a}>
                {ACTION_LABELS[a]}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div>
        <label className="block text-xs text-burp-text-muted mb-1">
          Target URL Pattern
        </label>
        <input
          value={form.target_url_pattern}
          onChange={(e) => onChange({ target_url_pattern: e.target.value })}
          className="burp-input w-full text-xs font-mono"
          placeholder="e.g. .*example\.com.* (regex, leave blank for all)"
        />
      </div>

      {showCssSelector && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">
            CSS Selector
          </label>
          <input
            value={form.css_selector}
            onChange={(e) => onChange({ css_selector: e.target.value })}
            className="burp-input w-full text-xs font-mono"
            placeholder={
              form.rule_type === 'enable_disabled'
                ? '* (all inputs) or specific selector'
                : 'e.g. #login-form, .csp-meta, head > script'
            }
          />
        </div>
      )}

      {isModifyAttr && (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">
              Attribute Name
            </label>
            <input
              value={form.payload.split('=')[0] ?? ''}
              onChange={(e) => {
                const val = form.payload.split('=').slice(1).join('=')
                onChange({ payload: `${e.target.value}=${val}` })
              }}
              className="burp-input w-full text-xs font-mono"
              placeholder="e.g. action, href, src"
            />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">
              Attribute Value
            </label>
            <input
              value={form.payload.split('=').slice(1).join('=')}
              onChange={(e) => {
                const attr = form.payload.split('=')[0] ?? ''
                onChange({ payload: `${attr}=${e.target.value}` })
              }}
              className="burp-input w-full text-xs font-mono"
              placeholder="e.g. https://attacker.com/collect"
            />
          </div>
        </div>
      )}

      {showPosition && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">
            Inject Position
          </label>
          <select
            value={form.position}
            onChange={(e) =>
              onChange({ position: e.target.value as PositionType })
            }
            className="burp-input text-xs"
          >
            {POSITIONS.map((p) => (
              <option key={p} value={p}>
                {p.charAt(0).toUpperCase() + p.slice(1)}
              </option>
            ))}
          </select>
        </div>
      )}

      {!isNoPayload && !isModifyAttr && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">
            Payload <span className="text-burp-method-delete">*</span>
          </label>
          <textarea
            value={form.payload}
            onChange={(e) => onChange({ payload: e.target.value })}
            className="burp-input w-full text-xs font-mono resize-none h-24"
            placeholder={
              form.rule_type === 'inject_script'
                ? '<script>/* your payload */</script>'
                : form.rule_type === 'inject_css'
                ? '<style>/* your CSS */</style>'
                : form.rule_type === 'strip_header'
                ? 'Header-Name'
                : form.rule_type === 'hide_element'
                ? 'display:none (auto-generated)'
                : 'Replacement content or value'
            }
          />
        </div>
      )}

      {isNoPayload && (
        <div className="text-xs text-burp-text-muted bg-burp-bg border border-burp-border rounded p-2">
          {form.rule_type === 'remove_js'
            ? 'All <script> tags will be stripped from matching pages.'
            : 'All maxlength attributes will be removed from input fields.'}
        </div>
      )}

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => onChange({ enabled: !form.enabled })}
          className="flex items-center gap-2 text-xs text-burp-text hover:text-burp-text-bright transition-colors"
        >
          {form.enabled ? (
            <ToggleRight size={16} className="text-burp-status-2xx" />
          ) : (
            <ToggleLeft size={16} className="text-burp-text-muted" />
          )}
          <span>{form.enabled ? 'Enabled' : 'Disabled'}</span>
        </button>
      </div>
    </div>
  )
}

interface DiffLine {
  type: 'equal' | 'added' | 'removed'
  text: string
  lineNum: number
}

function computeDiffLines(before: string, after: string): DiffLine[] {
  const beforeLines = before.split('\n')
  const afterLines = after.split('\n')
  const result: DiffLine[] = []
  let bIdx = 0
  let aIdx = 0

  while (bIdx < beforeLines.length || aIdx < afterLines.length) {
    if (bIdx < beforeLines.length && aIdx < afterLines.length) {
      if (beforeLines[bIdx] === afterLines[aIdx]) {
        result.push({ type: 'equal', text: beforeLines[bIdx], lineNum: aIdx + 1 })
        bIdx++
        aIdx++
      } else {
        let foundAhead = false
        for (let look = aIdx + 1; look < Math.min(aIdx + 5, afterLines.length); look++) {
          if (beforeLines[bIdx] === afterLines[look]) {
            for (let j = aIdx; j < look; j++) {
              result.push({ type: 'added', text: afterLines[j], lineNum: j + 1 })
            }
            aIdx = look
            foundAhead = true
            break
          }
        }
        if (!foundAhead) {
          result.push({ type: 'removed', text: beforeLines[bIdx], lineNum: bIdx + 1 })
          bIdx++
        }
      }
    } else if (bIdx < beforeLines.length) {
      result.push({ type: 'removed', text: beforeLines[bIdx], lineNum: bIdx + 1 })
      bIdx++
    } else {
      result.push({ type: 'added', text: afterLines[aIdx], lineNum: aIdx + 1 })
      aIdx++
    }
  }

  return result
}

function DiffView({ before, after }: { before: string; after: string }) {
  const lines = computeDiffLines(before, after)
  const changedLines = lines.filter((l) => l.type !== 'equal')
  if (changedLines.length === 0) return null

  return (
    <div className="border border-burp-border rounded overflow-hidden">
      <div className="px-2 py-1 bg-burp-sidebar border-b border-burp-border text-xs text-burp-text-muted font-medium">
        Diff ({changedLines.length} line(s) changed)
      </div>
      <div className="max-h-48 overflow-y-auto font-mono text-xs">
        {lines.map((line, i) => {
          if (line.type === 'equal') return null
          const bg =
            line.type === 'added'
              ? 'bg-green-900/30 text-green-300'
              : 'bg-red-900/30 text-red-300'
          const prefix = line.type === 'added' ? '+' : '-'
          return (
            <div key={i} className={`px-2 py-0.5 ${bg} whitespace-pre`}>
              <span className="opacity-50 mr-2 select-none">{prefix}</span>
              {line.text}
            </div>
          )
        })}
      </div>
    </div>
  )
}

interface TreeNode {
  tag: string
  id: string
  classes: string[]
  textPreview: string
  selector: string
  children: TreeNode[]
  expanded: boolean
}

function buildTreeFromHTML(html: string): TreeNode[] {
  const parser = new DOMParser()
  const doc = parser.parseFromString(html, 'text/html')
  const result: TreeNode[] = []

  function buildNode(el: Element): TreeNode {
    const tag = el.tagName.toLowerCase()
    const id = el.id || ''
    const classes = el.className && typeof el.className === 'string'
      ? el.className.split(/\s+/).filter(Boolean)
      : []
    let textContent = ''
    for (let i = 0; i < el.childNodes.length; i++) {
      const child = el.childNodes[i]
      if (child.nodeType === Node.TEXT_NODE && child.textContent) {
        textContent += child.textContent.trim()
      }
    }
    const textPreview = textContent.length > 50 ? textContent.slice(0, 50) + '…' : textContent

    let selector = tag
    if (id) {
      selector = `#${id}`
    } else if (classes.length > 0) {
      selector = `.${classes[0]}`
    }

    const children: TreeNode[] = []
    for (let i = 0; i < el.children.length; i++) {
      children.push(buildNode(el.children[i]))
    }

    return { tag, id, classes, textPreview, selector, children, expanded: false }
  }

  const body = doc.body
  if (body) {
    for (let i = 0; i < body.children.length; i++) {
      result.push(buildNode(body.children[i]))
    }
  }

  const head = doc.head
  if (head && head.children.length > 0) {
    const headNode = buildNode(head)
    headNode.expanded = false
    result.unshift(headNode)
  }

  return result
}

function DomTreeNodeView({
  node,
  depth,
  onSelectSelector,
}: {
  node: TreeNode
  depth: number
  onSelectSelector: (sel: string) => void
}) {
  const [expanded, setExpanded] = useState(false)
  const hasChildren = node.children.length > 0

  return (
    <div>
      <div
        className="flex items-center gap-1 px-1 py-0.5 hover:bg-burp-selected cursor-pointer text-xs"
        style={{ paddingLeft: `${depth * 16 + 4}px` }}
      >
        {hasChildren ? (
          <button
            onClick={() => setExpanded((v) => !v)}
            className="p-0 w-4 h-4 flex items-center justify-center text-burp-text-muted hover:text-burp-text"
          >
            <ChevronRight
              size={10}
              className={`transition-transform ${expanded ? 'rotate-90' : ''}`}
            />
          </button>
        ) : (
          <span className="w-4" />
        )}
        <span className="text-burp-accent font-mono">&lt;{node.tag}</span>
        {node.id && (
          <span className="text-yellow-400 font-mono">#{node.id}</span>
        )}
        {node.classes.length > 0 && (
          <span className="text-green-400 font-mono">
            .{node.classes.join('.')}
          </span>
        )}
        <span className="text-burp-accent font-mono">&gt;</span>
        {node.textPreview && (
          <span className="text-burp-text-muted truncate max-w-[200px]">
            {node.textPreview}
          </span>
        )}
        <button
          onClick={(e) => {
            e.stopPropagation()
            onSelectSelector(node.selector)
          }}
          className="ml-auto p-0.5 rounded hover:bg-burp-accent/20 text-burp-text-muted hover:text-burp-accent transition-colors shrink-0"
          title={`Use selector: ${node.selector}`}
        >
          <MousePointerClick size={10} />
        </button>
      </div>
      {expanded &&
        node.children.map((child, i) => (
          <DomTreeNodeView
            key={`${child.tag}-${i}`}
            node={child}
            depth={depth + 1}
            onSelectSelector={onSelectSelector}
          />
        ))}
    </div>
  )
}

function filterTree(nodes: TreeNode[], query: string): TreeNode[] {
  if (!query) return nodes
  const lower = query.toLowerCase()
  const result: TreeNode[] = []
  for (const node of nodes) {
    const filteredChildren = filterTree(node.children, query)
    const matches =
      node.tag.toLowerCase().includes(lower) ||
      node.id.toLowerCase().includes(lower) ||
      node.classes.some((c) => c.toLowerCase().includes(lower)) ||
      node.selector.toLowerCase().includes(lower) ||
      node.textPreview.toLowerCase().includes(lower)
    if (matches || filteredChildren.length > 0) {
      result.push({ ...node, children: filteredChildren })
    }
  }
  return result
}

function DomTreeInspector({
  html,
  onSelectSelector,
  filter,
}: {
  html: string
  onSelectSelector: (sel: string) => void
  filter: string
}) {
  const tree = buildTreeFromHTML(html)
  const filtered = filterTree(tree, filter)

  if (tree.length === 0) {
    return (
      <div className="p-4 text-center text-xs text-burp-text-muted">
        <TreePine size={24} className="mx-auto mb-2 opacity-40" />
        Paste HTML in the test input to inspect the DOM tree.
      </div>
    )
  }

  if (filtered.length === 0) {
    return (
      <div className="p-4 text-center text-xs text-burp-text-muted">
        No nodes match filter &quot;{filter}&quot;
      </div>
    )
  }

  return (
    <div className="max-h-96 overflow-y-auto">
      {filtered.map((node, i) => (
        <DomTreeNodeView
          key={`${node.tag}-${i}`}
          node={node}
          depth={0}
          onSelectSelector={onSelectSelector}
        />
      ))}
    </div>
  )
}

export function DomEditorTool() {
  const toast = useToastStore.getState().addToast

  // Data state
  const [rules, setRules] = useState<DomRule[]>([])
  const [presets, setPresets] = useState<DomPreset[]>([])
  const [loading, setLoading] = useState(true)

  const [rulesOpen, setRulesOpen] = useState(true)
  const [presetsOpen, setPresetsOpen] = useState(true)
  const [testOpen, setTestOpen] = useState(true)
  const [treeOpen, setTreeOpen] = useState(true)
  const [injectOpen, setInjectOpen] = useState(true)

  // Add/Edit modal
  const [showAddModal, setShowAddModal] = useState(false)
  const [editingRule, setEditingRule] = useState<DomRule | null>(null)
  const [form, setForm] = useState<RuleFormState>({ ...DEFAULT_FORM })
  const [saving, setSaving] = useState(false)

  // Delete confirm
  const [deleteTarget, setDeleteTarget] = useState<DomRule | null>(null)

  // Test section
  const [testUrl, setTestUrl] = useState('')
  const [testHtml, setTestHtml] = useState('')
  const [testResult, setTestResult] = useState<DomApplyResult | null>(null)
  const [testing, setTesting] = useState(false)

  // Injection points section
  const [injectUrl, setInjectUrl] = useState('')
  const [injectBody, setInjectBody] = useState('')
  const [injectionPoints, setInjectionPoints] = useState<DomInjectionPoint[]>(
    []
  )
  const [detecting, setDetecting] = useState(false)

  const [treeFilter, setTreeFilter] = useState('')

  const importInputRef = useRef<HTMLInputElement>(null)

  // Load on mount
  useEffect(() => {
    void loadAll()
  }, [])

  const loadAll = async () => {
    setLoading(true)
    try {
      const [r, p] = await Promise.all([DomGetRules(), DomGetPresets()])
      setRules(r as unknown as DomRule[])
      setPresets(p as unknown as DomPreset[])
    } catch (e) {
      toast(`Failed to load DOM rules: ${String(e)}`, 'error')
    } finally {
      setLoading(false)
    }
  }

  // ── Rule CRUD ──

  const openAdd = () => {
    setForm({ ...DEFAULT_FORM })
    setEditingRule(null)
    setShowAddModal(true)
  }

  const openEdit = (rule: DomRule) => {
    setForm(ruleToForm(rule))
    setEditingRule(rule)
    setShowAddModal(true)
  }

  const closeModal = () => {
    setShowAddModal(false)
    setEditingRule(null)
  }

  const handleSave = async () => {
    if (!form.name.trim()) {
      toast('Rule name is required', 'warn')
      return
    }
    if (!NO_PAYLOAD_TYPES.has(form.rule_type) && !form.payload.trim()) {
      toast('Payload is required', 'warn')
      return
    }
    setSaving(true)
    try {
      if (editingRule) {
        const updated: DomRule = {
          id: editingRule.id,
          name: form.name,
          description: form.description,
          rule_type: form.rule_type,
          target_url_pattern: form.target_url_pattern,
          css_selector: form.css_selector,
          action: form.action,
          payload: form.payload,
          position: form.position,
          enabled: form.enabled,
        }
        await DomUpdateRule(updated as unknown as Parameters<typeof DomUpdateRule>[0])
        toast(`Rule "${form.name}" updated`, 'success')
      } else {
        const newRule: DomRule = {
          id: 0,
          name: form.name,
          description: form.description,
          rule_type: form.rule_type,
          target_url_pattern: form.target_url_pattern,
          css_selector: form.css_selector,
          action: form.action,
          payload: form.payload,
          position: form.position,
          enabled: form.enabled,
        }
        await DomAddRule(newRule as unknown as Parameters<typeof DomAddRule>[0])
        toast(`Rule "${form.name}" added`, 'success')
      }
      closeModal()
      await loadAll()
    } catch (e) {
      toast(`Failed to save rule: ${String(e)}`, 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (rule: DomRule) => {
    try {
      await DomDeleteRule(rule.id)
      toast(`Rule "${rule.name}" deleted`, 'success')
      setDeleteTarget(null)
      await loadAll()
    } catch (e) {
      toast(`Failed to delete rule: ${String(e)}`, 'error')
    }
  }

  const handleToggle = async (rule: DomRule) => {
    try {
      await DomToggleRule(rule.id, !rule.enabled)
      setRules((prev) =>
        prev.map((r) =>
          r.id === rule.id ? { ...r, enabled: !r.enabled } : r
        )
      )
    } catch (e) {
      toast(`Failed to toggle rule: ${String(e)}`, 'error')
    }
  }

  const handleExportRules = () => {
    if (rules.length === 0) {
      toast('No rules to export', 'warn')
      return
    }
    const json = JSON.stringify(rules, null, 2)
    const blob = new Blob([json], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'dom-rules.json'
    a.click()
    URL.revokeObjectURL(url)
    toast(`Exported ${rules.length} rule(s)`, 'success')
  }

  const handleImportRules = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = async (ev) => {
      try {
        const data = JSON.parse(ev.target?.result as string) as DomRule[]
        if (!Array.isArray(data)) {
          toast('Invalid JSON: expected an array of rules', 'error')
          return
        }
        for (const rule of data) {
          const newRule: DomRule = {
            id: 0,
            name: rule.name ?? 'Imported Rule',
            description: rule.description ?? '',
            rule_type: rule.rule_type ?? 'inject_script',
            target_url_pattern: rule.target_url_pattern ?? '',
            css_selector: rule.css_selector ?? '',
            action: rule.action ?? 'inject',
            payload: rule.payload ?? '',
            position: rule.position ?? 'head',
            enabled: rule.enabled ?? true,
          }
          await DomAddRule(newRule as unknown as Parameters<typeof DomAddRule>[0])
        }
        toast(`Imported ${data.length} rule(s)`, 'success')
        await loadAll()
      } catch (err) {
        toast(`Import failed: ${String(err)}`, 'error')
      }
    }
    reader.readAsText(file)
    if (importInputRef.current) importInputRef.current.value = ''
  }

  const moveRuleUp = (idx: number) => {
    if (idx <= 0) return
    setRules((prev) => {
      const next = [...prev]
      const tmp = next[idx - 1]
      next[idx - 1] = next[idx]
      next[idx] = tmp
      return next
    })
  }

  const moveRuleDown = (idx: number) => {
    setRules((prev) => {
      if (idx >= prev.length - 1) return prev
      const next = [...prev]
      const tmp = next[idx + 1]
      next[idx + 1] = next[idx]
      next[idx] = tmp
      return next
    })
  }

  // ── Presets ──

  const handleAddPreset = async (preset: DomPreset) => {
    try {
      await DomAddPreset(preset.name)
      toast(`Preset "${preset.name}" added`, 'success')
      await loadAll()
    } catch (e) {
      toast(`Failed to add preset: ${String(e)}`, 'error')
    }
  }

  // ── Test ──

  const handleTest = async () => {
    if (!testHtml.trim()) {
      toast('Please enter HTML content to test', 'warn')
      return
    }
    setTesting(true)
    setTestResult(null)
    try {
      const result = await DomApplyRules(testHtml, testUrl)
      setTestResult(result as unknown as DomApplyResult)
      if ((result as unknown as DomApplyResult).modifications.length === 0) {
        toast('No modifications — no rules matched', 'info')
      } else {
        toast(
          `Applied ${(result as unknown as DomApplyResult).modifications.length} modification(s)`,
          'success'
        )
      }
    } catch (e) {
      toast(`Test failed: ${String(e)}`, 'error')
    } finally {
      setTesting(false)
    }
  }

  const copyTestOutput = () => {
    if (!testResult?.html) return
    void navigator.clipboard.writeText(testResult.html)
    toast('Output copied to clipboard', 'success')
  }

  const handleSelectorPick = useCallback((sel: string) => {
    setForm((prev) => ({
      ...prev,
      css_selector: sel,
      rule_type: 'replace_element' as RuleType,
    }))
    setEditingRule(null)
    setShowAddModal(true)
    toast(`Selector "${sel}" loaded into rule editor`, 'info')
  }, [toast])

  // ── Injection Points ──

  const handleDetect = async () => {
    if (!injectBody.trim()) {
      toast('Please enter response body to analyse', 'warn')
      return
    }
    setDetecting(true)
    setInjectionPoints([])
    try {
      const points = await DomDetectInjectionPoints(injectBody, injectUrl)
      setInjectionPoints(points as unknown as DomInjectionPoint[])
      if ((points as unknown as DomInjectionPoint[]).length === 0) {
        toast('No injection points detected', 'info')
      } else {
        toast(
          `Found ${(points as unknown as DomInjectionPoint[]).length} injection point(s)`,
          'success'
        )
      }
    } catch (e) {
      toast(`Detection failed: ${String(e)}`, 'error')
    } finally {
      setDetecting(false)
    }
  }

  // ─── Render helpers ───────────────────────────────────────────────────────

  const renderSectionHeader = (
    label: string,
    icon: ReactNode,
    isOpen: boolean,
    toggle: () => void,
    action?: ReactNode
  ) => (
    <div className="section-header flex items-center gap-2">
      {icon}
      <span className="flex-1">{label}</span>
      {action}
      <button
        onClick={toggle}
        className="p-0.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text transition-colors ml-1"
      >
        {isOpen ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
      </button>
    </div>
  )

  // ─── Render ───────────────────────────────────────────────────────────────

  return (
    <div className="h-full overflow-y-auto p-4 space-y-6">
      {/* ── 1. Rules Table ── */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        {renderSectionHeader(
          'DOM Rules',
          <Code2 size={13} className="text-burp-accent" />,
          rulesOpen,
          () => setRulesOpen((v) => !v),
          <div className="flex items-center gap-2 mr-1">
            <button onClick={handleExportRules} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
              <Download size={10} />
              Export
            </button>
            <button onClick={() => importInputRef.current?.click()} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1">
              <Upload size={10} />
              Import
            </button>
            <input ref={importInputRef} type="file" accept=".json" className="hidden" onChange={handleImportRules} />
            <button
              onClick={openAdd}
              className="burp-btn-accent text-xs py-0.5 px-2 flex items-center gap-1"
            >
              <Plus size={11} />
              Add Rule
            </button>
          </div>
        )}

        {rulesOpen && (
          <div>
            {loading ? (
              <div className="p-4 text-center text-xs text-burp-text-muted">
                Loading rules…
              </div>
            ) : rules.length === 0 ? (
              <div className="p-6 text-center">
                <Code2
                  size={28}
                  className="text-burp-text-muted mx-auto mb-2 opacity-40"
                />
                <p className="text-xs text-burp-text-muted">
                  No rules yet. Add a rule or load a preset.
                </p>
              </div>
            ) : (
              <table className="w-full text-xs border-collapse">
                <thead>
                  <tr>
                    <th className="text-center px-1 py-2 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border w-12">
                      #
                    </th>
                    <th className="text-left px-3 py-2 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                      Name
                    </th>
                    <th className="text-left px-3 py-2 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                      Type
                    </th>
                    <th className="text-left px-3 py-2 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                      Action
                    </th>
                    <th className="text-left px-3 py-2 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border w-20">
                      Enabled
                    </th>
                    <th className="text-right px-3 py-2 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border w-24">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule, idx) => (
                    <tr
                      key={rule.id}
                      className={`border-b border-burp-border hover:bg-burp-selected transition-colors ${
                        idx % 2 === 0 ? '' : 'bg-burp-bg/30'
                      }`}
                    >
                      <td className="px-1 py-2">
                        <div className="flex flex-col items-center gap-0.5">
                          <button
                            onClick={() => moveRuleUp(idx)}
                            disabled={idx === 0}
                            className="text-burp-text-muted hover:text-burp-text disabled:opacity-30 text-[10px] leading-none"
                          >
                            ▲
                          </button>
                          <button
                            onClick={() => moveRuleDown(idx)}
                            disabled={idx === rules.length - 1}
                            className="text-burp-text-muted hover:text-burp-text disabled:opacity-30 text-[10px] leading-none"
                          >
                            ▼
                          </button>
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        <div className="text-burp-text-bright font-medium">
                          {rule.name}
                        </div>
                        {rule.description && (
                          <div className="text-burp-text-muted text-xs mt-0.5 truncate max-w-[200px]">
                            {rule.description}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <span className="font-mono text-burp-accent">
                          {RULE_TYPE_LABELS[rule.rule_type as RuleType] ??
                            rule.rule_type}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-burp-text">
                        {ACTION_LABELS[rule.action as ActionType] ?? rule.action}
                      </td>
                      <td className="px-3 py-2">
                        <button
                          onClick={() => void handleToggle(rule)}
                          className="flex items-center gap-1 hover:opacity-80 transition-opacity"
                          title={rule.enabled ? 'Click to disable' : 'Click to enable'}
                        >
                          {rule.enabled ? (
                            <ToggleRight
                              size={16}
                              className="text-burp-status-2xx"
                            />
                          ) : (
                            <ToggleLeft
                              size={16}
                              className="text-burp-text-muted"
                            />
                          )}
                          <span
                            className={
                              rule.enabled
                                ? 'text-burp-status-2xx'
                                : 'text-burp-text-muted'
                            }
                          >
                            {rule.enabled ? 'On' : 'Off'}
                          </span>
                        </button>
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center justify-end gap-2">
                          <button
                            onClick={() => openEdit(rule)}
                            className="p-1 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text transition-colors"
                            title="Edit rule"
                          >
                            <Pencil size={12} />
                          </button>
                          <button
                            onClick={() => setDeleteTarget(rule)}
                            className="p-1 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-method-delete transition-colors"
                            title="Delete rule"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </section>

      {/* ── 2. Presets ── */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        {renderSectionHeader(
          'Presets',
          <Zap size={13} className="text-burp-accent" />,
          presetsOpen,
          () => setPresetsOpen((v) => !v)
        )}

        {presetsOpen && (
          <div className="p-3">
            {presets.length === 0 ? (
              <div className="text-center py-4">
                <p className="text-xs text-burp-text-muted">
                  No presets available. Presets are loaded from the backend.
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-2 lg:grid-cols-3 gap-2">
                {presets.map((preset) => (
                  <button
                    key={preset.name}
                    onClick={() => void handleAddPreset(preset)}
                    className="text-left p-2 bg-burp-selected border border-burp-border rounded hover:border-burp-accent transition-colors"
                  >
                    <div className="text-xs font-medium text-burp-text-bright truncate">{preset.name}</div>
                    <div className="text-[10px] text-burp-text-muted truncate">{preset.description}</div>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* ── 3. Test Rules — Before / After Preview ── */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        {renderSectionHeader(
          'Test Rules',
          <Play size={13} className="text-burp-accent" />,
          testOpen,
          () => setTestOpen((v) => !v)
        )}

        {testOpen && (
          <div className="p-3 space-y-3">
            <div className="flex items-end gap-3">
              <div className="flex-1">
                <label className="block text-xs text-burp-text-muted mb-1">
                  Target URL (for pattern matching)
                </label>
                <input
                  value={testUrl}
                  onChange={(e) => setTestUrl(e.target.value)}
                  className="burp-input w-full text-xs font-mono"
                  placeholder="https://example.com/page"
                />
              </div>
              <button
                onClick={() => void handleTest()}
                disabled={testing}
                className="burp-btn-accent text-xs py-1.5 px-4 flex items-center gap-2 shrink-0"
              >
                {testing ? (
                  <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
                ) : (
                  <Play size={12} />
                )}
                Apply Rules
              </button>
            </div>

            {testResult && testResult.modifications.length > 0 && (
              <div className="bg-burp-bg border border-burp-border rounded divide-y divide-burp-border">
                {testResult.modifications.map((mod, i) => (
                  <div
                    key={i}
                    className="flex items-center gap-2 px-2 py-1.5 text-xs"
                  >
                    <span className="text-burp-status-2xx font-mono">✓</span>
                    <span className="text-burp-text-bright font-medium">
                      {mod.rule}
                    </span>
                    <span className="text-burp-text-muted">·</span>
                    <span className="text-burp-text-muted">{mod.type}</span>
                  </div>
                ))}
              </div>
            )}

            {testResult && testResult.modifications.length === 0 && (
              <div className="text-xs text-burp-text-muted bg-burp-bg border border-burp-border rounded p-2">
                No modifications applied — no enabled rules matched.
              </div>
            )}

            <div className="border border-burp-border rounded overflow-hidden" style={{ height: '360px' }}>
              <SplitPane defaultSizes={[50, 50]}>
                <div className="flex flex-col h-full">
                  <div className="flex items-center justify-between px-2 py-1 bg-burp-sidebar border-b border-burp-border">
                    <span className="text-xs text-burp-text-muted font-medium">Before (Input HTML)</span>
                  </div>
                  <div className="flex-1 overflow-hidden">
                    <MonacoEditor
                      value={testHtml}
                      onChange={setTestHtml}
                      language="html"
                      height="100%"
                      lineNumbers={false}
                      minimap={false}
                    />
                  </div>
                </div>
                <div className="flex flex-col h-full">
                  <div className="flex items-center justify-between px-2 py-1 bg-burp-sidebar border-b border-burp-border">
                    <span className="text-xs text-burp-text-muted font-medium">
                      After (Modified HTML)
                      {testResult && testResult.modifications.length > 0 && (
                        <span className="ml-2 text-burp-status-2xx">
                          {testResult.modifications.length} change(s)
                        </span>
                      )}
                    </span>
                    <button
                      onClick={copyTestOutput}
                      disabled={!testResult?.html}
                      className="burp-btn text-xs py-0.5 px-1.5 flex items-center gap-1 disabled:opacity-30"
                    >
                      <Copy size={10} />
                    </button>
                  </div>
                  <div className="flex-1 overflow-hidden">
                    <MonacoEditor
                      value={testResult?.html ?? ''}
                      language="html"
                      readOnly
                      height="100%"
                      lineNumbers={false}
                      minimap={false}
                    />
                  </div>
                </div>
              </SplitPane>
            </div>

            {testResult && testResult.modifications.length > 0 && (
              <DiffView before={testHtml} after={testResult.html} />
            )}
          </div>
        )}
      </section>

      {/* ── 4. DOM Tree Inspector ── */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        {renderSectionHeader(
          'DOM Tree Inspector',
          <TreePine size={13} className="text-burp-accent" />,
          treeOpen,
          () => setTreeOpen((v) => !v)
        )}

        {treeOpen && (
          <div>
            <div className="px-3 pt-2 pb-1">
              <input
                value={treeFilter}
                onChange={(e) => setTreeFilter(e.target.value)}
                className="burp-input w-full text-xs"
                placeholder="Filter nodes by tag, id, class…"
              />
            </div>
            <DomTreeInspector
              html={testHtml}
              onSelectSelector={handleSelectorPick}
              filter={treeFilter}
            />
          </div>
        )}
      </section>

      {/* ── 5. Injection Points ── */}
      <section className="bg-burp-panel border border-burp-border rounded-lg overflow-hidden">
        {renderSectionHeader(
          'Injection Points',
          <Search size={13} className="text-burp-accent" />,
          injectOpen,
          () => setInjectOpen((v) => !v)
        )}

        {injectOpen && (
          <div className="p-3 space-y-3">
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">
                Target URL
              </label>
              <input
                value={injectUrl}
                onChange={(e) => setInjectUrl(e.target.value)}
                className="burp-input w-full text-xs font-mono"
                placeholder="https://example.com/page"
              />
            </div>

            <div>
              <label className="block text-xs text-burp-text-muted mb-1">
                Response Body
              </label>
              <div className="border border-burp-border rounded overflow-hidden">
                <MonacoEditor
                  value={injectBody}
                  onChange={setInjectBody}
                  language="html"
                  height="180px"
                  lineNumbers={false}
                  minimap={false}
                />
              </div>
            </div>

            <button
              onClick={() => void handleDetect()}
              disabled={detecting}
              className="burp-btn-accent text-xs py-1.5 px-4 flex items-center gap-2"
            >
              {detecting ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Search size={12} />
              )}
              Detect Injection Points
            </button>

            {/* Results */}
            {injectionPoints.length > 0 && (
              <div>
                <div className="text-xs text-burp-text-muted mb-1">
                  Found {injectionPoints.length} injection point(s)
                </div>
                <table className="w-full text-xs border-collapse">
                  <thead>
                    <tr>
                      <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                        Type
                      </th>
                      <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                        Location
                      </th>
                      <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                        Parameter
                      </th>
                      <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">
                        Evidence
                      </th>
                      <th className="text-left px-2 py-1.5 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border w-20">
                        Confidence
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {injectionPoints.map((pt, i) => (
                      <tr
                        key={i}
                        className="border-b border-burp-border hover:bg-burp-selected transition-colors"
                      >
                        <td className="px-2 py-1.5">
                          <span className="font-mono text-burp-accent">
                            {pt.type}
                          </span>
                        </td>
                        <td className="px-2 py-1.5 font-mono text-burp-text max-w-[160px] truncate">
                          {pt.location}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-burp-text-muted">
                          {pt.parameter || '—'}
                        </td>
                        <td className="px-2 py-1.5 text-burp-text-muted max-w-[200px] truncate">
                          {pt.evidence || '—'}
                        </td>
                        <td className="px-2 py-1.5">
                          <span
                            className={`font-medium ${CONFIDENCE_COLORS[pt.confidence] ?? 'text-burp-text-muted'}`}
                          >
                            {pt.confidence}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {!detecting &&
              injectionPoints.length === 0 &&
              injectBody.trim() && (
                <div className="flex items-center gap-2 text-xs text-burp-text-muted py-2">
                  <Shield size={12} />
                  Run detection to find injection points in the response body.
                </div>
              )}
          </div>
        )}
      </section>

      {/* ── Add / Edit Rule Modal ── */}
      <Modal
        isOpen={showAddModal}
        onClose={closeModal}
        title={editingRule ? `Edit Rule: ${editingRule.name}` : 'Add DOM Rule'}
        width="max-w-xl"
      >
        <RuleForm
          form={form}
          onChange={(updates) => setForm((prev) => ({ ...prev, ...updates }))}
        />
        <div className="flex justify-end gap-2 mt-4 pt-3 border-t border-burp-border">
          <button onClick={closeModal} className="burp-btn text-xs py-1.5 px-4">
            Cancel
          </button>
          <button
            onClick={() => void handleSave()}
            disabled={saving}
            className="burp-btn-accent text-xs py-1.5 px-4 flex items-center gap-2"
          >
            {saving ? (
              <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
            ) : null}
            {editingRule ? 'Save Changes' : 'Add Rule'}
          </button>
        </div>
      </Modal>

      {/* ── Delete Confirm Modal ── */}
      <Modal
        isOpen={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        title="Delete Rule"
        width="max-w-sm"
      >
        <div className="space-y-4">
          <div className="flex items-start gap-3">
            <AlertTriangle
              size={18}
              className="text-burp-method-delete shrink-0 mt-0.5"
            />
            <div>
              <p className="text-sm text-burp-text">
                Delete rule{' '}
                <span className="font-semibold text-burp-text-bright">
                  {deleteTarget?.name}
                </span>
                ?
              </p>
              <p className="text-xs text-burp-text-muted mt-1">
                This cannot be undone.
              </p>
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button
              onClick={() => setDeleteTarget(null)}
              className="burp-btn text-xs py-1.5 px-4"
            >
              Cancel
            </button>
            <button
              onClick={() => deleteTarget && void handleDelete(deleteTarget)}
              className="burp-btn-danger text-xs py-1.5 px-4 flex items-center gap-1"
            >
              <Trash2 size={12} />
              Delete
            </button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
