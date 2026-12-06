import { useState, useEffect, useCallback, useRef, type ReactNode } from 'react'
import { writeClipboard } from '../../utils/clipboard'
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
  ChevronRight,
  Copy,
  AlertTriangle,
  TreePine,
  MousePointerClick,
  Download,
  Upload,
  Eye,
  EyeOff,
  Terminal,
  Globe,
  ArrowLeft,
  ArrowRight,
  RotateCw,
  Crosshair,
  Syringe,
  Hash,
  Link,
  Unlock,
  FileCode,
  Type,
  PanelBottomOpen,
  PanelBottomClose,
  Clipboard,
  X,
} from 'lucide-react'
import {
  DomGetRules,
  DomAddRule,
  DomUpdateRule,
  DomDeleteRule,
  DomToggleRule,
  DomGetPresets,
  DomAddPreset,
} from '../../../wailsjs/go/main/App'
import { useToastStore } from '../../store/toastStore'
import { useNavigationStore } from '../../store/navigationStore'
import { useSettingsStore } from '../../store/settingsStore'
import { Modal } from '../Common/Modal'
import { buildEditorDoc, proxyPageAssets, EDITOR_FRAME_SANDBOX } from '../../utils/domEditorDoc'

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
  enabled: false,
}

function ruleToForm(rule: DomRule): RuleFormState {
  const ruleType = RULE_TYPES.includes(rule.rule_type as RuleType) ? (rule.rule_type as RuleType) : 'inject_script'
  const action = ACTIONS.includes(rule.action as ActionType) ? (rule.action as ActionType) : 'inject'
  const position = POSITIONS.includes(rule.position as PositionType) ? (rule.position as PositionType) : 'head'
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

type EditorMode = 'inspect' | 'edit' | 'inject'
type BottomTab = 'console' | 'domtree' | 'rules' | 'scripts'

interface SelectedElement {
  tag: string
  id: string
  className: string
  attributes: Array<{ name: string; value: string }>
  text: string
  html: string
  computedStyles: Record<string, string>
  xpath: string
  cssSelector: string
}

interface ConsoleEntry {
  level: string
  message: string
  timestamp: number
}

interface InjectedScript {
  id: string
  name: string
  code: string
}

interface TreeNode {
  tag: string
  id: string
  classes: string[]
  textPreview: string
  selector: string
  children: TreeNode[]
}

interface PageRequest { url: string; method: 'GET' | 'POST'; body?: string; fromPageUrl?: string }

const INSPECTOR_SCRIPT = `
(function() {
  // Skip if already injected
  if (window.__pry_injected) return;
  window.__pry_injected = true;
  let inspecting = true;
  let selectedEl = null;
  let hoverEl = null;
  const overlay = document.createElement('div');
  overlay.id = '__pry_overlay';
  overlay.style.cssText = 'position:fixed;pointer-events:none;z-index:999999;border:2px solid #4f96ff;background:rgba(79,150,255,0.1);transition:all 0.05s ease;display:none;';
  document.body.appendChild(overlay);

  const selectedOverlay = document.createElement('div');
  selectedOverlay.id = '__pry_selected';
  selectedOverlay.style.cssText = 'position:fixed;pointer-events:none;z-index:999998;border:2px solid #ff6b6b;background:rgba(255,107,107,0.1);display:none;';
  document.body.appendChild(selectedOverlay);

  const tooltip = document.createElement('div');
  tooltip.id = '__pry_tooltip';
  tooltip.style.cssText = 'position:fixed;z-index:1000000;pointer-events:none;background:#1a1a2e;color:#e0e0e0;padding:3px 8px;border-radius:3px;font:11px/1.4 monospace;border:1px solid #4f96ff;display:none;max-width:400px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;';
  document.body.appendChild(tooltip);

  function describeEl(el) {
    let s = el.tagName.toLowerCase();
    if (el.id) s += '#' + el.id;
    if (el.className && typeof el.className === 'string') {
      const cls = el.className.trim().split(/\\s+/).slice(0, 3).join('.');
      if (cls) s += '.' + cls;
    }
    return s;
  }

  document.addEventListener('mousemove', function(e) {
    if (!inspecting) { overlay.style.display = 'none'; tooltip.style.display = 'none'; return; }
    var el = document.elementFromPoint(e.clientX, e.clientY);
    if (!el || (el.id && el.id.indexOf('__pry') === 0)) return;
    hoverEl = el;
    var rect = el.getBoundingClientRect();
    overlay.style.display = 'block';
    overlay.style.top = rect.top + 'px';
    overlay.style.left = rect.left + 'px';
    overlay.style.width = rect.width + 'px';
    overlay.style.height = rect.height + 'px';
    tooltip.style.display = 'block';
    tooltip.textContent = describeEl(el) + ' | ' + Math.round(rect.width) + 'x' + Math.round(rect.height);
    var tx = e.clientX + 12;
    var ty = e.clientY + 12;
    if (tx + 300 > window.innerWidth) tx = e.clientX - 300;
    if (ty + 30 > window.innerHeight) ty = e.clientY - 30;
    tooltip.style.left = tx + 'px';
    tooltip.style.top = ty + 'px';
  }, true);

  document.addEventListener('click', function(e) {
    if (!inspecting) return;
    e.preventDefault();
    e.stopPropagation();
    var el = document.elementFromPoint(e.clientX, e.clientY);
    if (!el || (el.id && el.id.indexOf('__pry') === 0)) return;
    selectedEl = el;
    var rect = el.getBoundingClientRect();
    selectedOverlay.style.display = 'block';
    selectedOverlay.style.top = rect.top + 'px';
    selectedOverlay.style.left = rect.left + 'px';
    selectedOverlay.style.width = rect.width + 'px';
    selectedOverlay.style.height = rect.height + 'px';

    var attrs = [];
    for (var i = 0; i < el.attributes.length; i++) {
      attrs.push({ name: el.attributes[i].name, value: el.attributes[i].value });
    }
    var cs = window.getComputedStyle(el);
    window.parent.postMessage({
      type: 'pry:element-selected',
      tag: el.tagName.toLowerCase(),
      id: el.id || '',
      className: (typeof el.className === 'string' ? el.className : '') || '',
      attributes: attrs,
      text: (el.textContent || '').substring(0, 200),
      html: (el.outerHTML || '').substring(0, 500),
      computedStyles: {
        display: cs.display,
        visibility: cs.visibility,
        position: cs.position,
        padding: cs.padding,
        margin: cs.margin,
        color: cs.color,
        background: cs.background,
        fontSize: cs.fontSize,
        width: cs.width,
        height: cs.height,
        overflow: cs.overflow,
        opacity: cs.opacity,
      },
      xpath: getXPath(el),
      cssSelector: getCSSSelector(el),
    }, '*');
  }, true);

  function getXPath(el) {
    if (el.id) return '//' + el.tagName.toLowerCase() + '[@id="' + el.id + '"]';
    var parts = [];
    var current = el;
    while (current && current.nodeType === 1) {
      var index = 1;
      var sibling = current.previousElementSibling;
      while (sibling) { if (sibling.tagName === current.tagName) index++; sibling = sibling.previousElementSibling; }
      parts.unshift(current.tagName.toLowerCase() + '[' + index + ']');
      current = current.parentElement;
    }
    return '/' + parts.join('/');
  }

  function getCSSSelector(el) {
    if (el.id) return '#' + el.id;
    var path = '';
    var current = el;
    while (current && current !== document.body) {
      var sel = current.tagName.toLowerCase();
      if (current.className && typeof current.className === 'string') {
        var trimmed = current.className.trim();
        if (trimmed) sel += '.' + trimmed.split(/\\s+/).join('.');
      }
      path = sel + (path ? ' > ' + path : '');
      current = current.parentElement;
    }
    return path;
  }

  // Links and forms go back to the editor, which loads the next page
  // through the proxy (the frame itself may not navigate or post directly).
  document.addEventListener('click', function(e) {
    if (inspecting || e.defaultPrevented || e.button !== 0) return;
    var a = e.target && e.target.closest ? e.target.closest('a[href],area[href]') : null;
    if (!a) return;
    var raw = a.getAttribute('href') || '';
    if (/^\s*javascript:/i.test(raw)) return;
    e.preventDefault();
    if (raw.charAt(0) === '#') {
      var id = decodeURIComponent(raw.slice(1));
      var t = document.getElementById(id) || document.getElementsByName(id)[0];
      if (t) t.scrollIntoView();
      return;
    }
    window.parent.postMessage({ type: 'pry:navigate', url: a.href }, '*');
  });
  document.addEventListener('submit', function(e) {
    var f = e.target;
    if (!f || f.tagName !== 'FORM' || e.defaultPrevented) return;
    e.preventDefault();
    var fd = new FormData(f);
    if (e.submitter && e.submitter.name) fd.append(e.submitter.name, e.submitter.value || '');
    var params = new URLSearchParams();
    var dropped = 0;
    fd.forEach(function(v, k) { if (typeof v === 'string') params.append(k, v); else dropped++; });
    var action = f.getAttribute('action');
    window.parent.postMessage({
      type: 'pry:submit',
      method: (f.getAttribute('method') || 'GET').toUpperCase(),
      url: action ? new URL(action, document.baseURI).href : document.baseURI,
      body: params.toString(),
      dropped: dropped
    }, '*');
  });

  window.addEventListener('message', function(e) {
    if (e.source !== window.parent) return;
    var d = e.data;
    if (!d || d.type !== 'pry:command') return;
    var cmd = d.command;
    if (cmd === 'get-html') { window.parent.postMessage({ type:'pry:html', html: document.documentElement.outerHTML }, '*'); }
    if (cmd === 'toggle-inspect') { inspecting = !inspecting; if (!inspecting) { overlay.style.display='none'; tooltip.style.display='none'; } }
    if (cmd === 'set-inspect') { inspecting = !!d.value; if (!inspecting) { overlay.style.display='none'; tooltip.style.display='none'; } }
    if (cmd === 'hide-element' && selectedEl) selectedEl.style.display = 'none';
    if (cmd === 'show-element' && selectedEl) selectedEl.style.display = '';
    if (cmd === 'remove-element' && selectedEl) { selectedEl.remove(); selectedEl = null; selectedOverlay.style.display='none'; }
    if (cmd === 'edit-html' && selectedEl) { try { selectedEl.outerHTML = d.value; selectedEl = null; selectedOverlay.style.display='none'; } catch(err) { window.parent.postMessage({ type:'pry:console', level:'error', message:'Edit HTML failed: '+err }, '*'); } }
    if (cmd === 'edit-text' && selectedEl) selectedEl.textContent = d.value;
    if (cmd === 'edit-attr' && selectedEl) selectedEl.setAttribute(d.attr, d.value);
    if (cmd === 'remove-attr' && selectedEl) selectedEl.removeAttribute(d.attr);
    if (cmd === 'set-style' && selectedEl) selectedEl.style.setProperty(d.prop, d.value);
    if (cmd === 'clone-element' && selectedEl && selectedEl.parentNode) selectedEl.parentNode.insertBefore(selectedEl.cloneNode(true), selectedEl.nextSibling);
    if (cmd === 'add-attr' && selectedEl) selectedEl.setAttribute(d.attr || 'data-new', d.value || '');
    if (cmd === 'unhide-all') { document.querySelectorAll('[type=hidden]').forEach(function(el) { el.type = 'text'; el.style.border = '2px solid #ffd700'; }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Unhid all hidden fields' }, '*'); }
    if (cmd === 'enable-all') { document.querySelectorAll('[disabled]').forEach(function(el) { el.removeAttribute('disabled'); }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Enabled all disabled fields' }, '*'); }
    if (cmd === 'remove-js') { var count = document.querySelectorAll('script').length; document.querySelectorAll('script').forEach(function(el) { el.remove(); }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Removed '+count+' script tags' }, '*'); }
    if (cmd === 'reveal-passwords') { document.querySelectorAll('[type=password]').forEach(function(el) { el.type = 'text'; el.style.border = '2px solid #ff6b6b'; }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Revealed password fields' }, '*'); }
    if (cmd === 'remove-maxlength') { document.querySelectorAll('[maxlength]').forEach(function(el) { el.removeAttribute('maxlength'); }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Removed maxlength limits' }, '*'); }
    if (cmd === 'strip-csp') { var meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]:not([data-pry-csp])'); if (meta) { meta.remove(); window.parent.postMessage({ type:'pry:console', level:'info', message:'Stripped CSP meta tag' }, '*'); } else { window.parent.postMessage({ type:'pry:console', level:'warn', message:'No page CSP meta tag found' }, '*'); } }
    if (cmd === 'remove-validation') { document.querySelectorAll('form').forEach(function(f) { f.removeAttribute('onsubmit'); f.noValidate = true; }); document.querySelectorAll('[required]').forEach(function(el) { el.removeAttribute('required'); }); document.querySelectorAll('[pattern]').forEach(function(el) { el.removeAttribute('pattern'); }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Removed form validation' }, '*'); }
    if (cmd === 'highlight-links') { document.querySelectorAll('a').forEach(function(el) { el.style.border = '2px solid #ff6b6b'; el.style.backgroundColor = 'rgba(255,107,107,0.1)'; }); window.parent.postMessage({ type:'pry:console', level:'info', message:'Highlighted '+document.querySelectorAll('a').length+' links' }, '*'); }
    if (cmd === 'extract-urls') { var urls = new Set(); document.querySelectorAll('[href]').forEach(function(el) { urls.add(el.getAttribute('href')); }); document.querySelectorAll('[src]').forEach(function(el) { urls.add(el.getAttribute('src')); }); document.querySelectorAll('[action]').forEach(function(el) { urls.add(el.getAttribute('action')); }); var arr = Array.from(urls).filter(Boolean); window.parent.postMessage({ type:'pry:console', level:'info', message:'Extracted '+arr.length+' URLs:\\n'+arr.join('\\n') }, '*'); }
    if (cmd === 'exec-js') { try { var result = eval(d.code); window.parent.postMessage({ type:'pry:console', level:'result', message: String(result) }, '*'); } catch(err) { window.parent.postMessage({ type:'pry:console', level:'error', message: String(err) }, '*'); } }
  });
  window.parent.postMessage({ type:'pry:html', html: document.documentElement.outerHTML }, '*');
})();
`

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
    const textPreview = textContent.length > 50 ? textContent.slice(0, 50) + '\u2026' : textContent
    let selector = tag
    if (id) selector = `#${id}`
    else if (classes.length > 0) selector = `.${classes[0]}`
    const children: TreeNode[] = []
    for (let i = 0; i < el.children.length; i++) {
      children.push(buildNode(el.children[i]))
    }
    return { tag, id, classes, textPreview, selector, children }
  }

  const body = doc.body
  if (body) {
    for (let i = 0; i < body.children.length; i++) {
      result.push(buildNode(body.children[i]))
    }
  }
  const head = doc.head
  if (head && head.children.length > 0) {
    result.unshift(buildNode(head))
  }
  return result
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
        {node.id && <span className="text-yellow-400 font-mono">#{node.id}</span>}
        {node.classes.length > 0 && (
          <span className="text-green-400 font-mono">.{node.classes.join('.')}</span>
        )}
        <span className="text-burp-accent font-mono">&gt;</span>
        {node.textPreview && (
          <span className="text-burp-text-muted truncate max-w-[200px]">{node.textPreview}</span>
        )}
        <button
          onClick={(e) => { e.stopPropagation(); onSelectSelector(node.selector) }}
          className="ml-auto p-0.5 rounded hover:bg-burp-accent/20 text-burp-text-muted hover:text-burp-accent transition-colors shrink-0"
          title={`Use selector: ${node.selector}`}
        >
          <MousePointerClick size={10} />
        </button>
      </div>
      {expanded && node.children.map((child, i) => (
        <DomTreeNodeView key={`${child.tag}-${i}`} node={child} depth={depth + 1} onSelectSelector={onSelectSelector} />
      ))}
    </div>
  )
}

function RuleForm({ form, onChange }: { form: RuleFormState; onChange: (updates: Partial<RuleFormState>) => void }) {
  const showCssSelector = NEEDS_CSS_SELECTOR.has(form.rule_type)
  const showPosition = form.rule_type === 'inject_script' || form.rule_type === 'inject_css'
  const isNoPayload = NO_PAYLOAD_TYPES.has(form.rule_type)
  const isModifyAttr = form.rule_type === 'modify_attribute'

  return (
    <div className="space-y-3">
      <div>
        <label className="block text-xs text-burp-text-muted mb-1">Name <span className="text-burp-method-delete">*</span></label>
        <input value={form.name} onChange={(e) => onChange({ name: e.target.value })} className="burp-input w-full text-xs" placeholder="e.g. XSS Test Script" />
      </div>
      <div>
        <label className="block text-xs text-burp-text-muted mb-1">Description</label>
        <input value={form.description} onChange={(e) => onChange({ description: e.target.value })} className="burp-input w-full text-xs" placeholder="Optional description" />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Rule Type</label>
          <select
            value={form.rule_type}
            onChange={(e) => {
              const rt = e.target.value as RuleType
              const updates: Partial<RuleFormState> = { rule_type: rt }
              if (rt === 'enable_disabled' && !form.css_selector) updates.css_selector = '*'
              onChange(updates)
            }}
            className="burp-input w-full text-xs"
          >
            {RULE_TYPES.map((rt) => <option key={rt} value={rt}>{RULE_TYPE_LABELS[rt]}</option>)}
          </select>
        </div>
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Action</label>
          <select value={form.action} onChange={(e) => onChange({ action: e.target.value as ActionType })} className="burp-input w-full text-xs">
            {ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABELS[a]}</option>)}
          </select>
        </div>
      </div>
      <div>
        <label className="block text-xs text-burp-text-muted mb-1">Target URL Pattern</label>
        <input value={form.target_url_pattern} onChange={(e) => onChange({ target_url_pattern: e.target.value })} className="burp-input w-full text-xs font-mono" placeholder="e.g. .*example\.com.* (regex)" />
      </div>
      {showCssSelector && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">CSS Selector</label>
          <input value={form.css_selector} onChange={(e) => onChange({ css_selector: e.target.value })} className="burp-input w-full text-xs font-mono" placeholder="e.g. #login-form" />
        </div>
      )}
      {isModifyAttr && (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Attribute Name</label>
            <input
              value={form.payload.split('=')[0] ?? ''}
              onChange={(e) => { const val = form.payload.split('=').slice(1).join('='); onChange({ payload: `${e.target.value}=${val}` }) }}
              className="burp-input w-full text-xs font-mono" placeholder="e.g. action"
            />
          </div>
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Attribute Value</label>
            <input
              value={form.payload.split('=').slice(1).join('=')}
              onChange={(e) => { const attr = form.payload.split('=')[0] ?? ''; onChange({ payload: `${attr}=${e.target.value}` }) }}
              className="burp-input w-full text-xs font-mono" placeholder="e.g. https://attacker.com"
            />
          </div>
        </div>
      )}
      {showPosition && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Inject Position</label>
          <select value={form.position} onChange={(e) => onChange({ position: e.target.value as PositionType })} className="burp-input text-xs">
            {POSITIONS.map((p) => <option key={p} value={p}>{p.charAt(0).toUpperCase() + p.slice(1)}</option>)}
          </select>
        </div>
      )}
      {!isNoPayload && !isModifyAttr && (
        <div>
          <label className="block text-xs text-burp-text-muted mb-1">Payload <span className="text-burp-method-delete">*</span></label>
          <textarea value={form.payload} onChange={(e) => onChange({ payload: e.target.value })} className="burp-input w-full text-xs font-mono resize-none h-24" placeholder="Payload content" />
        </div>
      )}
      {isNoPayload && (
        <div className="text-xs text-burp-text-muted bg-burp-bg border border-burp-border rounded p-2">
          {form.rule_type === 'remove_js' ? 'All <script> tags will be stripped.' : 'All maxlength attributes will be removed.'}
        </div>
      )}
      <div className="flex items-center gap-2">
        <button type="button" onClick={() => onChange({ enabled: !form.enabled })} className="flex items-center gap-2 text-xs text-burp-text hover:text-burp-text-bright transition-colors">
          {form.enabled ? <ToggleRight size={16} className="text-orange-400" /> : <ToggleLeft size={16} className="text-burp-text-muted" />}
          <span>{form.enabled ? 'Enabled' : 'Disabled'}</span>
        </button>
      </div>
    </div>
  )
}

export function DomEditorTool() {
  const toast = useToastStore.getState().addToast
  const { pendingDomUrl, setPendingDomUrl } = useNavigationStore()
  const iframeRef = useRef<HTMLIFrameElement>(null)
  const consoleInputRef = useRef<HTMLInputElement>(null)
  const importInputRef = useRef<HTMLInputElement>(null)

  const [urlInput, setUrlInput] = useState('')
  const [editorMode, setEditorMode] = useState<EditorMode>('inspect')
  const [rulesEnabled, setRulesEnabled] = useState(() => useSettingsStore.getState().settings.dom_auto_apply)
  const [selectedElement, setSelectedElement] = useState<SelectedElement | null>(null)
  const [consoleOutput, setConsoleOutput] = useState<ConsoleEntry[]>([])
  const [consoleInput, setConsoleInput] = useState('')
  const [bottomTab, setBottomTab] = useState<BottomTab>('console')
  const [bottomOpen, setBottomOpen] = useState(true)
  const [injectedScripts, setInjectedScripts] = useState<InjectedScript[]>([])
  const [iframeHtml, setIframeHtml] = useState('')
  const [pageDoc, setPageDoc] = useState('')
  const [pageLoading, setPageLoading] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)
  // The request behind the current page: a typed URL, a followed link, or a
  // submitted form.
  const [pageRequest, setPageRequest] = useState<PageRequest | null>(null)
  const targetUrl = pageRequest?.url ?? ''
  const currentPageUrlRef = useRef('')
  // Back/forward over the pages loaded in this editor.
  const historyRef = useRef<{ stack: PageRequest[]; at: number }>({ stack: [], at: -1 })
  const navigate = useCallback((req: PageRequest) => {
    const h = historyRef.current
    h.stack = h.stack.slice(0, h.at + 1).concat([req]).slice(-50)
    h.at = h.stack.length - 1
    setPageRequest(req)
  }, [])
  const [treeFilter, setTreeFilter] = useState('')

  const [rules, setRules] = useState<DomRule[]>([])
  const [presets, setPresets] = useState<DomPreset[]>([])
  const [loading, setLoading] = useState(true)
  const [showAddModal, setShowAddModal] = useState(false)
  const [editingRule, setEditingRule] = useState<DomRule | null>(null)
  const [form, setForm] = useState<RuleFormState>({ ...DEFAULT_FORM })
  const [saving, setSaving] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<DomRule | null>(null)

  const [editHtmlValue, setEditHtmlValue] = useState('')
  const [editTextValue, setEditTextValue] = useState('')
  const [showEditHtml, setShowEditHtml] = useState(false)
  const [showEditText, setShowEditText] = useState(false)
  const [newAttrName, setNewAttrName] = useState('')
  const [newAttrValue, setNewAttrValue] = useState('')
  const [editStyleProp, setEditStyleProp] = useState('')
  const [editStyleValue, setEditStyleValue] = useState('')

  useEffect(() => { void loadAll() }, [])

  // Consume URL sent from context menu "Open in DOM Editor"
  useEffect(() => {
    if (pendingDomUrl) {
      navigate({ url: pendingDomUrl, method: 'GET' })
      setUrlInput(pendingDomUrl)
      setPendingDomUrl(null)
    }
  }, [pendingDomUrl, setPendingDomUrl])

  useEffect(() => {
    const handler = (e: MessageEvent) => {
      // Only the page in the editor's frame speaks for the inspector.
      if (!iframeRef.current || e.source !== iframeRef.current.contentWindow) return
      const d = e.data
      if (!d || typeof d !== 'object') return
      if (d.type === 'pry:element-selected') {
        setSelectedElement({
          tag: String(d.tag || ''),
          id: String(d.id || ''),
          className: String(d.className || ''),
          attributes: Array.isArray(d.attributes) ? d.attributes.map((a: { name: string; value: string }) => ({ name: String(a.name), value: String(a.value) })) : [],
          text: String(d.text || ''),
          html: String(d.html || ''),
          computedStyles: d.computedStyles && typeof d.computedStyles === 'object' ? Object.fromEntries(Object.entries(d.computedStyles as Record<string, unknown>).map(([k, v]) => [k, String(v)])) : {},
          xpath: String(d.xpath || ''),
          cssSelector: String(d.cssSelector || ''),
        })
      }
      if (d.type === 'pry:navigate' && typeof d.url === 'string') {
        navigate({ url: d.url, method: 'GET', fromPageUrl: currentPageUrlRef.current || undefined })
        setUrlInput(d.url)
      }
      if (d.type === 'pry:submit' && typeof d.url === 'string') {
        const method = String(d.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET'
        const body = String(d.body || '')
        const fromPageUrl = currentPageUrlRef.current || undefined
        if (Number(d.dropped) > 0) {
          setConsoleOutput((prev) => [...prev, { level: 'warn', message: `Form had ${d.dropped} file field(s); files are not sent from the DOM Editor — use Repeater or the proxied browser.`, timestamp: Date.now() }])
        }
        if (method === 'GET') {
          const u = new URL(d.url)
          u.search = body
          navigate({ url: u.href, method: 'GET', fromPageUrl })
          setUrlInput(u.href)
        } else {
          navigate({ url: d.url, method: 'POST', body, fromPageUrl })
          setUrlInput(d.url)
        }
      }
      if (d.type === 'pry:html') {
        setIframeHtml(String(d.html || ''))
      }
      if (d.type === 'pry:console') {
        setConsoleOutput((prev) => [...prev, { level: String(d.level || 'info'), message: String(d.message || ''), timestamp: Date.now() }])
      }
    }
    window.addEventListener('message', handler)
    return () => window.removeEventListener('message', handler)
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

  const sendCommand = useCallback((command: string, data?: Record<string, string>) => {
    iframeRef.current?.contentWindow?.postMessage({ type: 'pry:command', command, ...data }, '*')
  }, [])

  // Fetch the page through the proxy (the DOM rules optionally applied), route
  // its assets through the proxy as well, and render it in an opaque-origin
  // frame with the inspector inside.
  useEffect(() => {
    if (!pageRequest) { setPageDoc(''); return }
    const app = (window as any).go?.main?.App
    if (typeof app?.DomFetchPage !== 'function') {
      setConsoleOutput((prev) => [...prev, { level: 'error', message: 'Loading pages needs a rebuilt application (run ./install.sh).', timestamp: Date.now() }])
      return
    }
    let cancelled = false
    setPageLoading(true)
    ;(async () => {
      try {
        const page = await app.DomFetchPage({
          url: pageRequest.url,
          method: pageRequest.method,
          body: pageRequest.body ?? '',
          content_type: pageRequest.method === 'POST' ? 'application/x-www-form-urlencoded' : '',
          apply_rules: rulesEnabled,
          from_page_url: pageRequest.fromPageUrl ?? '',
        }) as { html: string; url: string; status: number; content_type: string; asset_base: string; modifications: number }
        if (cancelled) return
        currentPageUrlRef.current = page.url
        if (rulesEnabled) {
          setConsoleOutput((prev) => [...prev, { level: 'info', message: `DOM rules applied: ${page.modifications} modification(s)`, timestamp: Date.now() }])
        }
        const opts = { assetBase: page.asset_base, appOrigin: window.location.origin }
        const proxied = proxyPageAssets(page.html, page.url, opts)
        setPageDoc(buildEditorDoc(proxied.html, proxied.base, INSPECTOR_SCRIPT, opts))
        setConsoleOutput((prev) => [...prev, {
          level: page.status >= 400 ? 'warn' : 'info',
          message: `${pageRequest.method} ${page.url} — ${page.status} (page and assets via proxy)`,
          timestamp: Date.now(),
        }])
      } catch (e) {
        if (!cancelled) setConsoleOutput((prev) => [...prev, { level: 'error', message: `Load failed: ${String(e)}`, timestamp: Date.now() }])
      } finally {
        if (!cancelled) setPageLoading(false)
      }
    })()
    return () => { cancelled = true }
  }, [pageRequest, rulesEnabled, reloadKey])

  // A frame shows one srcdoc load per render. A second load means a script
  // navigated the frame itself (location = …), which the frame does outside
  // the proxy: put the proxied page back and say so.
  const frameLoadsRef = useRef(0)
  const [frameKey, setFrameKey] = useState(0)
  useEffect(() => { frameLoadsRef.current = 0 }, [pageDoc, frameKey])
  const handleIframeLoad = useCallback(() => {
    frameLoadsRef.current++
    if (frameLoadsRef.current > 1 && pageDoc) {
      setConsoleOutput((prev) => [...prev, { level: 'warn', message: 'The page navigated itself by script, outside the proxy; restored the proxied page. Use the proxied browser (Browser tool) for flows that navigate by script.', timestamp: Date.now() }])
      setFrameKey((k) => k + 1)
      return
    }
    sendCommand('set-inspect', { value: editorMode === 'inspect' ? 'true' : '' })
  }, [editorMode, sendCommand, pageDoc])

  const handleLoadUrl = () => {
    let url = urlInput.trim()
    if (!url) return
    if (!/^https?:\/\//i.test(url)) url = 'https://' + url
    navigate({ url, method: 'GET' })
    setUrlInput(url)
    setSelectedElement(null)
    setConsoleOutput((prev) => [...prev, { level: 'info', message: `Navigating to: ${url}`, timestamp: Date.now() }])
  }

  const handleReload = () => { if (targetUrl) setReloadKey((k) => k + 1) }

  const step = (delta: number) => {
    const h = historyRef.current
    const at = h.at + delta
    if (at < 0 || at >= h.stack.length) return
    h.at = at
    setPageRequest(h.stack[at])
    setUrlInput(h.stack[at].url)
  }
  const handleBack = () => step(-1)
  const handleForward = () => step(1)

  const handleConsoleExec = () => {
    const code = consoleInput.trim()
    if (!code) return
    setConsoleOutput((prev) => [...prev, { level: 'input', message: code, timestamp: Date.now() }])
    sendCommand('exec-js', { code })
    setConsoleInput('')
  }

  const handleQuickHack = (command: string) => {
    sendCommand(command)
    toast(`Executed: ${command}`, 'info')
  }

  const handleSave = async () => {
    if (!form.name.trim()) { toast('Rule name is required', 'warn'); return }
    if (!NO_PAYLOAD_TYPES.has(form.rule_type) && !form.payload.trim()) { toast('Payload is required', 'warn'); return }
    setSaving(true)
    try {
      if (editingRule) {
        const updated: DomRule = { id: editingRule.id, name: form.name, description: form.description, rule_type: form.rule_type, target_url_pattern: form.target_url_pattern, css_selector: form.css_selector, action: form.action, payload: form.payload, position: form.position, enabled: form.enabled }
        await DomUpdateRule(updated as unknown as Parameters<typeof DomUpdateRule>[0])
        toast(`Rule "${form.name}" updated`, 'success')
      } else {
        const newRule: DomRule = { id: 0, name: form.name, description: form.description, rule_type: form.rule_type, target_url_pattern: form.target_url_pattern, css_selector: form.css_selector, action: form.action, payload: form.payload, position: form.position, enabled: form.enabled }
        await DomAddRule(newRule as unknown as Parameters<typeof DomAddRule>[0])
        toast(`Rule "${form.name}" added`, 'success')
      }
      setShowAddModal(false)
      setEditingRule(null)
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
      setRules((prev) => prev.map((r) => r.id === rule.id ? { ...r, enabled: !r.enabled } : r))
    } catch (e) {
      toast(`Failed to toggle rule: ${String(e)}`, 'error')
    }
  }

  const handleAddPreset = async (preset: DomPreset) => {
    try {
      await DomAddPreset(preset.name)
      toast(`Preset "${preset.name}" added as rule`, 'success')
      await loadAll()
    } catch (e) {
      toast(`Failed to add preset: ${String(e)}`, 'error')
    }
  }

  const handleExportRules = () => {
    if (rules.length === 0) { toast('No rules to export', 'warn'); return }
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
        if (!Array.isArray(data)) { toast('Invalid JSON: expected an array', 'error'); return }
        for (const rule of data) {
          const newRule: DomRule = { id: 0, name: rule.name ?? 'Imported', description: rule.description ?? '', rule_type: rule.rule_type ?? 'inject_script', target_url_pattern: rule.target_url_pattern ?? '', css_selector: rule.css_selector ?? '', action: rule.action ?? 'inject', payload: rule.payload ?? '', position: rule.position ?? 'head', enabled: rule.enabled ?? false }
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

  const handleInjectScript = () => {
    const name = `Script ${injectedScripts.length + 1}`
    const code = consoleInput.trim() || 'console.log("injected")'
    const id = `script-${Date.now()}`
    sendCommand('exec-js', { code })
    setInjectedScripts((prev) => [...prev, { id, name, code }])
    setConsoleInput('')
    toast(`Injected: ${name}`, 'success')
  }

  const copyToClipboard = (text: string) => {
    void writeClipboard(text)
    toast('Copied to clipboard', 'success')
  }

  const modeIcons: Record<EditorMode, ReactNode> = {
    inspect: <Crosshair size={12} />,
    edit: <Pencil size={12} />,
    inject: <Syringe size={12} />,
  }

  const bottomTabDefs: Array<{ key: BottomTab; label: string; icon: ReactNode }> = [
    { key: 'console', label: 'Console', icon: <Terminal size={11} /> },
    { key: 'domtree', label: 'DOM Tree', icon: <TreePine size={11} /> },
    { key: 'rules', label: 'Rules', icon: <Code2 size={11} /> },
    { key: 'scripts', label: 'Injected Scripts', icon: <FileCode size={11} /> },
  ]

  const quickHacks: Array<{ cmd: string; label: string; icon: ReactNode }> = [
    { cmd: 'unhide-all', label: 'Unhide Fields', icon: <Eye size={11} /> },
    { cmd: 'enable-all', label: 'Enable All', icon: <Unlock size={11} /> },
    { cmd: 'remove-js', label: 'Remove JS', icon: <X size={11} /> },
    { cmd: 'strip-csp', label: 'Strip CSP', icon: <Shield size={11} /> },
    { cmd: 'reveal-passwords', label: 'Reveal PWs', icon: <Eye size={11} /> },
    { cmd: 'remove-maxlength', label: 'No Limits', icon: <Hash size={11} /> },
    { cmd: 'remove-validation', label: 'No Validation', icon: <Unlock size={11} /> },
    { cmd: 'highlight-links', label: 'Show Links', icon: <Link size={11} /> },
    { cmd: 'extract-urls', label: 'Extract URLs', icon: <Globe size={11} /> },
  ]

  const tree = buildTreeFromHTML(iframeHtml)
  const filteredTree = filterTree(tree, treeFilter)

  return (
    <div className="h-full flex flex-col overflow-hidden bg-burp-bg">
      <div className="flex items-center gap-2 px-3 py-2 bg-burp-panel border-b border-burp-border shrink-0">
        <Globe size={14} className="text-burp-accent shrink-0" />
        <input
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') handleLoadUrl() }}
          className="burp-input flex-1 text-xs font-mono"
          placeholder="https://target-site.com"
        />
        <button onClick={handleLoadUrl} className="burp-btn-accent text-xs py-1 px-3 shrink-0">Load</button>
        <div className="w-px h-5 bg-burp-border" />
        <button onClick={handleBack} className="burp-btn text-xs p-1" title="Back"><ArrowLeft size={13} /></button>
        <button onClick={handleForward} className="burp-btn text-xs p-1" title="Forward"><ArrowRight size={13} /></button>
        <button onClick={handleReload} className="burp-btn text-xs p-1" title="Reload"><RotateCw size={13} /></button>
        <div className="w-px h-5 bg-burp-border" />
        {(['inspect', 'edit', 'inject'] as const).map((m) => (
          <button
            key={m}
            onClick={() => {
              setEditorMode(m)
              sendCommand('set-inspect', { value: m === 'inspect' ? 'true' : '' })
            }}
            className={`burp-btn text-xs py-1 px-2 flex items-center gap-1 ${editorMode === m ? 'bg-burp-accent/20 text-burp-accent border-burp-accent' : ''}`}
            title={m.charAt(0).toUpperCase() + m.slice(1) + ' mode'}
          >
            {modeIcons[m]}
            <span className="capitalize">{m}</span>
          </button>
        ))}
        <div className="w-px h-5 bg-burp-border" />
        <button
          onClick={async () => {
            if (!iframeHtml) { toast('Load a page first', 'warn'); return }
            const app = (window as unknown as {
              go?: {
                main?: {
                  App?: {
                    DomDetectInjectionPoints?: (
                      responseBody: string,
                      targetURL: string,
                    ) => Promise<Array<{ type?: string; location?: string; parameter?: string; evidence?: string; confidence?: string }>>
                  }
                }
              }
            }).go?.main?.App
            if (!app?.DomDetectInjectionPoints) { toast('DOM injection detector unavailable', 'warn'); return }
            try {
              const pts = (await app.DomDetectInjectionPoints(iframeHtml, currentPageUrlRef.current || targetUrl || '')) || []
              if (pts.length === 0) {
                toast('No DOM injection points detected', 'success')
              } else {
                const summary = pts.slice(0, 5).map((p) => [p.type, p.parameter || p.location].filter(Boolean).join(': ') || 'point').join(', ')
                toast(`Detected ${pts.length} DOM injection point(s): ${summary}`, 'warn')
              }
            } catch (e) {
              toast(`Detection failed: ${e}`, 'error')
            }
          }}
          className="burp-btn text-xs py-1 px-2 flex items-center gap-1"
          title="Scan loaded HTML for DOM injection points and sinks"
        >
          <Zap size={12} className="text-yellow-400" />
          Detect Sinks
        </button>
        <button
          onClick={() => setRulesEnabled((v) => !v)}
          className={`burp-btn text-xs py-1 px-2 flex items-center gap-1 ${rulesEnabled ? 'text-orange-400' : 'text-burp-text-muted'}`}
        >
          {rulesEnabled ? <ToggleRight size={14} /> : <ToggleLeft size={14} />}
          Rules
        </button>
      </div>

      <div className="flex-1 flex overflow-hidden min-h-0">
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          <div className="flex-1 relative bg-neutral-900 overflow-hidden">
            {targetUrl ? (
              <>
                <iframe
                  key={frameKey}
                  ref={iframeRef}
                  srcDoc={pageDoc}
                  sandbox={EDITOR_FRAME_SANDBOX}
                  className="w-full h-full border-0 bg-white"
                  onLoad={handleIframeLoad}
                  title="DOM Editor page"
                />
                {pageLoading && (
                  <div className="absolute top-2 right-2 text-xs px-2 py-1 rounded bg-burp-bg-secondary text-burp-text-muted">Loading…</div>
                )}
              </>
            ) : (
              <div className="flex items-center justify-center h-full text-burp-text-muted">
                <div className="text-center">
                  <Globe size={48} className="mx-auto mb-4 opacity-20" />
                  <div className="text-sm mb-1">Enter a URL above to load a page</div>
                  <div className="text-xs opacity-60">Click elements to inspect and manipulate them</div>
                </div>
              </div>
            )}
          </div>

          <div className="shrink-0 border-t border-burp-border bg-burp-panel">
            <div className="flex items-center gap-1 px-2 py-1 border-b border-burp-border">
              {bottomTabDefs.map((tab) => (
                <button
                  key={tab.key}
                  onClick={() => { setBottomTab(tab.key); if (!bottomOpen) setBottomOpen(true) }}
                  className={`text-xs py-1 px-2 flex items-center gap-1 rounded-t transition-colors ${bottomTab === tab.key && bottomOpen ? 'bg-burp-selected text-burp-text-bright' : 'text-burp-text-muted hover:text-burp-text'}`}
                >
                  {tab.icon}
                  {tab.label}
                </button>
              ))}
              <div className="flex-1" />
              <button onClick={() => setBottomOpen((v) => !v)} className="p-1 text-burp-text-muted hover:text-burp-text">
                {bottomOpen ? <PanelBottomClose size={13} /> : <PanelBottomOpen size={13} />}
              </button>
            </div>

            {bottomOpen && (
              <div className="h-48 overflow-hidden">
                {bottomTab === 'console' && (
                  <div className="flex flex-col h-full">
                    <div className="flex-1 overflow-y-auto p-2 font-mono text-xs space-y-0.5">
                      {consoleOutput.length === 0 && (
                        <div className="text-burp-text-muted py-4 text-center">Console output will appear here</div>
                      )}
                      {consoleOutput.map((entry, i) => (
                        <div key={i} className={`flex gap-2 ${
                          entry.level === 'error' ? 'text-burp-method-delete' :
                          entry.level === 'warn' ? 'text-yellow-400' :
                          entry.level === 'result' ? 'text-burp-status-2xx' :
                          entry.level === 'input' ? 'text-burp-accent' :
                          'text-burp-text'
                        }`}>
                          <span className="shrink-0 opacity-60 select-none">
                            {entry.level === 'input' ? '>' : entry.level === 'result' ? '<' : entry.level === 'error' ? '\u2717' : entry.level === 'warn' ? '\u26A0' : '\u2022'}
                          </span>
                          <span className="whitespace-pre-wrap break-all">{entry.message}</span>
                        </div>
                      ))}
                    </div>
                    <div className="flex items-center gap-2 px-2 py-1.5 border-t border-burp-border bg-burp-bg">
                      <span className="text-burp-accent text-xs font-mono shrink-0">&gt;</span>
                      <input
                        ref={consoleInputRef}
                        value={consoleInput}
                        onChange={(e) => setConsoleInput(e.target.value)}
                        onKeyDown={(e) => { if (e.key === 'Enter') handleConsoleExec() }}
                        className="flex-1 bg-transparent text-xs font-mono text-burp-text outline-none"
                        placeholder="document.querySelector('.login-form').style.display = 'block'"
                      />
                      <button onClick={handleConsoleExec} className="burp-btn text-xs py-0.5 px-2"><Play size={10} /></button>
                    </div>
                  </div>
                )}

                {bottomTab === 'domtree' && (
                  <div className="flex flex-col h-full">
                    <div className="px-2 pt-1.5 pb-1">
                      <input
                        value={treeFilter}
                        onChange={(e) => setTreeFilter(e.target.value)}
                        className="burp-input w-full text-xs"
                        placeholder="Filter nodes by tag, id, class\u2026"
                      />
                    </div>
                    <div className="flex-1 overflow-y-auto">
                      {tree.length === 0 ? (
                        <div className="p-4 text-center text-xs text-burp-text-muted">
                          <TreePine size={20} className="mx-auto mb-2 opacity-40" />
                          Load a page to inspect its DOM tree
                        </div>
                      ) : filteredTree.length === 0 ? (
                        <div className="p-4 text-center text-xs text-burp-text-muted">No nodes match filter</div>
                      ) : (
                        filteredTree.map((node, i) => (
                          <DomTreeNodeView key={`${node.tag}-${i}`} node={node} depth={0} onSelectSelector={(sel) => copyToClipboard(sel)} />
                        ))
                      )}
                    </div>
                  </div>
                )}

                {bottomTab === 'rules' && (
                  <div className="flex flex-col h-full">
                    <div className="flex items-center gap-2 px-2 py-1.5 border-b border-burp-border">
                      <span className="text-xs text-burp-text-muted flex-1">
                        {loading ? 'Loading\u2026' : `${rules.length} rule(s) | ${presets.length} preset(s)`}
                      </span>
                      <button onClick={handleExportRules} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1"><Download size={10} />Export</button>
                      <button onClick={() => importInputRef.current?.click()} className="burp-btn text-xs py-0.5 px-2 flex items-center gap-1"><Upload size={10} />Import</button>
                      <input ref={importInputRef} type="file" accept=".json" className="hidden" onChange={handleImportRules} />
                      <button onClick={() => { setForm({ ...DEFAULT_FORM }); setEditingRule(null); setShowAddModal(true) }} className="burp-btn-accent text-xs py-0.5 px-2 flex items-center gap-1"><Plus size={10} />Add</button>
                    </div>
                    <div className="flex-1 overflow-y-auto">
                      {rules.length === 0 && !loading ? (
                        <div className="p-4 text-center text-xs text-burp-text-muted">No rules. Add one or load a preset.</div>
                      ) : (
                        <table className="w-full text-xs border-collapse">
                          <thead>
                            <tr>
                              <th className="text-left px-2 py-1 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">Name</th>
                              <th className="text-left px-2 py-1 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border">Type</th>
                              <th className="text-left px-2 py-1 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border w-14">On</th>
                              <th className="text-right px-2 py-1 text-burp-text-muted font-medium bg-burp-sidebar border-b border-burp-border w-16">Act</th>
                            </tr>
                          </thead>
                          <tbody>
                            {rules.map((rule) => (
                              <tr key={rule.id} className="border-b border-burp-border hover:bg-burp-selected">
                                <td className="px-2 py-1">
                                  <span className="text-burp-text-bright">{rule.name}</span>
                                  {rule.description && <span className="text-burp-text-muted ml-1">- {rule.description}</span>}
                                </td>
                                <td className="px-2 py-1 font-mono text-burp-accent">{RULE_TYPE_LABELS[rule.rule_type as RuleType] ?? rule.rule_type}</td>
                                <td className="px-2 py-1">
                                  <button onClick={() => void handleToggle(rule)}>
                                    {rule.enabled ? <ToggleRight size={14} className="text-orange-400" /> : <ToggleLeft size={14} className="text-burp-text-muted" />}
                                  </button>
                                </td>
                                <td className="px-2 py-1">
                                  <div className="flex items-center justify-end gap-1">
                                    <button onClick={() => { setForm(ruleToForm(rule)); setEditingRule(rule); setShowAddModal(true) }} className="p-0.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-text"><Pencil size={11} /></button>
                                    <button onClick={() => setDeleteTarget(rule)} className="p-0.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-burp-method-delete"><Trash2 size={11} /></button>
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                      {presets.length > 0 && (
                        <div className="p-2 border-t border-burp-border">
                          <div className="text-xs text-burp-text-muted mb-1 flex items-center gap-1"><Zap size={10} />Presets</div>
                          <div className="flex flex-wrap gap-1">
                            {presets.map((preset) => (
                              <button key={preset.name} onClick={() => void handleAddPreset(preset)} className="text-xs bg-burp-selected border border-burp-border rounded px-2 py-0.5 hover:border-burp-accent text-burp-text-bright" title={preset.description}>
                                {preset.name}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {bottomTab === 'scripts' && (
                  <div className="flex flex-col h-full">
                    <div className="flex items-center gap-2 px-2 py-1.5 border-b border-burp-border">
                      <span className="text-xs text-burp-text-muted flex-1">{injectedScripts.length} script(s) injected</span>
                      <button onClick={handleInjectScript} className="burp-btn-accent text-xs py-0.5 px-2 flex items-center gap-1"><Syringe size={10} />Inject from Console</button>
                    </div>
                    <div className="flex-1 overflow-y-auto">
                      {injectedScripts.length === 0 ? (
                        <div className="p-4 text-center text-xs text-burp-text-muted">No scripts injected yet</div>
                      ) : (
                        injectedScripts.map((s) => (
                          <div key={s.id} className="flex items-center gap-2 px-2 py-1.5 border-b border-burp-border hover:bg-burp-selected text-xs">
                            <FileCode size={11} className="text-burp-accent shrink-0" />
                            <span className="text-burp-text-bright">{s.name}</span>
                            <span className="text-burp-text-muted truncate flex-1 font-mono">{s.code.substring(0, 80)}</span>
                            <button onClick={() => sendCommand('exec-js', { code: s.code })} className="burp-btn text-xs py-0.5 px-1.5" title="Re-run"><Play size={9} /></button>
                            <button onClick={() => setInjectedScripts((prev) => prev.filter((x) => x.id !== s.id))} className="p-0.5 text-burp-text-muted hover:text-burp-method-delete"><Trash2 size={10} /></button>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="w-72 shrink-0 border-l border-burp-border bg-burp-panel flex flex-col overflow-hidden">
          <div className="px-3 py-2 border-b border-burp-border">
            <div className="text-xs font-medium text-burp-text-bright flex items-center gap-1.5">
              <Search size={12} className="text-burp-accent" />
              Element Inspector
            </div>
          </div>

          <div className="flex-1 overflow-y-auto">
            {!selectedElement ? (
              <div className="p-4 text-center text-xs text-burp-text-muted">
                <MousePointerClick size={24} className="mx-auto mb-2 opacity-30" />
                Click an element in the page to inspect it
              </div>
            ) : (
              <div className="divide-y divide-burp-border">
                <div className="p-3 space-y-1.5">
                  <div className="flex items-center gap-1.5">
                    <span className="text-burp-accent font-mono text-xs font-bold">&lt;{selectedElement.tag}&gt;</span>
                    {selectedElement.id && <span className="text-yellow-400 font-mono text-xs">#{selectedElement.id}</span>}
                  </div>
                  {selectedElement.className && (
                    <div className="text-xs text-green-400 font-mono">.{selectedElement.className.trim().split(/\s+/).join('.')}</div>
                  )}
                  {selectedElement.text && (
                    <div className="text-xs text-burp-text-muted truncate" title={selectedElement.text}>{selectedElement.text}</div>
                  )}
                  <div className="flex gap-1 pt-1">
                    <button onClick={() => copyToClipboard(selectedElement.cssSelector)} className="burp-btn text-[10px] py-0.5 px-1.5 flex items-center gap-0.5" title="Copy CSS Selector"><Copy size={8} />CSS</button>
                    <button onClick={() => copyToClipboard(selectedElement.xpath)} className="burp-btn text-[10px] py-0.5 px-1.5 flex items-center gap-0.5" title="Copy XPath"><Clipboard size={8} />XPath</button>
                    <button onClick={() => copyToClipboard(selectedElement.html)} className="burp-btn text-[10px] py-0.5 px-1.5 flex items-center gap-0.5" title="Copy HTML"><Copy size={8} />HTML</button>
                  </div>
                </div>

                <div className="p-3">
                  <div className="text-[10px] uppercase tracking-wider text-burp-text-muted mb-1.5 font-medium">Attributes</div>
                  {selectedElement.attributes.length === 0 ? (
                    <div className="text-xs text-burp-text-muted">No attributes</div>
                  ) : (
                    <div className="space-y-1">
                      {selectedElement.attributes.filter((a) => !a.name.startsWith('__pry')).map((attr, i) => (
                        <div key={i} className="flex items-center gap-1 text-xs group">
                          <span className="text-burp-accent font-mono shrink-0">{attr.name}</span>
                          <span className="text-burp-text-muted">=</span>
                          <span className="text-burp-text font-mono truncate flex-1" title={attr.value}>&quot;{attr.value}&quot;</span>
                          <button
                            onClick={() => sendCommand('remove-attr', { attr: attr.name })}
                            className="opacity-0 group-hover:opacity-100 p-0.5 text-burp-text-muted hover:text-burp-method-delete"
                            title="Remove attribute"
                          >
                            <X size={9} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="flex items-center gap-1 mt-2">
                    <input value={newAttrName} onChange={(e) => setNewAttrName(e.target.value)} className="burp-input text-xs flex-1 font-mono" placeholder="attr" />
                    <input value={newAttrValue} onChange={(e) => setNewAttrValue(e.target.value)} className="burp-input text-xs flex-1 font-mono" placeholder="value" />
                    <button onClick={() => { if (newAttrName) { sendCommand('add-attr', { attr: newAttrName, value: newAttrValue }); setNewAttrName(''); setNewAttrValue('') } }} className="burp-btn text-xs p-1"><Plus size={10} /></button>
                  </div>
                </div>

                <div className="p-3">
                  <div className="text-[10px] uppercase tracking-wider text-burp-text-muted mb-1.5 font-medium">Computed Styles</div>
                  <div className="space-y-0.5">
                    {Object.entries(selectedElement.computedStyles).map(([prop, val]) => (
                      <div key={prop} className="flex items-center gap-1 text-xs">
                        <span className="text-burp-accent font-mono shrink-0 w-20 truncate">{prop}</span>
                        <span className="text-burp-text-muted">:</span>
                        <span className="text-burp-text font-mono truncate flex-1">{val}</span>
                      </div>
                    ))}
                  </div>
                  <div className="flex items-center gap-1 mt-2">
                    <input value={editStyleProp} onChange={(e) => setEditStyleProp(e.target.value)} className="burp-input text-xs flex-1 font-mono" placeholder="property" />
                    <input value={editStyleValue} onChange={(e) => setEditStyleValue(e.target.value)} className="burp-input text-xs flex-1 font-mono" placeholder="value" />
                    <button onClick={() => { if (editStyleProp) { sendCommand('set-style', { prop: editStyleProp, value: editStyleValue }); setEditStyleProp(''); setEditStyleValue('') } }} className="burp-btn text-xs p-1"><Pencil size={10} /></button>
                  </div>
                </div>

                <div className="p-3">
                  <div className="text-[10px] uppercase tracking-wider text-burp-text-muted mb-1.5 font-medium">Actions</div>
                  <div className="grid grid-cols-2 gap-1">
                    <button onClick={() => sendCommand('hide-element')} className="burp-btn text-xs py-1 flex items-center justify-center gap-1"><EyeOff size={10} />Hide</button>
                    <button onClick={() => sendCommand('show-element')} className="burp-btn text-xs py-1 flex items-center justify-center gap-1"><Eye size={10} />Show</button>
                    <button onClick={() => { setEditHtmlValue(selectedElement.html); setShowEditHtml(true) }} className="burp-btn text-xs py-1 flex items-center justify-center gap-1"><Code2 size={10} />Edit HTML</button>
                    <button onClick={() => { setEditTextValue(selectedElement.text); setShowEditText(true) }} className="burp-btn text-xs py-1 flex items-center justify-center gap-1"><Type size={10} />Edit Text</button>
                    <button onClick={() => sendCommand('remove-element')} className="burp-btn text-xs py-1 flex items-center justify-center gap-1 text-burp-method-delete"><Trash2 size={10} />Remove</button>
                    <button onClick={() => sendCommand('clone-element')} className="burp-btn text-xs py-1 flex items-center justify-center gap-1"><Copy size={10} />Clone</button>
                  </div>
                </div>

                <div className="p-3">
                  <div className="text-[10px] uppercase tracking-wider text-burp-text-muted mb-1.5 font-medium flex items-center gap-1"><Zap size={10} />Quick Hacks</div>
                  <div className="grid grid-cols-2 gap-1">
                    {quickHacks.map((hack) => (
                      <button key={hack.cmd} onClick={() => handleQuickHack(hack.cmd)} className="burp-btn text-[10px] py-1 flex items-center justify-center gap-1">
                        {hack.icon}
                        {hack.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <Modal isOpen={showAddModal} onClose={() => { setShowAddModal(false); setEditingRule(null) }} title={editingRule ? `Edit Rule: ${editingRule.name}` : 'Add DOM Rule'} width="max-w-xl">
        <RuleForm form={form} onChange={(updates) => setForm((prev) => ({ ...prev, ...updates }))} />
        <div className="flex justify-end gap-2 mt-4 pt-3 border-t border-burp-border">
          <button onClick={() => { setShowAddModal(false); setEditingRule(null) }} className="burp-btn text-xs py-1.5 px-4">Cancel</button>
          <button onClick={() => void handleSave()} disabled={saving} className="burp-btn-accent text-xs py-1.5 px-4 flex items-center gap-2">
            {saving && <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />}
            {editingRule ? 'Save Changes' : 'Add Rule'}
          </button>
        </div>
      </Modal>

      <Modal isOpen={deleteTarget !== null} onClose={() => setDeleteTarget(null)} title="Delete Rule" width="max-w-sm">
        <div className="space-y-4">
          <div className="flex items-start gap-3">
            <AlertTriangle size={18} className="text-burp-method-delete shrink-0 mt-0.5" />
            <div>
              <p className="text-sm text-burp-text">Delete rule <span className="font-semibold text-burp-text-bright">{deleteTarget?.name}</span>?</p>
              <p className="text-xs text-burp-text-muted mt-1">This cannot be undone.</p>
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button onClick={() => setDeleteTarget(null)} className="burp-btn text-xs py-1.5 px-4">Cancel</button>
            <button onClick={() => deleteTarget && void handleDelete(deleteTarget)} className="burp-btn-danger text-xs py-1.5 px-4 flex items-center gap-1"><Trash2 size={12} />Delete</button>
          </div>
        </div>
      </Modal>

      <Modal isOpen={showEditHtml} onClose={() => setShowEditHtml(false)} title="Edit HTML" width="max-w-2xl">
        <textarea value={editHtmlValue} onChange={(e) => setEditHtmlValue(e.target.value)} className="burp-input w-full text-xs font-mono resize-none h-48" />
        <div className="flex justify-end gap-2 mt-3">
          <button onClick={() => setShowEditHtml(false)} className="burp-btn text-xs py-1.5 px-4">Cancel</button>
          <button onClick={() => { sendCommand('edit-html', { value: editHtmlValue }); setShowEditHtml(false); setSelectedElement(null) }} className="burp-btn-accent text-xs py-1.5 px-4">Apply</button>
        </div>
      </Modal>

      <Modal isOpen={showEditText} onClose={() => setShowEditText(false)} title="Edit Text Content" width="max-w-lg">
        <textarea value={editTextValue} onChange={(e) => setEditTextValue(e.target.value)} className="burp-input w-full text-xs font-mono resize-none h-24" />
        <div className="flex justify-end gap-2 mt-3">
          <button onClick={() => setShowEditText(false)} className="burp-btn text-xs py-1.5 px-4">Cancel</button>
          <button onClick={() => { sendCommand('edit-text', { value: editTextValue }); setShowEditText(false) }} className="burp-btn-accent text-xs py-1.5 px-4">Apply</button>
        </div>
      </Modal>
    </div>
  )
}

export default DomEditorTool
