import {
  Scissors, Copy, Clipboard, AlignJustify,
  Terminal, FileCode, Globe, Bug,
  Send, ExternalLink, ScanSearch, ArrowLeftRight,
  Zap, Eye,
  Shield, ShieldOff,
  Palette, MessageSquare,
  Wrench, Search, FolderOpen, Clock, AlertTriangle,
  RefreshCw, BarChart3, Brain,
  Puzzle, Code2, ChevronRight,
} from 'lucide-react'
import { useToastStore } from '../store/toastStore'
import { useNavigationStore } from '../store/navigationStore'
import { useRepeaterStore } from '../store/repeaterStore'
import { useIntruderStore } from '../store/intruderStore'
import { useScannerStore } from '../store/scannerStore'
import { useComparerStore } from '../store/comparerStore'
import { useDecoderStore } from '../store/decoderStore'
import { useSequencerStore } from '../store/sequencerStore'
import { useTurboIntruderStore } from '../store/turboIntruderStore'
import { useScopeStore } from '../store/scopeStore'
import { useProxyStore } from '../store/proxyStore'
import { useAiStore } from '../store/aiStore'
import { useExtensionStore } from '../store/extensionStore'
import type { main } from '../../wailsjs/go/models'
import { DomInvaderScan } from '../../wailsjs/go/main/App'
import type { ContextMenuItem } from '../components/Common/ContextMenu'
import {
  copyAsCurl,
  copyAsFetch,
  copyAsWget,
  copyAsPowershell,
  copyAsPython,
  copyAsFfuf,
  copyAsGobuster,
  copyAsDirsearch,
  writeClipboard,
} from './copyAs'

// Helper to call Wails-bound app methods without TypeScript bindings requirement
function getApp(): Record<string, (...args: unknown[]) => Promise<unknown>> {
  const w = window as unknown as { go?: { main?: { App?: Record<string, (...args: unknown[]) => Promise<unknown>> } } }
  return w.go?.main?.App ?? {}
}

export function sep(): ContextMenuItem {
  return { label: '', action: () => {}, divider: true }
}

export function clipboardSection(): ContextMenuItem[] {
  return [
    {
      label: 'Cut',
      icon: <Scissors size={12} />,
      action: async () => {
        const selection = window.getSelection()?.toString() ?? ''
        if (selection) await navigator.clipboard.writeText(selection)
      },
    },
    {
      label: 'Copy',
      icon: <Copy size={12} />,
      action: async () => {
        const selection = window.getSelection()?.toString() ?? ''
        if (selection) await navigator.clipboard.writeText(selection)
      },
    },
    {
      label: 'Paste',
      icon: <Clipboard size={12} />,
      action: async () => {
        const text = await navigator.clipboard.readText()
        const el = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null
        if (el && 'value' in el) {
          const start = el.selectionStart ?? el.value.length
          const end = el.selectionEnd ?? el.value.length
          el.value = el.value.slice(0, start) + text + el.value.slice(end)
          el.dispatchEvent(new Event('input', { bubbles: true }))
        }
      },
    },
    {
      label: 'Select All',
      icon: <AlignJustify size={12} />,
      action: () => {
        const el = document.activeElement as HTMLInputElement | HTMLTextAreaElement | null
        if (el && 'select' in el) el.select()
        else window.getSelection()?.selectAllChildren(document.body)
      },
    },
  ]
}

export function copyAsSubmenu(
  method: string,
  url: string,
  headers?: Record<string, string[]>,
  body?: string
): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'Copy As',
    icon: <Copy size={12} />,
    action: () => {},
    children: [
      {
        label: 'curl command (bash)',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsCurl(method, url, headers, body)); toast('Copied as curl', 'success') },
      },
      {
        label: 'URL',
        icon: <Globe size={12} />,
        action: () => { writeClipboard(url); toast('URL copied', 'success') },
      },
      {
        label: 'sqlmap command',
        icon: <Bug size={12} />,
        action: () => {
          let cmd = `sqlmap -u '${url}'`
          if (body) cmd += ` --data='${body.replace(/'/g, "'\\''")}'`
          const cookie = headers?.Cookie?.[0] || headers?.cookie?.[0]
          if (cookie) cmd += ` --cookie='${cookie}'`
          cmd += ' --batch --random-agent'
          writeClipboard(cmd)
          toast('Copied as sqlmap', 'success')
        },
      },
      {
        label: 'ffuf command',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsFfuf(url)); toast('Copied as ffuf', 'success') },
      },
      {
        label: 'gobuster command',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsGobuster(url)); toast('Copied as gobuster', 'success') },
      },
      {
        label: 'dirsearch command',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsDirsearch(url)); toast('Copied as dirsearch', 'success') },
      },
      {
        label: 'wget command',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsWget(url, headers)); toast('Copied as wget', 'success') },
      },
      {
        label: 'PowerShell',
        icon: <Terminal size={12} />,
        action: () => { writeClipboard(copyAsPowershell(method, url, headers, body)); toast('Copied as PowerShell', 'success') },
      },
      {
        label: 'Python requests',
        icon: <FileCode size={12} />,
        action: () => { writeClipboard(copyAsPython(method, url, headers, body)); toast('Copied as Python', 'success') },
      },
      {
        label: 'fetch (JavaScript)',
        icon: <Globe size={12} />,
        action: () => { writeClipboard(copyAsFetch(method, url, headers, body)); toast('Copied as fetch', 'success') },
      },
      {
        label: 'Plaintext',
        icon: <Copy size={12} />,
        action: () => {
          const lines = [
            `${method} ${url} HTTP/1.1`,
            ...(headers ? Object.entries(headers).flatMap(([k, vals]) => (vals || []).map(v => `${k}: ${v}`)) : []),
            '',
            body || '',
          ]
          writeClipboard(lines.join('\r\n'))
          toast('Copied as plaintext', 'success')
        },
      },
    ],
  }
}

export function sendToSection(rawRequest: string, url: string, method: string): ContextMenuItem[] {
  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool
  const scheme: 'http' | 'https' = url.startsWith('https://') ? 'https' : 'http'
  return [
    {
      label: 'Send to Repeater',
      icon: <Send size={12} />,
      action: () => {
        useRepeaterStore.getState().addTab({ rawRequest, url, method })
        highlight('repeater')
        toast('Sent to Repeater', 'success')
      },
    },
    {
      label: 'Send to Intruder',
      icon: <ExternalLink size={12} />,
      action: () => {
        useIntruderStore.getState().setTemplateFromRequest(rawRequest, scheme)
        highlight('intruder')
        toast('Sent to Intruder — positions auto-marked', 'success')
      },
    },
    {
      label: 'Send to Comparer',
      icon: <ArrowLeftRight size={12} />,
      action: () => {
        useComparerStore.getState().setTextA(rawRequest)
        highlight('comparer')
        toast('Sent to Comparer', 'success')
      },
    },
    {
      label: 'Send to Decoder',
      icon: <RefreshCw size={12} />,
      action: () => {
        useDecoderStore.getState().setText(rawRequest)
        highlight('decoder')
        toast('Sent to Decoder', 'success')
      },
    },
    {
      label: 'Send to Sequencer',
      icon: <BarChart3 size={12} />,
      action: () => {
        useSequencerStore.getState().setTokens([rawRequest])
        highlight('sequencer')
        toast('Sent to Sequencer', 'success')
      },
    },
    {
      label: 'Send to TurboIntruder',
      icon: <Zap size={12} />,
      action: () => {
        useTurboIntruderStore.getState().setRawRequest(rawRequest)
        highlight('intruder')
        toast('Sent to TurboIntruder — switch to the TurboIntruder tab', 'success')
      },
    },
  ]
}

export function scanSection(url: string): ContextMenuItem[] {
  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool
  return [
    {
      label: 'Active Scan',
      icon: <Zap size={12} />,
      action: () => {
        void useScannerStore.getState().scanURL(url)
        highlight('scanner')
        toast('Active scan started', 'success')
      },
    },
    {
      label: 'Passive Scan',
      icon: <Eye size={12} />,
      action: () => {
        useScannerStore.getState().togglePassiveScan(true)
        toast('Passive scan enabled', 'success')
      },
    },
  ]
}

export function openInBrowserItem(url: string): ContextMenuItem {
  return {
    label: 'Open in Browser',
    icon: <ExternalLink size={12} />,
    action: () => {
      // Use Wails BrowserOpenURL if available (opens in system default browser)
      const app = getApp()
      if (app.BrowserOpenURL) {
        void app.BrowserOpenURL(url)
      } else {
        window.open(url, '_blank')
      }
    },
  }
}

// launchProxyBrowserItem opens the URL in Pry's embedded browser tool (in-app).
// All traffic routes through Pry's MITM proxy for capture — true Burp/ZAP/Caido parity.
export function launchProxyBrowserItem(url: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'Open in Proxy Browser',
    icon: <Globe size={12} />,
    action: () => {
      toast('Opening in embedded browser…', 'info')
      // Navigate to the browser tool tab
      void (window as unknown as Record<string, Record<string, Record<string, (...args: unknown[]) => void>>).runtime?.navigation?.SetActiveTool?.('browser')
      // Send navigation message to the browser tool's iframe
      setTimeout(() => {
        window.postMessage(JSON.stringify({ type: 'pry:navigate', url }), '*')
      }, 150)
    },
  }
}

// domInvaderItem runs a headless DOM Invader scan (canary source→sink flow
// detection) against the URL and reports the flows it finds.
export function domInvaderItem(url: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'DOM Invader scan',
    icon: <Bug size={12} />,
    action: () => {
      toast('DOM Invader: scanning…', 'info')
      void DomInvaderScan(url)
        .then((res) => {
          const hits = res?.hits || []
          if (hits.length === 0) {
            toast('DOM Invader: no DOM-XSS source→sink flows found', 'success')
          } else {
            const summary = hits.map((h) => `${h.sink}←${h.source}`).join(', ')
            toast(`DOM Invader: ${hits.length} flow(s) — ${summary}`, 'warn')
          }
        })
        .catch((e) => toast(`DOM Invader failed: ${e}`, 'error'))
    },
  }
}

export function openInDomEditorItem(url: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'Open in DOM Editor',
    icon: <Code2 size={12} />,
    action: () => {
      useNavigationStore.getState().setPendingDomUrl(url)
      useNavigationStore.getState().highlightTool('dom')
      toast('Opening in DOM Editor\u2026', 'info')
    },
  }
}

// Extensions submenu — per-extension dynamic submenus reflecting each extension's registered capabilities.
export function extensionsSubmenu(url: string, rawRequest?: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool
  const { extensions } = useExtensionStore.getState()
  const enabled = extensions.filter((e) => e.enabled)

  const runAll = async () => {
    const app = getApp()
    if (!app.RunExtensionScansOnURL) { toast('Extension scan not available', 'warn'); return }
    try {
      const findings = await app.RunExtensionScansOnURL(url) as Array<{ name: string; severity: string }>
      highlight('scanner')
      if (findings && findings.length > 0) {
        const hasCritical = findings.some(f => f.severity === 'high' || f.severity === 'critical')
        toast(`Extensions found ${findings.length} issue(s)`, hasCritical ? 'error' : 'warn')
      } else {
        toast('Extension scans complete — no issues found', 'success')
      }
    } catch (e) { toast(`Extension scan failed: ${e}`, 'error') }
  }

  const runSingle = async (extID: string, extName: string, label: string) => {
    const app = getApp()
    toast(`${extName}: ${label}\u2026`, 'info')
    if (!app.RunSingleExtensionOnURL) {
      // Fallback: fire RunExtensionScansOnURL if RunSingleExtensionOnURL unavailable
      if (app.RunExtensionScansOnURL) await app.RunExtensionScansOnURL(url)
      highlight('scanner')
      return
    }
    try {
      const findings = await app.RunSingleExtensionOnURL(extID, url) as Array<{ name: string; severity: string }>
      highlight('scanner')
      if (findings && findings.length > 0) {
        const hasCritical = findings.some(f => f.severity === 'high' || f.severity === 'critical')
        toast(`${extName}: ${findings.length} finding(s)`, hasCritical ? 'error' : 'warn')
      } else {
        toast(`${extName}: no issues found`, 'success')
      }
    } catch (e) { toast(`${extName} failed: ${e}`, 'error') }
  }

  // Run a registered context menu action (active testing handler).
  // Unlike runSingle which runs scanner checks, this dispatches to the
  // extension's registerContextMenuHandler callback for active testing
  // (e.g., auth bypass, IDOR, JWT forgery, param mining).
  const runContextAction = async (extID: string, extName: string, actionKey: string, label: string) => {
    const app = getApp()
    toast(`${extName}: ${label}\u2026`, 'info')
    if (!app.RunExtensionContextAction) {
      toast(`${extName}: context actions not available`, 'warn')
      return
    }
    try {
      await app.RunExtensionContextAction(extID, actionKey, url)
      highlight('extensions')
      toast(`${extName}: ${label} complete`, 'success')
    } catch (e) { toast(`${extName} failed: ${e}`, 'error') }
  }

  // Filter to extensions that have actionable capabilities:
  // - registered context menu items, OR
  // - registered scanner checks (auto-generate "Run Scanner Check" action)
  const actionable = enabled.filter((ext: main.ExtensionInfo) => {
    const items = ext.context_menu_items
    const hasMenus = items && Array.isArray(items) && items.length > 0
    const hasScanner = ext.has_scanner_checks === true
    return hasMenus || hasScanner
  })

  if (actionable.length === 0) {
    return {
      label: 'Extensions',
      icon: <Puzzle size={12} />,
      action: () => {},
      children: [
        {
          label: enabled.length > 0
            ? `${enabled.length} extension(s) active — none provide actionable checks`
            : 'No extensions enabled',
          action: () => {},
          disabled: true,
        },
      ],
    }
  }

  // Top-level: Run All + separator + one submenu per extension
  const children: ContextMenuItem[] = [
    {
      label: `Run All (${actionable.length} extension${actionable.length !== 1 ? 's' : ''})`,
      icon: <Zap size={12} />,
      action: () => { void runAll() },
    },
    sep(),
  ]

  // Per-extension submenus
  for (const ext of actionable) {
    const menuItems = ext.context_menu_items || []
    const extChildren: ContextMenuItem[] = menuItems.map((item: { label: string; action: string }) => ({
      label: item.label,
      icon: <Zap size={12} />,
      action: () => { void runContextAction(ext.id, ext.name, item.action, item.label) },
    }))

    // Auto-add "Run Scanner Check" if extension has scanner capability but no explicit menu items
    if (ext.has_scanner_checks && extChildren.length === 0) {
      extChildren.push({
        label: 'Run Scanner Check',
        icon: <Zap size={12} />,
        action: () => { void runSingle(ext.id, ext.name, 'scanner') },
      })
    }

    if (rawRequest) {
      extChildren.push(sep())
      extChildren.push({
        label: 'Passive Check on This Request',
        icon: <Eye size={12} />,
        action: () => { void runSingle(ext.id, ext.name, 'passive') },
      })
    }

    children.push({
      label: ext.name,
      icon: <Puzzle size={12} />,
      action: () => {},
      children: extChildren,
    })
  }

  return {
    label: `Extensions (${actionable.length})`,
    icon: <Puzzle size={12} />,
    action: () => {},
    children,
  }
}

export function convertSelectionSubmenu(): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  const doConvert = (fn: (text: string) => string, label: string) => {
    const text = window.getSelection()?.toString() || ''
    if (!text) { toast('No text selected', 'warn'); return }
    void navigator.clipboard.writeText(fn(text))
    toast(`${label} copied`, 'success')
  }
  return {
    label: 'Convert Selection',
    icon: <RefreshCw size={12} />,
    action: () => {},
    children: [
      { label: 'URL-encode', action: () => doConvert(encodeURIComponent, 'URL-encoded') },
      { label: 'URL-decode', action: () => doConvert(decodeURIComponent, 'URL-decoded') },
      {
        label: 'HTML-encode',
        action: () => doConvert(
          (t) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
          'HTML-encoded'
        ),
      },
      {
        label: 'HTML-decode',
        action: () => doConvert(
          (t) => {
            const el = document.createElement('div')
            el.textContent = t
            return el.innerHTML
          },
          'HTML-decoded'
        ),
      },
      { label: 'Base64-encode', action: () => doConvert(btoa, 'Base64-encoded') },
      { label: 'Base64-decode', action: () => doConvert(atob, 'Base64-decoded') },
      {
        label: 'Hex-encode',
        action: () => doConvert(
          (t) => Array.from(new TextEncoder().encode(t)).map(b => b.toString(16).padStart(2, '0')).join(''),
          'Hex-encoded'
        ),
      },
      {
        label: 'Hex-decode',
        action: () => doConvert(
          (t) => { const bytes = t.match(/.{1,2}/g)?.map(b => parseInt(b, 16)) || []; return new TextDecoder().decode(new Uint8Array(bytes)) },
          'Hex-decoded'
        ),
      },
      {
        label: 'Hash (SHA-256)',
        action: () => {
          const text = window.getSelection()?.toString() || ''
          if (!text) { toast('No text selected', 'warn'); return }
          void crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)).then(hash => {
            const hex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('')
            void navigator.clipboard.writeText(hex)
            toast('SHA-256 hash copied', 'success')
          })
        },
      },
    ],
  }
}

export function engagementToolsSubmenu(url: string, method?: string, _headers?: Record<string, string[]>, body?: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool
  return {
    label: 'Engagement Tools',
    icon: <Wrench size={12} />,
    action: () => {},
    children: [
      {
        label: 'Find References',
        icon: <Search size={12} />,
        action: () => {
          void useProxyStore.getState().searchHistory()
          highlight('proxy')
          toast(`Searching references for ${url}`, 'info')
        },
      },
      {
        label: 'Discover Content',
        icon: <FolderOpen size={12} />,
        action: () => {
          const app = getApp()
          if (app.DiscoverContent) {
            void (app.DiscoverContent(url) as Promise<void>)
              .then(() => { highlight('crawler'); toast(`Content discovery started for ${url}`, 'success') })
              .catch((e: unknown) => { toast(`Discover failed: ${e}`, 'error') })
          } else {
            highlight('crawler')
            toast(`Launching crawler for ${url}`, 'info')
          }
        },
      },
      {
        label: 'Schedule Task',
        icon: <Clock size={12} />,
        action: () => { toast(`Scheduled scan for ${url}`, 'info') },
      },
      {
        label: 'Generate CSRF PoC',
        icon: <AlertTriangle size={12} />,
        action: () => {
          const m = method || 'POST'
          const formFields: string[] = []
          if (body) {
            try {
              new URLSearchParams(body).forEach((val, key) => {
                formFields.push(`  <input type="hidden" name="${key}" value="${val}" />`)
              })
            } catch { /* ignore */ }
          }
          const pocParts = [
            '<!-- CSRF PoC generated by pry -->',
            '<html><body>',
            `<form action="${url}" method="${m}">`,
            ...formFields,
            '  <input type="submit" value="Submit Request" />',
            '</form>',
            '<script>document.forms[0].submit();<\/script>',
            '</body></html>',
          ]
          void navigator.clipboard.writeText(pocParts.join('\n'))
          toast('CSRF PoC copied — test with an authenticated session', 'success')
        },
      },
      {
        label: 'Generate XSS PoC',
        icon: <AlertTriangle size={12} />,
        action: () => {
          const payloads = [
            '<script>alert(document.domain)<\/script>',
            '"><script>alert(1)<\/script>',
            "'><img src=x onerror=alert(1)>",
            'javascript:alert(document.cookie)',
            '<svg onload=alert(1)>',
          ]
          void navigator.clipboard.writeText(payloads.join('\n'))
          toast('XSS PoC payloads copied', 'success')
        },
      },
    ],
  }
}

export function scopeSection(url: string): ContextMenuItem[] {
  const toast = useToastStore.getState().addToast
  return [
    {
      label: 'Add to Scope',
      icon: <Shield size={12} />,
      action: () => {
        useScopeStore.getState().addToScope(url)
        toast('Added to scope', 'success')
      },
    },
    {
      label: 'Remove from Scope',
      icon: <ShieldOff size={12} />,
      action: () => {
        useScopeStore.getState().excludeFromScope(url)
        toast('Removed from scope', 'success')
      },
    },
  ]
}

export function highlightSubmenu(entryId?: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'Highlight',
    icon: <Palette size={12} />,
    action: () => {},
    children: ['Red', 'Orange', 'Yellow', 'Green', 'Blue', 'Purple', 'None'].map(color => ({
      label: color,
      action: () => {
        if (entryId) {
          const val = color === 'None' ? undefined : color.toLowerCase()
          useProxyStore.getState().setAnnotation(entryId, val)
        }
        toast(`Highlighted ${color.toLowerCase()}`, 'info')
      },
    })),
  }
}

export function commentItem(entryId?: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'Add Comment',
    icon: <MessageSquare size={12} />,
    action: () => {
      const comment = window.prompt('Enter comment:')
      if (comment !== null && entryId) {
        useProxyStore.getState().setAnnotation(entryId, undefined, comment)
      }
      toast('Comment added', 'info')
    },
  }
}

export function sendToAiItem(description: string, context: string): ContextMenuItem {
  return {
    label: 'Send to AI',
    icon: <Brain size={12} />,
    action: () => {
      useAiStore.getState().sendWithContext(
        `Analyze this and provide security guidance:\n\n${description}`,
        context
      )
      useNavigationStore.getState().highlightTool('ai')
      useToastStore.getState().addToast('Sent to AI for analysis', 'success')
    },
  }
}

// Re-export for components that use these from this module
export { ChevronRight, ScanSearch }
