import {
  Scissors, Copy, Clipboard, AlignJustify,
  Terminal, FileCode, Globe, Bug,
  Send, ExternalLink, ScanSearch, ArrowLeftRight,
  Zap, Eye,
  Shield, ShieldOff,
  Palette, MessageSquare,
  Wrench, Search, FolderOpen, Clock, AlertTriangle,
  RefreshCw, BarChart3, Brain,
  Puzzle, Code2, ChevronRight, ClipboardList, FileText,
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
import { useTrackerStore } from '../store/trackerStore'
import { showPrompt } from '../store/promptStore'
import type { main } from '../../wailsjs/go/models'
import { DomInvaderScan } from '../../wailsjs/go/main/App'
import type { ContextMenuItem } from '../components/Common/ContextMenu'
import { conversions, firstSetCookieName, rawRequestForUrl, shq } from './requestText'
import {
  cutActiveSelection,
  copyActiveSelection,
  pasteIntoActiveTarget,
  selectAllInActiveTarget,
  getActiveSelection,
  replaceActiveSelection,
} from './editorBridge'

export { rawRequestForUrl }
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
      action: () => { void cutActiveSelection() },
    },
    {
      label: 'Copy',
      icon: <Copy size={12} />,
      action: () => { void copyActiveSelection() },
    },
    {
      label: 'Paste',
      icon: <Clipboard size={12} />,
      action: () => { void pasteIntoActiveTarget() },
    },
    {
      label: 'Select All',
      icon: <AlignJustify size={12} />,
      action: () => { selectAllInActiveTarget() },
    },
  ]
}

export function copyAsSubmenu(
  method: string,
  url: string,
  headers?: Record<string, string[]>,
  body?: string,
  rawRequest?: string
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
          let cmd = `sqlmap -u ${shq(url)}`
          if (method && method.toUpperCase() !== 'GET' && method.toUpperCase() !== 'POST') cmd += ` --method=${shq(method)}`
          if (body) cmd += ` --data=${shq(body)}`
          const cookie = headers?.Cookie?.[0] || headers?.cookie?.[0]
          if (cookie) cmd += ` --cookie=${shq(cookie)}`
          const auth = headers?.Authorization?.[0] || headers?.authorization?.[0]
          if (auth) cmd += ` -H ${shq('Authorization: ' + auth)}`
          cmd += ' --batch'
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
        label: 'Raw request',
        icon: <Copy size={12} />,
        action: () => {
          writeClipboard(rawRequest || rawRequestForUrl(url, method, headers, body))
          toast('Copied raw request', 'success')
        },
      },
    ],
  }
}

export function sendToSection(rawRequest: string, url: string, method: string, rawResponse?: string): ContextMenuItem[] {
  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool
  const scheme: 'http' | 'https' = url.startsWith('https://') ? 'https' : 'http'
  const items: ContextMenuItem[] = [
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
        useIntruderStore.getState().setActiveTab('positions')
        highlight('intruder')
        toast('Sent to Intruder — positions auto-marked', 'success')
      },
    },
    {
      label: 'Send to TurboIntruder',
      icon: <Zap size={12} />,
      action: () => {
        const turbo = useTurboIntruderStore.getState()
        turbo.setRawRequest(rawRequest)
        if (url) turbo.setTargetUrl(url)
        useIntruderStore.getState().setActiveTab('turbo')
        highlight('intruder')
        toast('Sent to TurboIntruder', 'success')
      },
    },
    {
      label: 'Test Race Condition (20x H2)',
      icon: <Zap size={12} />,
      action: async () => {
        const app = getApp()
        if (!app.RunQuickRaceTest) { toast('Race test backend not available', 'warn'); return }
        toast('Running 20x HTTP/2 single-packet race test…', 'info')
        try {
          const summary = await app.RunQuickRaceTest({
            raw_request: rawRequest,
            target_url: url,
            count: 20,
            engine: 'http2_single_packet',
          }) as { total_sent?: number; status_counts?: Record<string, number>; unique_lengths?: number; duration_ms?: number; possible_race?: boolean; possible_race_msg?: string }
          const statuses = Object.entries(summary?.status_counts ?? {})
            .map(([code, n]) => `${n}×${code}`)
            .join(', ')
          if (summary?.possible_race) {
            toast(`Possible race condition! ${summary.possible_race_msg || statuses} (${summary.duration_ms ?? 0}ms)`, 'warn')
          } else {
            toast(`Race test done (${summary?.total_sent ?? 20} sent in ${summary?.duration_ms ?? 0}ms): ${statuses || 'complete'}, ${summary?.unique_lengths ?? 0} unique length(s)`, 'success')
          }
        } catch (e) {
          toast(`Race test failed: ${e}`, 'error')
        }
      },
    },
    {
      label: 'Send to Comparer (request)',
      icon: <ArrowLeftRight size={12} />,
      action: () => {
        useComparerStore.getState().send(rawRequest)
        highlight('comparer')
        toast('Request sent to Comparer', 'success')
      },
    },
  ]
  if (rawResponse) {
    items.push({
      label: 'Send to Comparer (response)',
      icon: <ArrowLeftRight size={12} />,
      action: () => {
        useComparerStore.getState().send(rawResponse)
        highlight('comparer')
        toast('Response sent to Comparer', 'success')
      },
    })
  }
  items.push(
    {
      label: 'Send to Decoder',
      icon: <RefreshCw size={12} />,
      action: () => {
        const selection = getActiveSelection()
        useDecoderStore.getState().setText(selection || rawRequest)
        highlight('decoder')
        toast(selection ? 'Selection sent to Decoder' : 'Request sent to Decoder', 'success')
      },
    },
    {
      label: 'Send to Sequencer',
      icon: <BarChart3 size={12} />,
      action: () => {
        const cookie = firstSetCookieName(rawResponse)
        useSequencerStore.getState().setPendingCapture({ url, location: 'cookie', name: cookie || 'session' })
        highlight('sequencer')
        toast(cookie ? `Sent to Sequencer — capturing cookie ${cookie}` : 'Sent to Sequencer — set the token location', 'success')
      },
    },
    sendToAiItem(
      `${method} ${url}`,
      rawResponse ? `${rawRequest}\n\n--- response ---\n${rawResponse.slice(0, 20000)}` : rawRequest,
    ),
  )
  return items
}

export function scanSection(url: string, rawRequest?: string): ContextMenuItem[] {
  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool
  const scheme = url.startsWith('http://') ? 'http' : 'https'
  const items: ContextMenuItem[] = [
    {
      label: 'Active Scan',
      icon: <Zap size={12} />,
      action: () => {
        void useScannerStore.getState().scanURL(url)
        highlight('scanner')
        toast('Active scan started', 'success')
      },
    },
  ]
  if (rawRequest) {
    items.push({
      label: 'Active Scan (All Insertion Points)',
      icon: <ScanSearch size={12} />,
      action: () => {
        const app = getApp()
        if (!app.ScanRawRequest) { toast('Insertion-point scan unavailable', 'warn'); return }
        void app.ScanRawRequest(rawRequest, scheme)
        highlight('scanner')
        toast('Insertion-point scan started (JSON, form, query, cookies, headers)', 'success')
      },
    })
  }
  items.push({
    label: 'Passive Scan',
    icon: <Eye size={12} />,
    action: async () => {
      const app = getApp()
      if (!app.ScanWithProfile) { toast('Passive scan needs a rebuilt application (run ./install.sh)', 'warn'); return }
      toast('Passive scan running…', 'info')
      try {
        const findings = (await app.ScanWithProfile(url, 'passive') || []) as import('../../wailsjs/go/models').scanner.Finding[]
        const add = useScannerStore.getState().addFinding
        findings.forEach((f) => add(f))
        highlight('scanner')
        toast(findings.length ? `Passive scan: ${findings.length} finding(s)` : 'Passive scan: no issues found', findings.length ? 'warn' : 'success')
      } catch (e) {
        toast(`Passive scan failed: ${e}`, 'error')
      }
    },
  })
  return items
}

export function openInBrowserItem(url: string): ContextMenuItem {
  return {
    label: 'Open in Default Browser',
    icon: <ExternalLink size={12} />,
    disabled: !/^https?:\/\//i.test(url),
    action: () => {
      // The Wails runtime opens the system browser; window.open would open
      // another app window instead.
      const rt = (window as unknown as { runtime?: { BrowserOpenURL?: (u: string) => void } }).runtime
      if (rt?.BrowserOpenURL) rt.BrowserOpenURL(url)
      else window.open(url, '_blank', 'noopener')
    },
  }
}

// launchProxyBrowserItem opens the URL in a Chrome/Chromium window whose
// traffic goes through Pry's proxy (see BrowserTool / App.LaunchBrowser).
export function launchProxyBrowserItem(url: string): ContextMenuItem {
  return {
    label: 'Open in Proxy Browser',
    icon: <Globe size={12} />,
    action: () => {
      useNavigationStore.getState().setPendingBrowserUrl(url)
      useNavigationStore.getState().highlightTool('browser')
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
        label: 'Run Passive Check on URL',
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
    const text = getActiveSelection()
    if (!text) { toast('No text selected', 'warn'); return }
    let out: string
    try { out = fn(text) } catch (e) { toast(`${label} failed: ${e instanceof Error ? e.message : e}`, 'error'); return }
    writeClipboard(out)
    const replaced = replaceActiveSelection(out)
    toast(replaced ? `${label} applied & copied` : `${label} result copied`, 'success')
  }
  return {
    label: 'Convert Selection',
    icon: <RefreshCw size={12} />,
    action: () => {},
    children: [
      { label: 'URL-encode', action: () => doConvert(encodeURIComponent, 'URL-encode') },
      { label: 'URL-decode', action: () => doConvert(conversions.urlDecode, 'URL-decode') },
      { label: 'HTML-encode', action: () => doConvert(conversions.htmlEncode, 'HTML-encode') },
      { label: 'HTML-decode', action: () => doConvert(conversions.htmlDecode, 'HTML-decode') },
      { label: 'Base64-encode', action: () => doConvert(conversions.b64encode, 'Base64-encode') },
      { label: 'Base64-decode', action: () => doConvert(conversions.b64decode, 'Base64-decode') },
      { label: 'Hex-encode', action: () => doConvert(conversions.hexEncode, 'Hex-encode') },
      { label: 'Hex-decode', action: () => doConvert(conversions.hexDecode, 'Hex-decode') },
      {
        label: 'Hash (SHA-256)',
        action: () => {
          const text = getActiveSelection()
          if (!text) { toast('No text selected', 'warn'); return }
          void crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)).then(hash => {
            const hex = Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('')
            writeClipboard(hex)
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
          // History entries that mention this URL's path (links, redirects, scripts).
          let needle = url
          try { const u = new URL(url); needle = u.pathname && u.pathname !== '/' ? u.pathname : u.host } catch { /* keep url */ }
          const store = useProxyStore.getState()
          store.setFilter({ query: '', body: needle })
          void store.searchHistory()
          highlight('proxy')
          toast(`History filtered to responses that mention ${needle}`, 'info')
        },
      },
      {
        label: 'Analyze Target',
        icon: <ScanSearch size={12} />,
        action: () => {
          const app = getApp()
          if (!app.RunEngagementAnalysis) { toast('Analyze Target needs a rebuilt application (run ./install.sh)', 'warn'); return }
          void app.RunEngagementAnalysis()
          highlight('scanner')
          toast('Analyzing proxy history: comments, scripts, emails, hidden and password fields, external links, server errors — results appear in Scanner as Info findings', 'info')
        },
      },
      {
        label: 'Search History For',
        icon: <Search size={12} />,
        action: () => {},
        children: ([
          ['comments', 'HTML Comments'],
          ['scripts', 'Inline Scripts'],
          ['emails', 'Email Addresses'],
          ['hidden_fields', 'Hidden Form Fields'],
          ['password_fields', 'Password Fields'],
          ['external_links', 'External Links'],
          ['server_errors', 'Server Errors'],
        ] as const).map(([kind, label]) => ({
          label,
          action: () => {
            const app = getApp()
            if (!app.RunEngagementByType) { toast('Needs a rebuilt application (run ./install.sh)', 'warn'); return }
            void app.RunEngagementByType(kind)
            highlight('scanner')
            toast(`Searching proxy history for ${label.toLowerCase()} — results appear in Scanner`, 'info')
          },
        })),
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
        label: 'Schedule Active Scan…',
        icon: <Clock size={12} />,
        action: async () => {
          const answer = await showPrompt(
            'Schedule Active Scan',
            `Run an active scan of ${url} in how many minutes?`,
            '30',
            { placeholder: '1–1440', confirmLabel: 'Schedule' },
          )
          if (answer === null) return
          const minutes = Number(answer)
          if (!Number.isFinite(minutes) || minutes <= 0 || minutes > 24 * 60) { toast('Enter a number of minutes between 1 and 1440', 'warn'); return }
          const at = new Date(Date.now() + minutes * 60_000)
          setTimeout(() => {
            void useScannerStore.getState().scanURL(url)
            useToastStore.getState().addToast(`Scheduled active scan of ${url} started`, 'info')
          }, minutes * 60_000)
          toast(`Active scan of ${url} scheduled for ${at.toLocaleTimeString()} (Pry must stay open)`, 'success')
        },
      },
      {
        label: 'Generate CSRF PoC',
        icon: <AlertTriangle size={12} />,
        action: () => {
          // Browsers can only submit forms as GET or POST.
          const m = (method || 'POST').toUpperCase() === 'GET' ? 'GET' : 'POST'
          const esc = (v: string) => v.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
          const formFields: string[] = []
          let enctype = ''
          const trimmed = (body || '').trim()
          if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
            // JSON body: send it as text/plain with the body split across a
            // field name and value (the classic JSON CSRF technique).
            const eq = trimmed.indexOf('=')
            enctype = ' enctype="text/plain"'
            const name = eq > 0 ? trimmed.slice(0, eq) : trimmed.slice(0, -1) + ',"x":"'
            const value = eq > 0 ? trimmed.slice(eq + 1) : '"}'
            formFields.push(`  <input type="hidden" name="${esc(name)}" value="${esc(value)}" />`)
          } else if (trimmed) {
            new URLSearchParams(trimmed).forEach((val, key) => {
              formFields.push(`  <input type="hidden" name="${esc(key)}" value="${esc(val)}" />`)
            })
          }
          const pocParts = [
            '<!-- CSRF PoC generated by pry -->',
            '<html><body>',
            `<form action="${esc(url)}" method="${m}"${enctype}>`,
            ...formFields,
            '  <input type="submit" value="Submit Request" />',
            '</form>',
            '<script>document.forms[0].submit();<\/script>',
            '</body></html>',
          ]
          writeClipboard(pocParts.join('\n'))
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
          writeClipboard(payloads.join('\n'))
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
    disabled: !entryId,
    children: ['Red', 'Orange', 'Yellow', 'Green', 'Blue', 'Purple', 'None'].map(color => ({
      label: color,
      action: () => {
        if (!entryId) return
        useProxyStore.getState().setAnnotation(entryId, color === 'None' ? '' : color.toLowerCase())
        toast(color === 'None' ? 'Highlight removed' : `Highlighted ${color.toLowerCase()}`, 'info')
      },
    })),
  }
}

export function commentItem(entryId?: string): ContextMenuItem {
  const toast = useToastStore.getState().addToast
  return {
    label: 'Add Comment…',
    icon: <MessageSquare size={12} />,
    disabled: !entryId,
    action: async () => {
      if (!entryId) return
      const current = useProxyStore.getState().annotations[entryId]?.comment ?? ''
      const comment = await showPrompt(
        'Request Comment',
        'Comment for this request (leave empty to remove):',
        current,
        { placeholder: 'Add a note…', confirmLabel: 'Save' },
      )
      if (comment === null) return
      useProxyStore.getState().setAnnotation(entryId, undefined, comment.trim())
      toast(comment.trim() ? 'Comment saved' : 'Comment removed', 'info')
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

/** Adds a scanner finding to the Issue Tracker. */
export function addToTrackerItem(finding: import('../../wailsjs/go/models').scanner.Finding): ContextMenuItem {
  return {
    label: 'Add to Issue Tracker',
    icon: <ClipboardList size={12} />,
    action: () => {
      void useTrackerStore.getState().addIssue(finding)
        .then(() => useToastStore.getState().addToast('Added to Issue Tracker', 'success'))
        .catch((e: unknown) => useToastStore.getState().addToast(`Could not add to tracker: ${e}`, 'error'))
    },
  }
}

export interface RequestMenuOptions {
  /** The full raw request. */
  rawRequest: string
  url: string
  method: string
  headers?: Record<string, string[]>
  body?: string
  /** The full raw response, when the item has one. */
  rawResponse?: string
  /** Proxy history ID: enables Highlight and Add Comment. */
  entryId?: string
  /** Opened inside a text editor: adds the clipboard and Convert Selection items. */
  inEditor?: boolean
  /** Changes the method of an editable request. */
  onChangeMethod?: (method: string) => void
  /** Tool-specific items, shown after the shared ones and before Scope. */
  extra?: ContextMenuItem[]
}

/**
 * The request context menu every tool shows, so the same actions appear in
 * the same order wherever a request can be right-clicked: Proxy history,
 * Intercept, Repeater, Intruder, Target, Logger, Scanner, Crawler and Tracker.
 */
export function requestMenu(o: RequestMenuOptions): ContextMenuItem[] {
  const toast = useToastStore.getState().addToast
  const items: ContextMenuItem[] = []
  if (o.inEditor) items.push(...clipboardSection(), sep())
  items.push(
    {
      label: 'Copy URL',
      icon: <Globe size={12} />,
      action: () => { writeClipboard(o.url); toast('URL copied', 'success') },
      disabled: !o.url,
    },
    copyAsSubmenu(o.method, o.url, o.headers, o.body, o.rawRequest),
  )
  if (o.rawResponse) {
    items.push({
      label: 'Copy Response',
      icon: <FileText size={12} />,
      action: () => { writeClipboard(o.rawResponse || ''); toast('Response copied', 'success') },
    })
  }
  items.push(
    sep(),
    ...sendToSection(o.rawRequest, o.url, o.method, o.rawResponse),
    sep(),
    ...scanSection(o.url, o.rawRequest),
    extensionsSubmenu(o.url, o.rawRequest),
    sep(),
    openInBrowserItem(o.url),
    launchProxyBrowserItem(o.url),
    openInDomEditorItem(o.url),
    domInvaderItem(o.url),
    sep(),
  )
  if (o.inEditor) items.push(convertSelectionSubmenu())
  items.push(engagementToolsSubmenu(o.url, o.method, o.headers, o.body))
  if (o.onChangeMethod) {
    const change = o.onChangeMethod
    items.push({
      label: 'Change Request Method',
      icon: <ArrowLeftRight size={12} />,
      action: () => {},
      children: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'].map((m) => ({
        label: m,
        disabled: m === o.method.toUpperCase(),
        action: () => { change(m); toast(`Method changed to ${m}`, 'success') },
      })),
    })
  }
  if (o.extra && o.extra.length > 0) items.push(sep(), ...o.extra)
  items.push(sep(), ...scopeSection(o.url))
  if (o.entryId) items.push(highlightSubmenu(o.entryId), commentItem(o.entryId))
  return items
}

// Re-export for components that use these from this module
export { ChevronRight, ScanSearch }
