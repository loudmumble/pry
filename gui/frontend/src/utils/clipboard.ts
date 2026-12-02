/**
 * Cross-platform clipboard helpers that prefer Wails' native OS clipboard
 * bridge (ClipboardGetText / ClipboardSetText) so Cut, Copy, and Paste work
 * reliably inside WebKitGTK/Wails where navigator.clipboard.readText() is
 * blocked on the wails:// origin. Falls back gracefully in browsers and tests.
 */

interface WailsRuntimeClipboard {
  ClipboardGetText?: () => Promise<string>
  ClipboardSetText?: (text: string) => Promise<boolean>
}

function getWailsRuntime(): WailsRuntimeClipboard | undefined {
  if (typeof window === 'undefined') return undefined
  return (window as unknown as { runtime?: WailsRuntimeClipboard }).runtime
}

export async function writeClipboard(text: string): Promise<boolean> {
  // 1. Prefer Wails native OS clipboard
  const rt = getWailsRuntime()
  if (typeof rt?.ClipboardSetText === 'function') {
    try {
      const ok = await rt.ClipboardSetText(text)
      if (ok !== false) return true
    } catch {
      // Fall through to browser APIs
    }
  }

  // 2. Standard Async Clipboard API
  if (typeof navigator !== 'undefined' && typeof navigator.clipboard?.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // Fall through to execCommand fallback
    }
  }

  // 3. Legacy execCommand('copy') fallback via temporary off-screen textarea
  if (typeof document !== 'undefined' && document.body) {
    const prevActive = document.activeElement as HTMLElement | null
    const ta = document.createElement('textarea')
    ta.value = text
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.left = '-9999px'
    ta.style.top = '-9999px'
    document.body.appendChild(ta)
    ta.select()
    let ok = false
    try {
      ok = document.execCommand('copy')
    } catch {
      ok = false
    }
    document.body.removeChild(ta)
    if (prevActive && typeof prevActive.focus === 'function') {
      try { prevActive.focus() } catch { /* ignore */ }
    }
    return ok
  }

  return false
}

export async function readClipboard(): Promise<string> {
  // 1. Prefer Wails native OS clipboard (works reliably in WebKitGTK)
  const rt = getWailsRuntime()
  if (typeof rt?.ClipboardGetText === 'function') {
    try {
      const text = await rt.ClipboardGetText()
      if (typeof text === 'string') return text
    } catch {
      // Fall through to browser API
    }
  }

  // 2. Standard Async Clipboard API
  if (typeof navigator !== 'undefined' && typeof navigator.clipboard?.readText === 'function') {
    try {
      return await navigator.clipboard.readText()
    } catch {
      return ''
    }
  }

  return ''
}
