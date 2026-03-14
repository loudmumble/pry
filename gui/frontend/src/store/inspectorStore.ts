import { create } from 'zustand'

export interface DecodeResult {
  label: string
  decoded: string
  type: 'jwt-header' | 'jwt-payload' | 'base64' | 'url' | 'html' | 'hex' | 'hash-label' | 'raw'
}

interface InspectorState {
  selectedText: string
  decodedResults: DecodeResult[]
  sourceEditor: string
  panelOpen: boolean

  setSelectedText: (text: string, source: string) => void
  clearSelection: () => void
  togglePanel: () => void
  setPanelOpen: (open: boolean) => void
}

function isValidUtf8(bytes: Uint8Array): boolean {
  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    // Check it's not just garbage
    return decoded.length > 0 && !/[\x00-\x08\x0E-\x1F]/.test(decoded)
  } catch {
    return false
  }
}

function tryBase64Decode(input: string): string | null {
  // Must be at least 4 chars and look like base64
  if (input.length < 4) return null
  if (!/^[A-Za-z0-9+/=_-]+$/.test(input)) return null
  try {
    // Handle URL-safe base64
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/')
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
    const decoded = atob(padded)
    const bytes = new Uint8Array(decoded.length)
    for (let i = 0; i < decoded.length; i++) {
      bytes[i] = decoded.charCodeAt(i)
    }
    if (isValidUtf8(bytes)) {
      return new TextDecoder().decode(bytes)
    }
    return null
  } catch {
    return null
  }
}

function detectAndDecode(text: string): DecodeResult[] {
  const results: DecodeResult[] = []
  const trimmed = text.trim()

  if (!trimmed || trimmed.length === 0) return results

  // JWT detection: 3 dot-separated base64 sections starting with eyJ
  if (trimmed.startsWith('eyJ') && trimmed.split('.').length === 3) {
    const parts = trimmed.split('.')
    const headerDecoded = tryBase64Decode(parts[0])
    const payloadDecoded = tryBase64Decode(parts[1])
    if (headerDecoded) {
      try {
        const parsed = JSON.parse(headerDecoded)
        results.push({
          label: 'JWT Header',
          decoded: JSON.stringify(parsed, null, 2),
          type: 'jwt-header',
        })
      } catch {
        results.push({ label: 'JWT Header', decoded: headerDecoded, type: 'jwt-header' })
      }
    }
    if (payloadDecoded) {
      try {
        const parsed = JSON.parse(payloadDecoded)
        results.push({
          label: 'JWT Payload',
          decoded: JSON.stringify(parsed, null, 2),
          type: 'jwt-payload',
        })
      } catch {
        results.push({ label: 'JWT Payload', decoded: payloadDecoded, type: 'jwt-payload' })
      }
    }
    if (results.length > 0) return results
  }

  // URL encoding detection: %XX patterns
  if (/%[0-9A-Fa-f]{2}/.test(trimmed)) {
    try {
      const decoded = decodeURIComponent(trimmed)
      if (decoded !== trimmed) {
        results.push({ label: 'URL Decoded', decoded, type: 'url' })
      }
    } catch {
      // partial encoding, try best-effort
    }
  }

  // HTML entities detection
  if (/&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);/.test(trimmed)) {
    const el = document.createElement('textarea')
    el.innerHTML = trimmed
    const decoded = el.value
    if (decoded !== trimmed) {
      results.push({ label: 'HTML Decoded', decoded, type: 'html' })
    }
  }

  // Hex detection: 0x prefix or continuous hex string of even length
  if (/^(?:0x)?[0-9a-fA-F]+$/.test(trimmed) && trimmed.length >= 4) {
    const hex = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed
    if (hex.length % 2 === 0 && hex.length >= 4) {
      try {
        const bytes = new Uint8Array(hex.length / 2)
        for (let i = 0; i < hex.length; i += 2) {
          bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16)
        }
        if (isValidUtf8(bytes)) {
          const decoded = new TextDecoder().decode(bytes)
          results.push({ label: 'Hex Decoded', decoded, type: 'hex' })
        }
      } catch {
        // not valid hex
      }
    }
  }

  // Hash detection: recognize common hash lengths (hex chars only)
  if (/^[0-9a-fA-F]+$/.test(trimmed)) {
    const hashMap: Record<number, string> = {
      32: 'MD5',
      40: 'SHA-1',
      64: 'SHA-256',
      128: 'SHA-512',
    }
    const label = hashMap[trimmed.length]
    if (label) {
      results.push({
        label: `Possible ${label} Hash`,
        decoded: `${label} (${trimmed.length} hex chars)`,
        type: 'hash-label',
      })
    }
  }

  // Base64 detection (try last, after more specific checks)
  if (results.length === 0) {
    const decoded = tryBase64Decode(trimmed)
    if (decoded && decoded !== trimmed && decoded.length >= 2) {
      results.push({ label: 'Base64 Decoded', decoded, type: 'base64' })
    }
  }

  return results
}

export const useInspectorStore = create<InspectorState>((set) => ({
  selectedText: '',
  decodedResults: [],
  sourceEditor: '',
  panelOpen: false,

  setSelectedText: (text, source) => {
    const results = detectAndDecode(text)
    const updates: Partial<InspectorState> = {
      selectedText: text,
      decodedResults: results,
      sourceEditor: source,
    }
    if (results.length > 0) {
      updates.panelOpen = true
    }
    set(updates)
  },

  clearSelection: () =>
    set({ selectedText: '', decodedResults: [], sourceEditor: '' }),

  togglePanel: () =>
    set((state) => ({ panelOpen: !state.panelOpen })),

  setPanelOpen: (open) => set({ panelOpen: open }),
}))
