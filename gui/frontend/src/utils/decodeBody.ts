/**
 * Decode a response/request body from Wails Go bindings.
 * Handles: byte arrays (number[]), base64-encoded strings (Wails []byte encoding), and plain strings.
 */
export function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bodyBytes as number[]))
  }
  if (typeof bodyBytes === 'string') {
    // Try base64 decode (Wails API encodes []byte as base64); fall back to plain string.
    try {
      const binaryStr = atob(bodyBytes)
      const bytes = new Uint8Array(binaryStr.length)
      for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i)
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    } catch {
      return bodyBytes
    }
  }
  return ''
}
