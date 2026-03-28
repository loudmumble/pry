/**
 * Decode a response/request body from Wails Go bindings.
 * Handles: byte arrays (number[]), base64-encoded strings (Wails []byte encoding), and plain strings.
 *
 * Uses a smart heuristic: if base64 decoding produces a structurally different result
 * (different length or content), it was real base64. Otherwise it was a plain string
 * that happened to decode — return the original.
 */
export function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bodyBytes as number[]))
  }
  if (typeof bodyBytes === 'string') {
    try {
      const binaryStr = atob(bodyBytes)
      const bytes = new Uint8Array(binaryStr.length)
      for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i)
      const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
      if (decoded.length !== bodyBytes.length || decoded !== bodyBytes) {
        return decoded
      }
    } catch {
      // Not valid base64 — return as-is
    }
    return bodyBytes
  }
  return ''
}
