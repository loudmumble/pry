/**
 * Decode a response/request body from Wails Go bindings.
 * Handles: byte arrays (number[]), base64-encoded strings (Wails []byte encoding), and plain strings.
 *
 * Wails encodes Go []byte as standard base64 (RFC 4648): only [A-Za-z0-9+/=] characters,
 * no whitespace, length is a multiple of 4. We use strict validation to detect this encoding
 * so that already-decoded text is returned as-is (safe to call multiple times).
 */
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/

function isWailsBase64(s: string): boolean {
  return s.length > 0 && s.length % 4 === 0 && BASE64_RE.test(s)
}

function sanitize(text: string): string {
  // Replace non-printable control characters that cause "red highlighting" in Monaco
  // we keep \n (10), \r (13), \t (9)
  return text.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g, (char) => {
    const code = char.charCodeAt(0)
    return `\\x${code.toString(16).padStart(2, '0')}`
  })
}

export function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  let decoded = ''
  
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    decoded = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bodyBytes as number[]))
  } else if (typeof bodyBytes === 'string') {
    if (isWailsBase64(bodyBytes)) {
      try {
        const binaryStr = atob(bodyBytes)
        const bytes = new Uint8Array(binaryStr.length)
        for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i)
        decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
      } catch {
        decoded = bodyBytes
      }
    } else {
      decoded = bodyBytes
    }
  }

  return sanitize(decoded)
}
