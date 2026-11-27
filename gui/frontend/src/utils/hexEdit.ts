/**
 * Byte-level edits for the Hex tab. Requests travel through the app as text,
 * so an edit is only applied when the resulting bytes are valid UTF-8 — NUL,
 * control characters and CR/LF are all fine; a lone 0xFF is not.
 */

/** Decodes bytes as strict UTF-8, or returns null when they are not valid. */
export function bytesToText(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)
  } catch {
    return null
  }
}

export function textToBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

export function setByte(bytes: Uint8Array, index: number, value: number): Uint8Array {
  if (index < 0 || index >= bytes.length) return bytes
  const next = bytes.slice()
  next[index] = value & 0xff
  return next
}

/** Writes one hex digit into the high or low half of a byte. */
export function setNibble(bytes: Uint8Array, index: number, high: boolean, digit: number): Uint8Array {
  if (index < 0 || index >= bytes.length) return bytes
  const current = bytes[index]
  return setByte(bytes, index, high ? ((digit & 0xf) << 4) | (current & 0x0f) : (current & 0xf0) | (digit & 0xf))
}

/** Inserts a byte so that it ends up at `index` (clamped to the ends). */
export function insertByte(bytes: Uint8Array, index: number, value = 0): Uint8Array {
  const at = Math.max(0, Math.min(index, bytes.length))
  const next = new Uint8Array(bytes.length + 1)
  next.set(bytes.subarray(0, at), 0)
  next[at] = value & 0xff
  next.set(bytes.subarray(at), at + 1)
  return next
}

export function deleteByte(bytes: Uint8Array, index: number): Uint8Array {
  if (index < 0 || index >= bytes.length) return bytes
  const next = new Uint8Array(bytes.length - 1)
  next.set(bytes.subarray(0, index), 0)
  next.set(bytes.subarray(index + 1), index)
  return next
}

export function hexDigit(key: string): number {
  return key.length === 1 ? '0123456789abcdef'.indexOf(key.toLowerCase()) : -1
}

export function printable(b: number): string {
  return b >= 32 && b < 127 ? String.fromCharCode(b) : '.'
}
