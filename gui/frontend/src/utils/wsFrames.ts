/** WebSocket frame helpers shared by the history, intercept and repeater views. */
import { bodyToBytes } from './decodeBody'
import { bytesToText } from './hexEdit'

export const WS_OPCODES: Record<number, string> = {
  0: 'Continuation', 1: 'Text', 2: 'Binary', 8: 'Close', 9: 'Ping', 10: 'Pong',
}

export interface WSFrame {
  id: string
  /** 'client' = sent to the server, 'server' = received from it. */
  direction: 'client' | 'server'
  opcode: number
  opcodeName: string
  payload: Uint8Array
  /** The payload as text, or null when it is not valid UTF-8. */
  text: string | null
  timestamp: string
  url: string
  dropped: boolean
}

let localId = 0

/**
 * Converts a frame as the backend sends it (lower-case JSON keys, payload as
 * base64) into the shape the views use. Proxy history says "client→server";
 * repeater sessions say "sent" / "received".
 */
export function normalizeFrame(raw: unknown): WSFrame {
  const r = (raw ?? {}) as Record<string, unknown>
  const opcode = typeof r.opcode === 'number' ? r.opcode : 0
  const payload = bodyToBytes(r.payload, 'base64')
  const dir = String(r.direction ?? '')
  const fromClient = dir === 'sent' || dir.startsWith('client')
  return {
    id: typeof r.id === 'string' && r.id ? r.id : `local-${++localId}`,
    direction: fromClient ? 'client' : 'server',
    opcode,
    opcodeName: WS_OPCODES[opcode] ?? `0x${opcode.toString(16)}`,
    payload,
    text: bytesToText(payload),
    timestamp: typeof r.timestamp === 'string' ? r.timestamp : '',
    url: typeof r.url === 'string' ? r.url : '',
    dropped: r.dropped === true,
  }
}

/** One-line preview for tables. */
export function framePreview(frame: WSFrame, max = 120): string {
  if (frame.opcode === 8) {
    if (frame.payload.length < 2) return ''
    const code = (frame.payload[0] << 8) | frame.payload[1]
    const reason = bytesToText(frame.payload.subarray(2)) ?? ''
    return reason ? `${code} ${reason}` : String(code)
  }
  if (frame.text === null) return `<binary, ${frame.payload.length} bytes>`
  return frame.text.length > max ? `${frame.text.slice(0, max)}…` : frame.text
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(bin)
}

/** Parses "de ad be ef", "deadbeef" or "0xde 0xad" into bytes; null when it is not hex. */
export function hexToBytes(input: string): Uint8Array | null {
  const clean = input.replace(/0x/gi, '').replace(/[\s,:]/g, '')
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) return null
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  return out
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(' ')
}

export type PayloadMode = 'text' | 'hex'

/**
 * Turns what the user typed into the arguments the backend takes: the payload
 * string and whether it is base64.
 */
export function encodePayload(input: string, mode: PayloadMode): { payload: string; isBase64: boolean } | { error: string } {
  if (mode === 'text') return { payload: input, isBase64: false }
  const bytes = hexToBytes(input)
  if (!bytes) return { error: 'The payload is not valid hex (expected pairs of 0-9 a-f)' }
  return { payload: bytesToBase64(bytes), isBase64: true }
}

/** "Name: value" lines for the upgrade request. Returns the first bad line as an error. */
export function parseHeaderLines(text: string): { headers: Record<string, string> } | { error: string } {
  const headers: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const colon = trimmed.indexOf(':')
    if (colon <= 0) return { error: `"${trimmed}" is not a "Name: value" header` }
    headers[trimmed.slice(0, colon).trim()] = trimmed.slice(colon + 1).trim()
  }
  return { headers }
}

/** http(s) URLs are accepted and shown as ws(s). */
export function toWsUrl(url: string): string {
  const u = url.trim()
  if (/^https:\/\//i.test(u)) return `wss://${u.slice(8)}`
  if (/^http:\/\//i.test(u)) return `ws://${u.slice(7)}`
  return u
}

export function formatFrameTime(ts: string): string {
  if (!ts) return '—'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return ts
  const p = (n: number, w = 2) => String(n).padStart(w, '0')
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`
}
