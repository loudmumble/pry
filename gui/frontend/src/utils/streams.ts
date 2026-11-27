/** Decoders for streaming formats: server-sent events and gRPC / protobuf. */
import { bytesToText } from './hexEdit'

// ── Server-sent events ──

export interface SseEvent {
  id: string
  event: string
  data: string
  retry: number | null
}

/** Parses a text/event-stream body the way a browser's EventSource would. */
export function parseSse(body: string): SseEvent[] {
  const events: SseEvent[] = []
  let id = ''
  let event = ''
  let retry: number | null = null
  let data: string[] = []
  let touched = false
  const flush = () => {
    if (data.length > 0 || event || touched) events.push({ id, event: event || 'message', data: data.join('\n'), retry })
    event = ''
    retry = null
    data = []
    touched = false
  }
  for (const line of body.replace(/^﻿/, '').split(/\r\n|\r|\n/)) {
    if (line === '') {
      flush()
      continue
    }
    if (line.startsWith(':')) continue // comment / keep-alive
    const colon = line.indexOf(':')
    const field = colon === -1 ? line : line.slice(0, colon)
    let value = colon === -1 ? '' : line.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    if (field === 'data') data.push(value)
    else if (field === 'event') event = value
    else if (field === 'id') { if (!value.includes('\0')) { id = value; touched = true } }
    else if (field === 'retry') { if (/^\d+$/.test(value)) { retry = Number(value); touched = true } }
  }
  flush() // a stream cut off mid-event still shows what arrived
  return events.filter((e) => e.data !== '' || e.event !== 'message' || e.retry !== null)
}

export function isSse(contentType: string): boolean {
  return contentType.toLowerCase().includes('text/event-stream')
}

// ── Protobuf ──

export interface ProtoField {
  number: number
  wireType: number
  /** varint | fixed64 | bytes | string | message | fixed32 */
  kind: 'varint' | 'fixed64' | 'string' | 'bytes' | 'message' | 'fixed32'
  /** Display value for scalar kinds. */
  value: string
  /** Extra readings of the same bits (signed, floating point). */
  note: string
  children: ProtoField[]
}

const MAX_DEPTH = 8

// BigInt() calls rather than 0n-style literals: the build target (es2020 with
// Safari 13 in the list) refuses the literal syntax.
const B0 = BigInt(0)
const B1 = BigInt(1)
const B3 = BigInt(3)
const B7 = BigInt(7)

function readVarint(buf: Uint8Array, pos: number): { value: bigint; next: number } | null {
  let result = B0
  let shift = B0
  for (let i = pos; i < buf.length && i < pos + 10; i++) {
    const b = buf[i]
    result |= BigInt(b & 0x7f) << shift
    if ((b & 0x80) === 0) return { value: result, next: i + 1 }
    shift += B7
  }
  return null
}

function toHex(bytes: Uint8Array, max = 64): string {
  const shown = Array.from(bytes.subarray(0, max), (b) => b.toString(16).padStart(2, '0')).join(' ')
  return bytes.length > max ? `${shown} … (${bytes.length} bytes)` : shown
}

function looksLikeText(s: string): boolean {
  if (s === '') return true
  let odd = 0
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c < 9 || (c > 13 && c < 32) || c === 0xfffd) odd++
  }
  return odd === 0
}

/**
 * Decodes protobuf wire format without a schema. Returns null when the bytes
 * are not a well-formed message. Length-delimited fields are shown as a nested
 * message when they parse as one, as text when they are printable, and as hex
 * otherwise — without the schema that is a guess, and the view says so.
 */
export function decodeProtobuf(buf: Uint8Array, depth = 0): ProtoField[] | null {
  const fields: ProtoField[] = []
  let pos = 0
  while (pos < buf.length) {
    const tag = readVarint(buf, pos)
    if (!tag) return null
    pos = tag.next
    const number = Number(tag.value >> B3)
    const wireType = Number(tag.value & B7)
    if (number === 0 || number > 536870911) return null
    const base = { number, wireType, note: '', children: [] as ProtoField[] }
    if (wireType === 0) {
      const v = readVarint(buf, pos)
      if (!v) return null
      pos = v.next
      const zigzag = (v.value >> B1) ^ -(v.value & B1)
      const signed = BigInt.asIntN(64, v.value)
      const notes: string[] = []
      if (signed !== v.value) notes.push(`int64 ${signed}`)
      if (zigzag !== v.value) notes.push(`sint ${zigzag}`)
      fields.push({ ...base, kind: 'varint', value: v.value.toString(), note: notes.join(', ') })
    } else if (wireType === 1) {
      if (pos + 8 > buf.length) return null
      const view = new DataView(buf.buffer, buf.byteOffset + pos, 8)
      fields.push({ ...base, kind: 'fixed64', value: view.getBigUint64(0, true).toString(), note: `double ${view.getFloat64(0, true)}` })
      pos += 8
    } else if (wireType === 5) {
      if (pos + 4 > buf.length) return null
      const view = new DataView(buf.buffer, buf.byteOffset + pos, 4)
      fields.push({ ...base, kind: 'fixed32', value: String(view.getUint32(0, true)), note: `float ${view.getFloat32(0, true)}` })
      pos += 4
    } else if (wireType === 2) {
      const len = readVarint(buf, pos)
      if (!len) return null
      pos = len.next
      const n = Number(len.value)
      if (n > buf.length - pos) return null
      const chunk = buf.subarray(pos, pos + n)
      pos += n
      const text = bytesToText(chunk)
      const nested = n > 0 && depth < MAX_DEPTH ? decodeProtobuf(chunk, depth + 1) : null
      // A nested message nearly always starts with a small tag byte (a
      // control character); text nearly never does.
      const nestedLikely = !!nested && nested.length > 0 && chunk[0] < 0x20
      if (text !== null && looksLikeText(text) && !nestedLikely) {
        fields.push({ ...base, kind: 'string', value: text })
      } else if (nested && nested.length > 0) {
        fields.push({ ...base, kind: 'message', value: '', children: nested })
      } else {
        fields.push({ ...base, kind: 'bytes', value: toHex(chunk) })
      }
    } else {
      return null // groups (3, 4) are long deprecated; 6 and 7 do not exist
    }
  }
  return fields
}

// ── gRPC ──

export interface GrpcMessage {
  compressed: boolean
  length: number
  /** Decoded fields, or null when compressed or not valid protobuf. */
  fields: ProtoField[] | null
  raw: Uint8Array
}

export interface GrpcDecoded {
  messages: GrpcMessage[]
  /** Bytes after the last complete frame (a cut-off stream). */
  trailing: number
}

/** Splits a gRPC body into its length-prefixed messages. Null when it is not framed that way. */
export function decodeGrpc(body: Uint8Array): GrpcDecoded | null {
  const messages: GrpcMessage[] = []
  let pos = 0
  while (pos + 5 <= body.length) {
    const flag = body[pos]
    if (flag > 1) return messages.length > 0 ? { messages, trailing: body.length - pos } : null
    const length = new DataView(body.buffer, body.byteOffset + pos + 1, 4).getUint32(0, false)
    if (length > body.length - pos - 5) break
    const raw = body.subarray(pos + 5, pos + 5 + length)
    messages.push({ compressed: flag === 1, length, raw, fields: flag === 1 ? null : decodeProtobuf(raw) })
    pos += 5 + length
  }
  if (messages.length === 0) return null
  return { messages, trailing: body.length - pos }
}

export function isGrpc(contentType: string): boolean {
  return contentType.toLowerCase().includes('application/grpc')
}

export function isProtobuf(contentType: string): boolean {
  const ct = contentType.toLowerCase()
  return ct.includes('application/x-protobuf') || ct.includes('application/protobuf') || ct.includes('application/vnd.google.protobuf')
}

/** grpc-web-text bodies are base64 of the framed bytes. */
export function isGrpcWebText(contentType: string): boolean {
  return contentType.toLowerCase().includes('grpc-web-text')
}
