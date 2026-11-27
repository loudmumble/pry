import { describe, it, expect } from 'vitest'
import { parseSse, decodeProtobuf, decodeGrpc, isGrpc, isSse, isProtobuf } from './streams'

describe('parseSse', () => {
  it('parses events, multi-line data, ids and comments', () => {
    const body = ': keep-alive\n\nevent: update\nid: 7\ndata: {"a":1}\ndata: more\n\ndata:no-space\r\n\r\nretry: 3000\n\n'
    expect(parseSse(body)).toEqual([
      { id: '7', event: 'update', data: '{"a":1}\nmore', retry: null },
      { id: '7', event: 'message', data: 'no-space', retry: null },
      { id: '7', event: 'message', data: '', retry: 3000 },
    ])
  })
  it('keeps an event that was cut off before its blank line', () => {
    expect(parseSse('data: partial')).toEqual([{ id: '', event: 'message', data: 'partial', retry: null }])
  })
  it('returns nothing for an empty or comment-only stream', () => {
    expect(parseSse('')).toEqual([])
    expect(parseSse(': ping\n\n: ping\n\n')).toEqual([])
  })
})

describe('decodeProtobuf', () => {
  it('decodes the protobuf documentation examples', () => {
    // field 1 varint 150
    expect(decodeProtobuf(new Uint8Array([0x08, 0x96, 0x01]))!.map((f) => [f.number, f.kind, f.value])).toEqual([[1, 'varint', '150']])
    // field 2 string "testing"
    const s = decodeProtobuf(new Uint8Array([0x12, 0x07, 0x74, 0x65, 0x73, 0x74, 0x69, 0x6e, 0x67]))!
    expect([s[0].number, s[0].kind, s[0].value]).toEqual([2, 'string', 'testing'])
    // field 3 embedded message { field 1 varint 150 }
    const m = decodeProtobuf(new Uint8Array([0x1a, 0x03, 0x08, 0x96, 0x01]))!
    expect(m[0].kind).toBe('message')
    expect(m[0].children[0].value).toBe('150')
  })
  it('shows signed readings and fixed-width fields', () => {
    const neg = decodeProtobuf(new Uint8Array([0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]))!
    expect(neg[0].note).toContain('int64 -1')
    expect(decodeProtobuf(new Uint8Array([0x08, 0x03]))![0].note).toContain('sint -2')
    const f32 = decodeProtobuf(new Uint8Array([0x15, 0x00, 0x00, 0x80, 0x3f]))!
    expect([f32[0].kind, f32[0].note]).toEqual(['fixed32', 'float 1'])
    const f64 = decodeProtobuf(new Uint8Array([0x09, 0, 0, 0, 0, 0, 0, 0xf0, 0x3f]))!
    expect(f64[0].note).toBe('double 1')
  })
  it('falls back to hex for bytes that are neither text nor a message', () => {
    const b = decodeProtobuf(new Uint8Array([0x0a, 0x02, 0xff, 0xfe]))!
    expect([b[0].kind, b[0].value]).toEqual(['bytes', 'ff fe'])
  })
  it('rejects malformed input', () => {
    expect(decodeProtobuf(new Uint8Array([0x08]))).toBe(null) // varint missing
    expect(decodeProtobuf(new Uint8Array([0x0a, 0x05, 0x01]))).toBe(null) // length past the end
    expect(decodeProtobuf(new Uint8Array([0x00, 0x01]))).toBe(null) // field number 0
    expect(decodeProtobuf(new Uint8Array([0x0b]))).toBe(null) // group
    expect(decodeProtobuf(new Uint8Array(0))).toEqual([])
  })
})

describe('decodeGrpc', () => {
  const frame = (flag: number, payload: number[]) => [flag, 0, 0, 0, payload.length, ...payload]
  it('splits length-prefixed messages and decodes them', () => {
    const body = new Uint8Array([...frame(0, [0x08, 0x96, 0x01]), ...frame(0, [0x12, 0x02, 0x68, 0x69])])
    const out = decodeGrpc(body)!
    expect(out.messages.length).toBe(2)
    expect(out.trailing).toBe(0)
    expect(out.messages[0].fields![0].value).toBe('150')
    expect(out.messages[1].fields![0].value).toBe('hi')
  })
  it('leaves compressed messages undecoded and reports cut-off data', () => {
    const body = new Uint8Array([...frame(1, [0x1f, 0x8b]), 0, 0, 0, 0, 9, 1, 2])
    const out = decodeGrpc(body)!
    expect(out.messages[0].compressed).toBe(true)
    expect(out.messages[0].fields).toBe(null)
    expect(out.trailing).toBe(7)
  })
  it('rejects bodies that are not gRPC framed', () => {
    expect(decodeGrpc(new TextEncoder().encode('{"json":true}'))).toBe(null)
    expect(decodeGrpc(new Uint8Array([0, 0, 0]))).toBe(null)
  })
})

describe('content types', () => {
  it('recognises the stream formats', () => {
    expect(isSse('text/event-stream; charset=utf-8')).toBe(true)
    expect(isGrpc('application/grpc+proto')).toBe(true)
    expect(isGrpc('application/grpc-web+proto')).toBe(true)
    expect(isProtobuf('application/x-protobuf')).toBe(true)
    expect(isGrpc('application/json')).toBe(false)
  })
})
