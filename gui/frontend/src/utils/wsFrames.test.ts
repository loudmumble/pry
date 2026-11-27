import { describe, it, expect } from 'vitest'
import {
  normalizeFrame, framePreview, hexToBytes, bytesToHex, bytesToBase64, encodePayload, parseHeaderLines, toWsUrl,
} from './wsFrames'

describe('normalizeFrame', () => {
  it('reads a proxy history frame as the backend sends it', () => {
    const f = normalizeFrame({
      id: 'wsf-1', direction: 'client→server', opcode: 1, opcode_str: 'text',
      payload: btoa('{"op":"ping"}'), timestamp: '2026-01-02T03:04:05.006Z', url: 'wss://a.test/ws', dropped: false,
    })
    expect(f.direction).toBe('client')
    expect(f.opcodeName).toBe('Text')
    expect(f.text).toBe('{"op":"ping"}')
    expect(f.payload.length).toBe(13)
    expect(f.url).toBe('wss://a.test/ws')
  })
  it('reads repeater frames and short payloads', () => {
    expect(normalizeFrame({ direction: 'received', opcode: 1, payload: btoa('hi') }).direction).toBe('server')
    expect(normalizeFrame({ direction: 'sent', opcode: 1, payload: btoa('hi') }).text).toBe('hi')
    expect(normalizeFrame({ direction: 'server→client', opcode: 2, payload: btoa('\xff\xfe') }).text).toBe(null)
  })
  it('survives missing fields', () => {
    const f = normalizeFrame(null)
    expect(f.payload.length).toBe(0)
    expect(f.text).toBe('')
    expect(f.opcodeName).toBe('Continuation')
    expect(f.id.startsWith('local-')).toBe(true)
  })
})

describe('framePreview', () => {
  it('shows close codes, binary sizes and truncated text', () => {
    expect(framePreview(normalizeFrame({ opcode: 8, payload: btoa('\x03\xe9bye') }))).toBe('1001 bye')
    expect(framePreview(normalizeFrame({ opcode: 2, payload: btoa('\xff\xfe\xfd') }))).toBe('<binary, 3 bytes>')
    expect(framePreview(normalizeFrame({ opcode: 1, payload: btoa('abcdef') }), 3)).toBe('abc…')
  })
})

describe('payload encoding', () => {
  it('parses hex in the usual spellings', () => {
    expect(Array.from(hexToBytes('de ad BE ef')!)).toEqual([0xde, 0xad, 0xbe, 0xef])
    expect(Array.from(hexToBytes('0xde,0xad')!)).toEqual([0xde, 0xad])
    expect(hexToBytes('abc')).toBe(null)
    expect(hexToBytes('zz')).toBe(null)
    expect(bytesToHex(new Uint8Array([0, 255]))).toBe('00 ff')
  })
  it('passes text through and base64-encodes hex', () => {
    expect(encodePayload('héllo', 'text')).toEqual({ payload: 'héllo', isBase64: false })
    expect(encodePayload('ff 00', 'hex')).toEqual({ payload: bytesToBase64(new Uint8Array([255, 0])), isBase64: true })
    expect('error' in encodePayload('nope', 'hex')).toBe(true)
  })
})

describe('upgrade request inputs', () => {
  it('parses header lines', () => {
    expect(parseHeaderLines('Origin: https://a.test\n\n Cookie: a=b; c=d ')).toEqual({ headers: { Origin: 'https://a.test', Cookie: 'a=b; c=d' } })
    expect('error' in parseHeaderLines('no colon here')).toBe(true)
  })
  it('accepts http URLs', () => {
    expect(toWsUrl(' https://a.test/ws ')).toBe('wss://a.test/ws')
    expect(toWsUrl('http://a.test/ws')).toBe('ws://a.test/ws')
    expect(toWsUrl('wss://a.test/ws')).toBe('wss://a.test/ws')
  })
})
