import { describe, it, expect } from 'vitest'
import {
  decodeBody,
  formatJSON,
  prettifyHttpMessage,
  showNonPrintable,
  toHex,
} from './decodeBody'

describe('decodeBody', () => {
  it('decodes a byte array to text', () => {
    expect(decodeBody([104, 105])).toBe('hi')
  })

  it('decodes Wails base64 strings (length >= 16)', () => {
    // btoa('1234567890') === 'MTIzNDU2Nzg5MA==' (16 chars — meets minimum threshold)
    expect(decodeBody('MTIzNDU2Nzg5MA==')).toBe('1234567890')
  })

  it('does not decode short base64-looking strings (< 16 chars — false positive guard)', () => {
    // btoa('hello') === 'aGVsbG8=' (8 chars) — below threshold, must not decode
    expect(decodeBody('aGVsbG8=')).toBe('aGVsbG8=')
  })

  it('returns empty for nullish/empty input', () => {
    expect(decodeBody(null)).toBe('')
    expect(decodeBody([])).toBe('')
  })

  it('escapes non-printable control bytes rather than emitting them raw', () => {
    expect(decodeBody([0x41, 0x00, 0x42])).toBe('A\\x00B')
  })
})

describe('formatJSON', () => {
  it('pretty-prints valid JSON and leaves invalid JSON untouched', () => {
    expect(formatJSON('{"a":1}')).toBe('{\n  "a": 1\n}')
    expect(formatJSON('not json')).toBe('not json')
  })
})

describe('prettifyHttpMessage', () => {
  it('keeps headers and pretty-prints a JSON body', () => {
    const raw = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"a":1}'
    const out = prettifyHttpMessage(raw)
    expect(out.value).toContain('HTTP/1.1 200 OK')
    expect(out.value).toContain('Content-Type: application/json')
    expect(out.value).toContain('"a": 1')
  })

  it('does not split on a blank line inside the body', () => {
    // The double newline separating headers from body is the FIRST one; a later
    // blank line inside the body must not be mistaken for the boundary.
    const raw = 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npara1\r\n\r\npara2'
    const out = prettifyHttpMessage(raw)
    expect(out.value).toContain('para1')
    expect(out.value).toContain('para2')
  })

  it('renders non-printables when requested instead of prettifying', () => {
    const raw = 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nA\x00B'
    const out = prettifyHttpMessage(raw, { showNonPrintable: true })
    expect(out.value).toContain('\\x00')
  })

  it('returns empty for empty input', () => {
    expect(prettifyHttpMessage('').value).toBe('')
  })
})

describe('showNonPrintable', () => {
  it('escapes NUL and keeps a visible newline marker', () => {
    expect(showNonPrintable('A\x00')).toBe('A\\x00')
    expect(showNonPrintable('a\nb')).toBe('a\\n\nb')
  })
})

describe('toHex', () => {
  it('produces an offset + hex + ascii dump', () => {
    const dump = toHex('AB')
    expect(dump).toContain('00000000')
    expect(dump).toContain('41 42')
    expect(dump).toContain('|AB|')
  })
})
