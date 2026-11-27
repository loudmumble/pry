import { describe, it, expect } from 'vitest'
import {
  decodeBody,
  formatJSON,
  prettify,
  prettifyHttpMessage,
  showNonPrintable,
  toHex,
  hexDump,
  bodyToBytes,
  buildRawHttpResponse,
} from './decodeBody'

describe('decodeBody', () => {
  it('decodes a byte array to text', () => {
    expect(decodeBody([104, 105])).toBe('hi')
  })

  it('auto mode decodes base64-looking strings of 16+ characters', () => {
    // btoa('1234567890') === 'MTIzNDU2Nzg5MA=='
    expect(decodeBody('MTIzNDU2Nzg5MA==')).toBe('1234567890')
  })

  it('auto mode leaves short strings alone', () => {
    expect(decodeBody('aGVsbG8=')).toBe('aGVsbG8=')
  })

  it("'base64' decodes a Go []byte field whatever its length", () => {
    // A 7-byte JSON body used to be shown as its base64 form.
    expect(decodeBody(btoa('{"a":1}'), { encoding: 'base64' })).toBe('{"a":1}')
    expect(decodeBody('aGk=', { encoding: 'base64' })).toBe('hi')
  })

  it("'text' never decodes, even when the text looks like base64", () => {
    expect(decodeBody('MTIzNDU2Nzg5MA==', { encoding: 'text' })).toBe('MTIzNDU2Nzg5MA==')
  })

  it('decodes a Uint8Array', () => {
    expect(decodeBody(new Uint8Array([104, 105]))).toBe('hi')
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

describe('prettify (Pretty view must differ from Raw for structured bodies)', () => {
  it('pretty-prints JSON even when the content-type header is absent (sniff)', () => {
    const compact = '{"a":1,"b":[2,3]}'
    const out = prettify(compact, '')
    expect(out).not.toBe(compact)
    expect(out).toContain('\n')
    expect(JSON.parse(out)).toEqual({ a: 1, b: [2, 3] })
  })

  it('formats x-www-form-urlencoded bodies as decoded key = value lines', () => {
    const out = prettify('user=alice&pass=p%40ss+word', 'application/x-www-form-urlencoded')
    expect(out).toBe('user = alice\npass = p@ss word')
  })

  it('leaves a plain-text body untouched (no false reformat)', () => {
    expect(prettify('just some text', 'text/plain')).toBe('just some text')
  })
})

describe('buildRawHttpResponse', () => {
  const body = '{"status":false,"message":"Invalid Credentials"}'

  it('includes the status line and headers, not just the body (Repeater head-truncation regression guard)', () => {
    const raw = buildRawHttpResponse(
      { status: 401, status_text: '401 Unauthorized', protocol: 'HTTP/1.1', headers: { 'Content-Type': ['application/json'] } },
      body,
    )
    expect(raw).toBe('HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n' + body)
    // The body alone must never be the entire rendered message.
    expect(raw.startsWith('HTTP/')).toBe(true)
    expect(raw).toContain(body)
  })

  it('does not double-print the status code (status_text already carries it)', () => {
    const raw = buildRawHttpResponse({ status: 200, status_text: '200 OK', protocol: 'HTTP/2.0', headers: {} }, 'ok')
    expect(raw).toBe('HTTP/2.0 200 OK\r\n\r\nok')
  })

  it('falls back to numeric status and HTTP/1.1 when meta is absent', () => {
    const raw = buildRawHttpResponse({ status: 204, headers: {} }, '')
    expect(raw).toBe('HTTP/1.1 204\r\n\r\n')
  })

  it('emits one line per repeated header value (e.g. Set-Cookie)', () => {
    const raw = buildRawHttpResponse(
      { status: 200, status_text: '200 OK', protocol: 'HTTP/1.1', headers: { 'Set-Cookie': ['a=1', 'b=2'] } },
      '',
    )
    expect(raw).toContain('Set-Cookie: a=1\r\nSet-Cookie: b=2')
  })
})

describe('showNonPrintable', () => {
  it('escapes NUL and keeps a visible newline marker', () => {
    expect(showNonPrintable('A\x00')).toBe('A\\x00')
    expect(showNonPrintable('a\nb')).toBe('a\\n\nb')
  })
})

describe('bodyToBytes', () => {
  it('returns the real bytes of a base64 field', () => {
    expect(Array.from(bodyToBytes('/wCA', 'base64'))).toEqual([0xff, 0x00, 0x80])
  })
  it('is idempotent on bytes it already produced', () => {
    const bytes = bodyToBytes('aGk=', 'base64')
    expect(bodyToBytes(bytes, 'base64')).toBe(bytes)
  })
  it('accepts a number array', () => {
    expect(Array.from(bodyToBytes([1, 2, 3]))).toEqual([1, 2, 3])
  })
})

describe('hexDump', () => {
  it('shows bytes that are not valid text', () => {
    const dump = hexDump(new Uint8Array([0xff, 0x00, 0x41]))
    expect(dump).toContain('ff 00 41')
    expect(dump).toContain('|..A|')
  })
  it('shows a multi-byte character as its UTF-8 bytes', () => {
    expect(toHex('é')).toContain('c3 a9')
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
