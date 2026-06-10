import { describe, it, expect } from 'vitest'
import {
  parseRawRequest,
  parseRawResponse,
  getHeaderLines,
  updateUrlInRaw,
  changeMethodInRaw,
  extractUrlFromRaw,
} from './copyAs'

describe('parseRawRequest', () => {
  it('parses method, path, host and builds the URL with scheme', () => {
    const raw = 'GET /api?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n'
    const p = parseRawRequest(raw, undefined, 'https')
    expect(p.method).toBe('GET')
    expect(p.url).toBe('https://example.com/api?x=1')
  })

  it('preserves the query string in the request URL (truncation regression)', () => {
    const raw = 'GET /login?user=admin&next=/a HTTP/1.1\r\nHost: h\r\n\r\n'
    expect(parseRawRequest(raw, undefined, 'http').url).toBe('http://h/login?user=admin&next=/a')
  })

  it('preserves duplicate header values', () => {
    const raw = 'GET / HTTP/1.1\r\nHost: h\r\nX-F: a\r\nX-F: b\r\n\r\n'
    expect(parseRawRequest(raw).headers?.['X-F']).toEqual(['a', 'b'])
  })

  it('does not treat a blank line inside the body as the header boundary', () => {
    const raw = 'POST / HTTP/1.1\r\nHost: h\r\n\r\nline1\r\n\r\nline2'
    const p = parseRawRequest(raw)
    expect(p.body).toBe('line1\r\n\r\nline2')
  })

  it('honors an explicit fallbackUrl', () => {
    const raw = 'GET /x HTTP/1.1\r\nHost: h\r\n\r\n'
    expect(parseRawRequest(raw, 'https://override.test/y').url).toBe('https://override.test/y')
  })
})

describe('parseRawResponse', () => {
  it('splits status line, headers and body', () => {
    const raw = 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello'
    const r = parseRawResponse(raw)
    expect(r.statusLine).toBe('HTTP/1.1 200 OK')
    expect(r.headers['Content-Type']).toEqual(['text/plain'])
    expect(r.body).toBe('hello')
  })
})

describe('getHeaderLines', () => {
  it('returns only the header section, normalizing CRLF to LF', () => {
    const raw = 'GET / HTTP/1.1\r\nHost: h\r\n\r\nbody'
    expect(getHeaderLines(raw)).toBe('GET / HTTP/1.1\nHost: h')
  })
})

describe('changeMethodInRaw', () => {
  it('rewrites only the request-line method', () => {
    const raw = 'GET /x HTTP/1.1\r\nHost: h\r\n\r\n'
    expect(changeMethodInRaw(raw, 'POST')).toBe('POST /x HTTP/1.1\r\nHost: h\r\n\r\n')
  })
})

describe('extractUrlFromRaw', () => {
  it('keeps the query string and infers https from :443', () => {
    const raw = 'GET /s?a=b HTTP/1.1\r\nHost: x.com:443\r\n\r\n'
    expect(extractUrlFromRaw(raw)).toBe('https://x.com:443/s?a=b')
  })
})

describe('updateUrlInRaw', () => {
  it('rewrites request-line path (with query) and Host header', () => {
    const raw = 'GET /old HTTP/1.1\r\nHost: old.com\r\nA: b\r\n\r\n'
    const out = updateUrlInRaw(raw, 'https://new.com/new?q=1')
    expect(out).toContain('GET /new?q=1 HTTP/1.1')
    expect(out).toContain('Host: new.com')
    expect(out).not.toContain('old.com')
  })

  it('does not inject a spurious blank-line terminator when there is no body section', () => {
    const raw = 'GET /old HTTP/1.1\nHost: old.com'
    const out = updateUrlInRaw(raw, 'http://new.com/new')
    expect(out).toBe('GET /new HTTP/1.1\nHost: new.com')
  })

  it('preserves LF line endings instead of forcing CRLF', () => {
    const raw = 'GET /old HTTP/1.1\nHost: old.com\n\nbody'
    const out = updateUrlInRaw(raw, 'http://new.com/p')
    expect(out).toBe('GET /p HTTP/1.1\nHost: new.com\n\nbody')
  })

  it('preserves the body across a CRLF request', () => {
    const raw = 'POST /old HTTP/1.1\r\nHost: old.com\r\n\r\n{"a":1}'
    const out = updateUrlInRaw(raw, 'https://new.com/api')
    expect(out).toBe('POST /api HTTP/1.1\r\nHost: new.com\r\n\r\n{"a":1}')
  })
})
