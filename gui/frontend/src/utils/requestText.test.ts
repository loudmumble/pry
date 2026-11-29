import { describe, it, expect } from 'vitest'
import { rawRequestForUrl, firstSetCookieName, conversions, shq } from './requestText'
import { placeIncoming } from './comparerQueue'

describe('rawRequestForUrl', () => {
  it('keeps the query string and adds Host', () => {
    const raw = rawRequestForUrl('https://a.test/p/q?x=1&y=2')
    expect(raw.startsWith('GET /p/q?x=1&y=2 HTTP/1.1\r\nHost: a.test\r\n')).toBe(true)
    expect(raw.endsWith('\r\n\r\n')).toBe(true)
  })
  it('adds Content-Length for a body', () => {
    const raw = rawRequestForUrl('http://a.test/', 'post', { 'Content-Type': ['application/json'] }, '{"é":1}')
    expect(raw).toContain('POST / HTTP/1.1')
    expect(raw).toContain('Content-Length: 8') // é is two bytes
    expect(raw.endsWith('{"é":1}')).toBe(true)
  })
})

describe('firstSetCookieName', () => {
  it('finds the first cookie set by a response', () => {
    expect(firstSetCookieName('HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Path=/\r\nset-cookie: b=2\r\n\r\n')).toBe('sid')
    expect(firstSetCookieName('HTTP/1.1 200 OK\r\n\r\n')).toBe('')
  })
})

describe('conversions', () => {
  it('round-trips unicode through base64', () => {
    const s = 'héllo — ✓'
    expect(conversions.b64decode(conversions.b64encode(s))).toBe(s)
    expect(conversions.b64decode('aGk_')).toBe('hi?')
  })
  it('hex encodes and rejects bad input', () => {
    expect(conversions.hexEncode('AB')).toBe('4142')
    expect(conversions.hexDecode('41 42 0x43')).toBe('ABC')
    let threw = false
    try { conversions.hexDecode('zz') } catch { threw = true }
    expect(threw).toBe(true)
  })
  it('url decodes plus as space', () => {
    expect(conversions.urlDecode('a+b%20c')).toBe('a b c')
  })
  it('quotes for the shell', () => {
    expect(shq("it's")).toBe("'it'\\''s'")
  })
})

describe('placeIncoming', () => {
  it('fills A, then B, then shifts', () => {
    expect(placeIncoming('', '', ['1'])).toEqual({ a: '1', b: '' })
    expect(placeIncoming('1', '', ['2'])).toEqual({ a: '1', b: '2' })
    expect(placeIncoming('1', '2', ['3'])).toEqual({ a: '2', b: '3' })
    expect(placeIncoming('', '', ['1', '2', '3'])).toEqual({ a: '2', b: '3' })
  })
})
