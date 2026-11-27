import { describe, it, expect } from 'vitest'
import {
  parseMessage, buildMessage, setHeaders, getQueryPairs, setQueryPairs,
  getCookiePairs, setCookiePairs, getFormPairs, setFormPairs,
  syncContentLength, parseSetCookie, fromPrettyText, parseRequestLine,
} from './httpMessage'

const REQ = 'POST /login?next=%2Fhome&debug HTTP/1.1\r\nHost: example.com\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\nuser=alice&pass=p%40'

describe('parseMessage / buildMessage', () => {
  it('round-trips a request unchanged', () => {
    expect(buildMessage(parseMessage(REQ))).toBe(REQ)
  })

  it('keeps header order, casing and duplicates', () => {
    const raw = 'GET / HTTP/1.1\r\nx-b: 1\r\nX-A: 2\r\nx-b: 3\r\n\r\n'
    const msg = parseMessage(raw)
    expect(msg.headers.map((h) => h.name)).toEqual(['x-b', 'X-A', 'x-b'])
    expect(buildMessage(msg)).toBe(raw)
  })

  it('keeps LF-only messages LF-only', () => {
    const raw = 'GET / HTTP/1.1\nHost: a\n\nbody'
    expect(parseMessage(raw).eol).toBe('\n')
    expect(buildMessage(parseMessage(raw))).toBe(raw)
  })

  it('splits at the first blank line only', () => {
    expect(parseMessage('HTTP/1.1 200 OK\r\nA: b\r\n\r\none\r\n\r\ntwo').body).toBe('one\r\n\r\ntwo')
  })

  it('keeps a colon-less head line verbatim', () => {
    const raw = 'GET / HTTP/1.1\r\nHost: a\r\nnot a header\r\n\r\n'
    expect(buildMessage(parseMessage(raw))).toBe(raw)
  })

  it('reports a message with no blank line as having no body', () => {
    const msg = parseMessage('GET / HTTP/1.1\r\nHost: a')
    expect(msg.hasBody).toBe(false)
    expect(msg.headers).toEqual([{ name: 'Host', value: 'a' }])
  })
})

describe('request line', () => {
  it('parses method, target and version', () => {
    expect(parseRequestLine('GET /a?b=1 HTTP/1.1')).toEqual({ method: 'GET', target: '/a?b=1', version: 'HTTP/1.1' })
  })
  it('keeps a target containing spaces', () => {
    expect(parseRequestLine('GET /a b HTTP/1.1').target).toBe('/a b')
  })
})

describe('structured edits change only their own part', () => {
  it('reads query pairs as they are on the wire', () => {
    expect(getQueryPairs(REQ)).toEqual([{ name: 'next', value: '%2Fhome' }, { name: 'debug', value: '' }])
  })

  it('rewrites only the request line when the query changes', () => {
    const out = setQueryPairs(REQ, [{ name: 'next', value: '/admin' }])
    expect(out.startsWith('POST /login?next=/admin HTTP/1.1\r\n')).toBe(true)
    expect(out.slice(out.indexOf('\r\n'))).toBe(REQ.slice(REQ.indexOf('\r\n')))
  })

  it('removes the question mark with the last parameter', () => {
    expect(setQueryPairs(REQ, []).startsWith('POST /login HTTP/1.1')).toBe(true)
  })

  it('edits cookies in place', () => {
    expect(getCookiePairs(REQ)).toEqual([{ name: 'sid', value: 'abc' }, { name: 'theme', value: 'dark' }])
    const out = setCookiePairs(REQ, [{ name: 'sid', value: 'xyz' }])
    expect(out).toContain('\r\nCookie: sid=xyz\r\n')
    expect(parseMessage(out).headers.map((h) => h.name)).toEqual(['Host', 'Cookie', 'Content-Type', 'Content-Length'])
  })

  it('drops the Cookie header with the last cookie', () => {
    expect(setCookiePairs(REQ, [])).not.toContain('Cookie')
  })

  it('edits a form body', () => {
    expect(getFormPairs(REQ)).toEqual([{ name: 'user', value: 'alice' }, { name: 'pass', value: 'p%40' }])
    expect(parseMessage(setFormPairs(REQ, [{ name: 'user', value: 'bob' }])).body).toBe('user=bob')
  })

  it('does not treat a JSON body as form pairs', () => {
    expect(getFormPairs('POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{"a":"b=c"}')).toEqual([])
  })

  it('replaces the header block', () => {
    const out = setHeaders(REQ, [{ name: 'Host', value: 'evil.test' }])
    expect(out).toBe('POST /login?next=%2Fhome&debug HTTP/1.1\r\nHost: evil.test\r\n\r\nuser=alice&pass=p%40')
  })
})

describe('syncContentLength', () => {
  it('corrects a stale length', () => {
    expect(syncContentLength(REQ)).toContain('Content-Length: 20\r\n')
  })
  it('counts bytes, not characters', () => {
    expect(syncContentLength('POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\né')).toContain('Content-Length: 2')
  })
  it('counts body line endings as CRLF when asked', () => {
    expect(syncContentLength('POST / HTTP/1.1\nContent-Length: 0\n\na\nb', { crlfBody: true })).toContain('Content-Length: 4')
  })
  it('adds the header to a request that has a body but no length', () => {
    expect(syncContentLength('POST / HTTP/1.1\r\nHost: a\r\n\r\nabc')).toBe('POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc')
  })
  it('leaves bodiless and chunked requests alone', () => {
    const get = 'GET / HTTP/1.1\r\nHost: a\r\n\r\n'
    const chunked = 'POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n'
    expect(syncContentLength(get)).toBe(get)
    expect(syncContentLength(chunked)).toBe(chunked)
  })
})

describe('parseSetCookie', () => {
  it('reads attributes and flags missing protections', () => {
    const c = parseSetCookie('sid=abc; Path=/; Domain=example.com; Secure; SameSite=Lax')
    expect(c.name).toBe('sid')
    expect(c.value).toBe('abc')
    expect(c.domain).toBe('example.com')
    expect(c.secure).toBe(true)
    expect(c.httpOnly).toBe(false)
    expect(c.issues).toEqual(['no HttpOnly'])
  })
  it('flags SameSite=None without Secure', () => {
    expect(parseSetCookie('a=b; HttpOnly; SameSite=None').issues).toEqual(['no Secure', 'SameSite=None without Secure'])
  })
  it('keeps = signs inside the value', () => {
    expect(parseSetCookie('t=a=b==; HttpOnly').value).toBe('a=b==')
  })
})

describe('fromPrettyText', () => {
  it('restores CRLF in the head and leaves the body as typed', () => {
    expect(fromPrettyText('POST / HTTP/1.1\nHost: a\n\n{\n  "a": 1\n}', '\r\n'))
      .toBe('POST / HTTP/1.1\r\nHost: a\r\n\r\n{\n  "a": 1\n}')
  })
  it('handles a head with no body', () => {
    expect(fromPrettyText('GET / HTTP/1.1\nHost: a', '\r\n')).toBe('GET / HTTP/1.1\r\nHost: a')
  })
})
