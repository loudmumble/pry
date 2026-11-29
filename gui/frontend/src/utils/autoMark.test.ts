import { describe, it, expect } from 'vitest'
import { autoMarkPositions, markJsonValues } from './autoMark'

describe('autoMarkPositions', () => {
  it('marks query values, cookie values and form fields, keeping line endings', () => {
    const raw = 'POST /p?a=1&b=&c=x HTTP/1.1\r\nHost: h\r\nCookie: s=abc; t=def\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=me&p=pw'
    expect(autoMarkPositions(raw)).toBe('POST /p?a=§1§&b=&c=§x§ HTTP/1.1\r\nHost: h\r\nCookie: s=§abc§; t=§def§\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=§me§&p=§pw§')
  })
  it('keeps LF-only requests LF-only', () => {
    const out = autoMarkPositions('GET /?q=1 HTTP/1.1\nHost: h\n\n')
    expect(out).toBe('GET /?q=§1§ HTTP/1.1\nHost: h\n\n')
  })
  it('does not touch the Host header or header values with =', () => {
    const out = autoMarkPositions('GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Basic dXNlcj1hOmI=\r\n\r\n')
    expect(out.includes('§')).toBe(false)
  })
})

describe('markJsonValues', () => {
  it('marks string, number, boolean and null values but not keys', () => {
    expect(markJsonValues('{"a":"x","n":12,"f":-1.5e3,"b":true,"z":null,"e":""}'))
      .toBe('{"a":"§x§","n":§12§,"f":§-1.5e3§,"b":§true§,"z":§null§,"e":""}')
  })
  it('handles escaped quotes, nesting, arrays and whitespace', () => {
    expect(markJsonValues('{ "q" : "say \\"hi\\"", "arr": [1, "two", {"k": false}] }'))
      .toBe('{ "q" : "§say \\"hi\\"§", "arr": [§1§, "§two§", {"k": §false§}] }')
  })
  it('gives up on an unterminated string', () => {
    expect(markJsonValues('{"a":"oops')).toBe(null)
  })
  it('json body is marked through autoMarkPositions', () => {
    const out = autoMarkPositions('POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{"id":5,"name":"bo"}')
    expect(out.endsWith('{"id":§5§,"name":"§bo§"}')).toBe(true)
  })
})
