import { describe, it, expect } from 'vitest'
import { compileHTTPQL, HttpqlEntry } from './httpql'

function entry(over: Partial<HttpqlEntry> = {}): HttpqlEntry {
  return {
    method: 'GET',
    host: 'api.example.com',
    path: '/admin/users.php',
    url: 'https://api.example.com/admin/users.php?id=1',
    response_status: 200,
    request_body: [],
    response_body: Array.from('hello PWNED world').map((c) => c.charCodeAt(0)),
    request_headers: { 'X-Token': ['abc'] },
    response_headers: { 'Content-Type': ['text/html; charset=utf-8'] },
    ...over,
  }
}

describe('compileHTTPQL', () => {
  it('empty query matches everything', () => {
    expect(compileHTTPQL('')(entry())).toBe(true)
  })

  it('string eq / cont / ext', () => {
    expect(compileHTTPQL('req.method.eq:"GET"')(entry())).toBe(true)
    expect(compileHTTPQL('req.method.eq:"POST"')(entry())).toBe(false)
    expect(compileHTTPQL('req.host.cont:"example"')(entry())).toBe(true)
    expect(compileHTTPQL('req.ext.eq:"php"')(entry())).toBe(true)
  })

  it('numeric comparisons on status/len', () => {
    expect(compileHTTPQL('resp.status.gte:200')(entry())).toBe(true)
    expect(compileHTTPQL('resp.status.gt:200')(entry())).toBe(false)
    expect(compileHTTPQL('resp.status.lt:300')(entry({ response_status: 404 }))).toBe(false)
    expect(compileHTTPQL('resp.len.gt:5')(entry())).toBe(true)
  })

  it('searches raw response body', () => {
    expect(compileHTTPQL('resp.raw.cont:"PWNED"')(entry())).toBe(true)
    expect(compileHTTPQL('resp.raw.cont:"absent"')(entry())).toBe(false)
  })

  it('like wildcards and regex', () => {
    expect(compileHTTPQL('req.path.like:"%admin%"')(entry())).toBe(true)
    expect(compileHTTPQL('req.path.regex:"users\\.php$"')(entry())).toBe(true)
  })

  it('AND / OR / NOT / grouping', () => {
    expect(compileHTTPQL('req.method.eq:"GET" AND resp.status.eq:200')(entry())).toBe(true)
    expect(compileHTTPQL('req.method.eq:"POST" OR resp.status.eq:200')(entry())).toBe(true)
    expect(compileHTTPQL('NOT resp.status.eq:200')(entry())).toBe(false)
    expect(compileHTTPQL('(req.method.eq:"POST" OR req.method.eq:"GET") AND resp.status.lt:400')(entry())).toBe(true)
    // adjacency implies AND
    expect(compileHTTPQL('req.host.cont:"example" resp.status.eq:200')(entry())).toBe(true)
  })

  it('throws readable errors on bad input', () => {
    expect(() => compileHTTPQL('req.method.eq')).toThrow()
    expect(() => compileHTTPQL('resp.status.gt:"notnum"')).toThrow(/not a number/)
    expect(() => compileHTTPQL('bogus.field.eq:"x"')).toThrow(/Unknown field/)
    expect(() => compileHTTPQL('(req.method.eq:"GET"')).toThrow(/\)/)
    expect(() => compileHTTPQL('resp.status.cont:"200"')).toThrow(/not valid for numeric/)
  })
})
