import { describe, it, expect } from 'vitest'
import { parseAuthzHeaders, pickAuthzCandidates } from './authz'

describe('parseAuthzHeaders', () => {
  it('parses header lines and keeps colons in values', () => {
    expect(parseAuthzHeaders('Cookie: a=1; b=2\r\nAuthorization: Bearer x:y\n\n').headers).toEqual([
      { name: 'Cookie', value: 'a=1; b=2' },
      { name: 'Authorization', value: 'Bearer x:y' },
    ])
  })
  it('reports lines that are not headers', () => {
    const r = parseAuthzHeaders('session=abc\nCookie: a=1')
    expect(r.invalid).toEqual(['session=abc'])
    expect(r.headers).toHaveLength(1)
  })
})

describe('pickAuthzCandidates', () => {
  const e = (id: string, method: string, path: string, status = 200, host = 'app.test') =>
    ({ id, method, host, path, response_status: status })
  const history = [
    e('1', 'GET', '/api/users/1'),
    e('2', 'GET', '/static/app.js'),
    e('3', 'GET', '/api/users/1'),
    e('4', 'POST', '/api/orders', 201),
    e('5', 'GET', '/admin', 403),
    e('6', 'OPTIONS', '/api/orders'),
    e('7', 'GET', '/x', 200, 'cdn.other'),
  ]
  it('keeps successful, non-static requests once each, newest first', () => {
    const ids = pickAuthzCandidates(history, { host: 'app', skipStatic: true, limit: 50 }).map((x) => x.id)
    expect(ids).toEqual(['4', '3'])
  })
  it('can include static files and all hosts', () => {
    const ids = pickAuthzCandidates(history, { host: '', skipStatic: false, limit: 50 }).map((x) => x.id)
    expect(ids).toEqual(['7', '4', '3', '2'])
  })
  it('honours the limit', () => {
    expect(pickAuthzCandidates(history, { host: '', skipStatic: false, limit: 2 })).toHaveLength(2)
  })
})
