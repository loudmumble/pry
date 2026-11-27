import { describe, it, expect } from 'vitest'
import { findJwts, decodeJwt, buildJwt, buildUnsignedJwt, signJwtHmac, describeExpiry, parseGraphqlBody, buildGraphqlBody } from './jwt'

// {"alg":"HS256","typ":"JWT"} . {"sub":"1234567890","name":"John Doe","iat":1516239022} signed with "your-256-bit-secret"
const TOKEN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'

describe('JWT', () => {
  it('finds tokens in a request and ignores look-alikes', () => {
    const raw = `GET / HTTP/1.1\r\nAuthorization: Bearer ${TOKEN}\r\nX-Not: eyJub3Q.a.b\r\n\r\n`
    const found = findJwts(raw)
    expect(found).toHaveLength(1)
    expect(found[0].token).toBe(TOKEN)
    expect(raw.slice(found[0].start, found[0].start + TOKEN.length)).toBe(TOKEN)
  })

  it('decodes header and payload', () => {
    const d = decodeJwt(TOKEN)!
    expect(d.alg).toBe('HS256')
    expect(JSON.parse(d.payload).name).toBe('John Doe')
  })

  it('re-signs to the same token with the right secret', async () => {
    const d = decodeJwt(TOKEN)!
    expect(await signJwtHmac(d.header, d.payload, 'your-256-bit-secret', 'HS256')).toBe(TOKEN)
  })

  it('keeps the old signature when only claims are edited', () => {
    const d = decodeJwt(TOKEN)!
    const edited = buildJwt(d.header, d.payload.replace('John Doe', 'admin'), d.signature)
    expect(edited.endsWith('.' + d.signature)).toBe(true)
    expect(JSON.parse(decodeJwt(edited)!.payload).name).toBe('admin')
  })

  it('builds an unsigned alg:none token', () => {
    const d = decodeJwt(TOKEN)!
    const none = buildUnsignedJwt(d.header, d.payload)
    expect(none.endsWith('.')).toBe(true)
    expect(decodeJwt(none)!.alg).toBe('none')
  })

  it('rejects invalid JSON instead of producing a broken token', () => {
    let threw = false
    try { buildJwt('{"alg":"HS256"}', '{not json', 'x') } catch { threw = true }
    expect(threw).toBe(true)
  })

  it('describes expiry', () => {
    expect(describeExpiry('{"exp": 1000}', 2_000_000)).toContain('expired')
    expect(describeExpiry('{"exp": 5000}', 2_000_000)).toContain('expires')
    expect(describeExpiry('{"sub": 1}')).toBe('')
  })
})

describe('GraphQL', () => {
  const body = '{"operationName":"Me","query":"query Me($id: ID!) { user(id: $id) { name } }","variables":{"id":"1"},"extensions":{"x":1}}'
  it('recognises a GraphQL body', () => {
    const g = parseGraphqlBody(body)!
    expect(g.operationName).toBe('Me')
    expect(JSON.parse(g.variables)).toEqual({ id: '1' })
  })
  it('does not treat other JSON as GraphQL', () => {
    expect(parseGraphqlBody('{"query":"shoes","page":2}')).toBeNull()
    expect(parseGraphqlBody('{"a":1}')).toBeNull()
    expect(parseGraphqlBody('query=1')).toBeNull()
  })
  it('writes edits back and keeps other fields', () => {
    const out = JSON.parse(buildGraphqlBody(body, 'query Me { __typename }', '{"id":"2"}'))
    expect(out.query).toBe('query Me { __typename }')
    expect(out.variables).toEqual({ id: '2' })
    expect(out.extensions).toEqual({ x: 1 })
    expect(out.operationName).toBe('Me')
  })
})
