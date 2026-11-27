import { describe, it, expect } from 'vitest'
import { historyToHar, parseImport, importedToRaw } from './interchange'

describe('HAR', () => {
  const entry = {
    method: 'POST', url: 'https://app.test/api?x=1', host: 'app.test', path: '/api?x=1', protocol: 'HTTP/1.1',
    request_headers: { 'Content-Type': ['application/json'], Cookie: ['a=1'] },
    request_body: btoa('{"a":1}'),
    response_status: 200,
    response_headers: { 'Content-Type': ['image/png'] },
    response_body: new Uint8Array([0x89, 0x50, 0xff, 0x00]),
    duration_ms: 12, timestamp: '2024-05-01T10:00:00Z',
  }
  it('exports and re-imports a request', () => {
    const har = historyToHar([entry])
    const back = parseImport(JSON.stringify(har))
    expect(back.format).toBe('har')
    expect(back.requests[0].method).toBe('POST')
    expect(back.requests[0].url).toBe('https://app.test/api?x=1')
    expect(back.requests[0].body).toBe('{"a":1}')
  })
  it('stores binary bodies as base64', () => {
    const e = (historyToHar([entry]) as any).log.entries[0]
    expect(e.response.content.encoding).toBe('base64')
    expect(e.response.content.size).toBe(4)
    expect(e.request.postData.text).toBe('{"a":1}')
    expect(e.request.queryString).toEqual([{ name: 'x', value: '1' }])
  })
})

describe('Postman', () => {
  it('walks folders and builds bodies', () => {
    const doc = {
      info: { name: 'c', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
      item: [{ name: 'Auth', item: [{
        name: 'Login',
        request: {
          method: 'POST', url: { raw: 'https://app.test/login' },
          header: [{ key: 'X-A', value: '1' }, { key: 'X-Off', value: '2', disabled: true }],
          body: { mode: 'urlencoded', urlencoded: [{ key: 'user', value: 'a b' }] },
        },
      }] }],
    }
    const r = parseImport(JSON.stringify(doc))
    expect(r.format).toBe('postman')
    expect(r.requests[0].name).toBe('Auth / Login')
    expect(r.requests[0].body).toBe('user=a%20b')
    expect(r.requests[0].headers.map((h) => h.name)).toEqual(['X-A', 'Content-Type'])
  })
})

describe('OpenAPI', () => {
  const doc = {
    openapi: '3.0.0', info: { title: 't', version: '1' }, servers: [{ url: 'https://api.test/v1/' }],
    paths: { '/users/{id}': {
      parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
      get: { operationId: 'getUser', parameters: [{ name: 'expand', in: 'query', required: true, schema: { type: 'string', enum: ['all'] } }] },
      put: { requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/User' } } } } },
    } },
    components: { schemas: { User: { type: 'object', properties: { name: { type: 'string' }, age: { type: 'integer' }, tags: { type: 'array', items: { type: 'string' } } } } } },
  }
  it('creates one request per operation with example bodies', () => {
    const r = parseImport(JSON.stringify(doc))
    expect(r.format).toBe('openapi')
    expect(r.requests.map((x) => `${x.method} ${x.url}`)).toEqual([
      'GET https://api.test/v1/users/{id}?expand=all',
      'PUT https://api.test/v1/users/{id}',
    ])
    expect(JSON.parse(r.requests[1].body)).toEqual({ name: 'string', age: 0, tags: ['string'] })
  })
  it('keeps path placeholders readable in the raw request', () => {
    const raw = importedToRaw(parseImport(JSON.stringify(doc)).requests[0])
    expect(raw.startsWith('GET /v1/users/{id}?expand=all HTTP/1.1\r\nHost: api.test\r\n')).toBe(true)
  })
  it('reads Swagger 2 host and basePath', () => {
    const r = parseImport(JSON.stringify({ swagger: '2.0', host: 'old.test', basePath: '/api', paths: { '/ping': { get: {} } } }))
    expect(r.requests[0].url).toBe('https://old.test/api/ping')
  })
})

describe('parseImport errors', () => {
  it('explains YAML', () => {
    let msg = ''
    try { parseImport('openapi: 3.0.0\npaths: {}') } catch (e) { msg = (e as Error).message }
    expect(msg).toContain('YAML')
  })
  it('rejects unknown JSON', () => {
    let msg = ''
    try { parseImport('{"a":1}') } catch (e) { msg = (e as Error).message }
    expect(msg).toContain('Unrecognised')
  })
})
