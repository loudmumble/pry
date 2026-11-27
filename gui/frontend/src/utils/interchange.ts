/**
 * Import and export of requests in the formats other tools speak: HAR 1.2
 * (browsers, other proxies), Postman collections v2, and OpenAPI 3 / Swagger 2
 * documents in JSON.
 */
import { bodyToBytes } from './decodeBody'

export interface ImportedRequest {
  name: string
  method: string
  url: string
  headers: { name: string; value: string }[]
  body: string
}

export interface ImportResult {
  format: 'har' | 'postman' | 'openapi'
  requests: ImportedRequest[]
}

type Json = Record<string, unknown>
const isObj = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string => (typeof v === 'string' ? v : '')
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

// ─── HAR ─────────────────────────────────────────────────────────────────────

interface HistoryEntryLike {
  method: string
  url: string
  host: string
  path: string
  protocol?: string
  request_headers?: Record<string, string[]> | null
  request_body?: unknown
  response_status: number
  response_headers?: Record<string, string[]> | null
  response_body?: unknown
  duration_ms?: number
  timestamp?: unknown
}

function harHeaders(h?: Record<string, string[]> | null) {
  return Object.entries(h || {}).flatMap(([name, values]) => (values || []).map((value) => ({ name, value })))
}

function firstHeader(h: Record<string, string[]> | null | undefined, name: string): string {
  const key = Object.keys(h || {}).find((k) => k.toLowerCase() === name)
  return key ? (h as Record<string, string[]>)[key]?.[0] ?? '' : ''
}

/** Text when the bytes are valid UTF-8, otherwise base64. */
function harContent(body: unknown): { text: string; encoding?: 'base64'; size: number } {
  const bytes = bodyToBytes(body, 'base64')
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(bytes), size: bytes.length }
  } catch {
    let bin = ''
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
    return { text: btoa(bin), encoding: 'base64', size: bytes.length }
  }
}

export function historyToHar(entries: HistoryEntryLike[], creatorVersion = ''): Json {
  return {
    log: {
      version: '1.2',
      creator: { name: 'pry', version: creatorVersion },
      entries: entries.map((e) => {
        const url = e.url && e.url.includes('://') ? e.url : `https://${e.host}${e.path}`
        const reqBody = harContent(e.request_body)
        const respBody = harContent(e.response_body)
        let query: { name: string; value: string }[] = []
        try {
          query = Array.from(new URL(url).searchParams.entries()).map(([name, value]) => ({ name, value }))
        } catch { /* not a parseable URL; leave the query empty */ }
        const started = e.timestamp ? new Date(e.timestamp as string) : new Date(0)
        return {
          startedDateTime: isNaN(started.getTime()) ? new Date(0).toISOString() : started.toISOString(),
          time: e.duration_ms ?? 0,
          request: {
            method: e.method,
            url,
            httpVersion: e.protocol || 'HTTP/1.1',
            headers: harHeaders(e.request_headers),
            queryString: query,
            cookies: [],
            headersSize: -1,
            bodySize: reqBody.size,
            ...(reqBody.size > 0 && {
              postData: {
                mimeType: firstHeader(e.request_headers, 'content-type'),
                text: reqBody.text,
                ...(reqBody.encoding && { encoding: reqBody.encoding }),
              },
            }),
          },
          response: {
            status: e.response_status,
            statusText: '',
            httpVersion: e.protocol || 'HTTP/1.1',
            headers: harHeaders(e.response_headers),
            cookies: [],
            content: {
              size: respBody.size,
              mimeType: firstHeader(e.response_headers, 'content-type'),
              text: respBody.text,
              ...(respBody.encoding && { encoding: respBody.encoding }),
            },
            redirectURL: firstHeader(e.response_headers, 'location'),
            headersSize: -1,
            bodySize: respBody.size,
          },
          cache: {},
          timings: { send: 0, wait: e.duration_ms ?? 0, receive: 0 },
        }
      }),
    },
  }
}

function importHar(doc: Json): ImportedRequest[] {
  const out: ImportedRequest[] = []
  for (const entry of arr((doc.log as Json).entries)) {
    if (!isObj(entry) || !isObj(entry.request)) continue
    const r = entry.request
    const post = isObj(r.postData) ? r.postData : null
    let body = post ? str(post.text) : ''
    if (post && str(post.encoding) === 'base64') {
      try { body = atob(body) } catch { /* keep as given */ }
    }
    out.push({
      name: `${str(r.method)} ${str(r.url)}`,
      method: str(r.method) || 'GET',
      url: str(r.url),
      // HTTP/2 pseudo-headers (":authority") are not headers of an HTTP/1 request.
      headers: arr(r.headers).filter(isObj).map((h) => ({ name: str(h.name), value: str(h.value) })).filter((h) => h.name && !h.name.startsWith(':')),
      body,
    })
  }
  return out
}

// ─── Postman ─────────────────────────────────────────────────────────────────

function postmanUrl(u: unknown): string {
  if (typeof u === 'string') return u
  if (!isObj(u)) return ''
  if (str(u.raw)) return str(u.raw)
  const host = arr(u.host).map(str).join('.')
  const path = arr(u.path).map(str).join('/')
  return `${str(u.protocol) || 'https'}://${host}/${path}`
}

function importPostman(doc: Json): ImportedRequest[] {
  const out: ImportedRequest[] = []
  const walk = (items: unknown[], prefix: string) => {
    for (const item of items) {
      if (!isObj(item)) continue
      const name = prefix ? `${prefix} / ${str(item.name)}` : str(item.name)
      if (Array.isArray(item.item)) { walk(item.item, name); continue }
      const r = item.request
      if (typeof r === 'string') { out.push({ name, method: 'GET', url: r, headers: [], body: '' }); continue }
      if (!isObj(r)) continue
      const headers = arr(r.header).filter(isObj).filter((h) => h.disabled !== true)
        .map((h) => ({ name: str(h.key), value: str(h.value) })).filter((h) => h.name)
      let body = ''
      if (isObj(r.body)) {
        const mode = str(r.body.mode)
        if (mode === 'raw') body = str(r.body.raw)
        else if (mode === 'urlencoded') {
          body = arr(r.body.urlencoded).filter(isObj).filter((p) => p.disabled !== true)
            .map((p) => `${encodeURIComponent(str(p.key))}=${encodeURIComponent(str(p.value))}`).join('&')
          if (!headers.some((h) => h.name.toLowerCase() === 'content-type')) headers.push({ name: 'Content-Type', value: 'application/x-www-form-urlencoded' })
        } else if (mode === 'graphql' && isObj(r.body.graphql)) {
          body = JSON.stringify({ query: str(r.body.graphql.query), variables: r.body.graphql.variables || undefined })
          if (!headers.some((h) => h.name.toLowerCase() === 'content-type')) headers.push({ name: 'Content-Type', value: 'application/json' })
        }
      }
      out.push({ name, method: str(r.method) || 'GET', url: postmanUrl(r.url), headers, body })
    }
  }
  walk(arr(doc.item), '')
  return out
}

// ─── OpenAPI / Swagger ───────────────────────────────────────────────────────

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options']

function exampleFor(schema: unknown, doc: Json, depth = 0): unknown {
  if (!isObj(schema) || depth > 6) return null
  if (typeof schema.$ref === 'string') {
    const target = schema.$ref.replace(/^#\//, '').split('/').reduce<unknown>((o, k) => (isObj(o) ? o[k] : undefined), doc)
    return exampleFor(target, doc, depth + 1)
  }
  if (schema.example !== undefined) return schema.example
  if (schema.default !== undefined) return schema.default
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return schema.enum[0]
  switch (schema.type) {
    case 'object': default: {
      if (!isObj(schema.properties)) return schema.type === 'object' ? {} : null
      const o: Json = {}
      for (const [k, v] of Object.entries(schema.properties)) o[k] = exampleFor(v, doc, depth + 1)
      return o
    }
    case 'array': return [exampleFor(schema.items, doc, depth + 1)]
    case 'string': return schema.format === 'date-time' ? '2024-01-01T00:00:00Z' : schema.format === 'uuid' ? '00000000-0000-0000-0000-000000000000' : 'string'
    case 'integer': case 'number': return 0
    case 'boolean': return false
  }
}

function importOpenApi(doc: Json, fallbackBase: string): ImportedRequest[] {
  let base = fallbackBase
  if (typeof doc.openapi === 'string') {
    const server = arr(doc.servers).find(isObj)
    if (server && str(server.url)) base = str(server.url)
  } else if (str(doc.host)) {
    const scheme = arr(doc.schemes).map(str).includes('https') || arr(doc.schemes).length === 0 ? 'https' : str(arr(doc.schemes)[0])
    base = `${scheme}://${str(doc.host)}${str(doc.basePath)}`
  }
  base = base.replace(/\/+$/, '')
  const out: ImportedRequest[] = []
  for (const [path, item] of Object.entries(isObj(doc.paths) ? doc.paths : {})) {
    if (!isObj(item)) continue
    for (const method of HTTP_METHODS) {
      const op = item[method]
      if (!isObj(op)) continue
      const params = [...arr(item.parameters), ...arr(op.parameters)].filter(isObj)
      const query = params.filter((p) => p.in === 'query' && p.required === true)
        .map((p) => `${encodeURIComponent(str(p.name))}=${encodeURIComponent(String(exampleFor(isObj(p.schema) ? p.schema : p, doc) ?? ''))}`)
      const headers = params.filter((p) => p.in === 'header').map((p) => ({ name: str(p.name), value: String(exampleFor(isObj(p.schema) ? p.schema : p, doc) ?? '') }))
      let body = ''
      // OpenAPI 3 request body, or the Swagger 2 "in: body" parameter.
      const content = isObj(op.requestBody) && isObj(op.requestBody.content) ? op.requestBody.content : null
      const jsonType = content ? Object.keys(content).find((t) => t.includes('json')) : undefined
      const schema = jsonType && content && isObj(content[jsonType]) ? (content[jsonType] as Json).schema : params.find((p) => p.in === 'body')?.schema
      if (schema !== undefined) {
        body = JSON.stringify(exampleFor(schema, doc) ?? {}, null, 2)
        headers.push({ name: 'Content-Type', value: jsonType || 'application/json' })
      }
      out.push({
        name: str(op.operationId) || str(op.summary) || `${method.toUpperCase()} ${path}`,
        method: method.toUpperCase(),
        // Path parameters stay as {name} so they are easy to spot and fill in.
        url: `${base}${path}${query.length ? `?${query.join('&')}` : ''}`,
        headers,
        body,
      })
    }
  }
  return out
}

/**
 * Parse an import file. `fallbackBase` is used for OpenAPI documents that do
 * not name a server. Throws with a message meant for the user.
 */
export function parseImport(text: string, fallbackBase = 'https://example.com'): ImportResult {
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    if (/^\s*(openapi|swagger)\s*:/m.test(text)) {
      throw new Error('This looks like an OpenAPI document in YAML. Convert it to JSON first — only JSON is imported.')
    }
    throw new Error('The file is not valid JSON. HAR, Postman collections and OpenAPI JSON are supported.')
  }
  if (!isObj(doc)) throw new Error('Unrecognised file: expected a HAR log, a Postman collection or an OpenAPI document.')
  if (isObj(doc.log) && Array.isArray(doc.log.entries)) return { format: 'har', requests: importHar(doc) }
  if (isObj(doc.info) && Array.isArray(doc.item)) return { format: 'postman', requests: importPostman(doc) }
  if ((typeof doc.openapi === 'string' || typeof doc.swagger === 'string') && isObj(doc.paths)) {
    return { format: 'openapi', requests: importOpenApi(doc, fallbackBase) }
  }
  throw new Error('Unrecognised file: expected a HAR log, a Postman collection or an OpenAPI document.')
}

/** Raw HTTP/1.1 text for an imported request, with a Host header. */
export function importedToRaw(req: ImportedRequest): string {
  let host = ''
  let target = '/'
  try {
    const u = new URL(req.url)
    host = u.host
    // Keep {param} placeholders readable instead of percent-encoding the braces.
    target = (decodeURI(u.pathname) || '/') + u.search
  } catch {
    target = req.url || '/'
  }
  const headers = req.headers.filter((h) => !['host', 'content-length'].includes(h.name.toLowerCase()))
  const lines = [`${req.method} ${target} HTTP/1.1`, `Host: ${host}`, ...headers.map((h) => `${h.name}: ${h.value}`)]
  return lines.join('\r\n') + '\r\n\r\n' + req.body
}
