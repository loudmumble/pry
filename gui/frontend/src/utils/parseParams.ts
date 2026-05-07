/**
 * parseParams — HTTP parameter parsing utility.
 * Mirrors Burp Suite's Inspector / Params tab behaviour:
 * query string, form-encoded body, JSON body, multipart, XML, Cookie header,
 * Set-Cookie response headers.
 */

export type ParamType = 'query' | 'body' | 'cookie' | 'json' | 'multipart' | 'xml'

export interface HttpParam {
  name: string
  value: string
  type: ParamType
}

function safe(s: string): string {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')) } catch { return s }
}

// ─── Query string ────────────────────────────────────────────────────────────

export function parseQueryParams(urlOrPath: string): HttpParam[] {
  const idx = urlOrPath.indexOf('?')
  if (idx < 0) return []
  return parseFormEncoded(urlOrPath.slice(idx + 1), 'query')
}

// ─── Form-encoded ────────────────────────────────────────────────────────────

export function parseFormEncoded(body: string, type: ParamType = 'body'): HttpParam[] {
  if (!body.trim()) return []
  const out: HttpParam[] = []
  for (const pair of body.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    if (eq < 0) { if (pair.trim()) out.push({ name: safe(pair.trim()), value: '', type }); continue }
    const name = safe(pair.slice(0, eq))
    const value = safe(pair.slice(eq + 1))
    if (name) out.push({ name, value, type })
  }
  return out
}

// ─── Cookie request header ───────────────────────────────────────────────────

export function parseCookieHeader(h: string): HttpParam[] {
  if (!h) return []
  return h.split(';').map(p => {
    const eq = p.indexOf('=')
    if (eq < 0) return { name: p.trim(), value: '', type: 'cookie' as const }
    return { name: p.slice(0, eq).trim(), value: p.slice(eq + 1).trim(), type: 'cookie' as const }
  }).filter(p => Boolean(p.name))
}

// ─── Set-Cookie response headers ─────────────────────────────────────────────

export function parseSetCookieHeaders(headers: Record<string, string[]>): HttpParam[] {
  const raw = headers['Set-Cookie'] || headers['set-cookie'] || []
  return raw.map(cookie => {
    const first = cookie.split(';')[0]
    const eq = first.indexOf('=')
    if (eq < 0) return { name: first.trim(), value: '', type: 'cookie' as const }
    return { name: first.slice(0, eq).trim(), value: first.slice(eq + 1).trim(), type: 'cookie' as const }
  }).filter(p => Boolean(p.name))
}

// ─── JSON body ───────────────────────────────────────────────────────────────

export function parseJSONBody(body: string): HttpParam[] {
  try { return flattenJSON(JSON.parse(body), '') } catch { return [] }
}

function flattenJSON(value: unknown, prefix: string): HttpParam[] {
  const out: HttpParam[] = []
  if (value === null || value === undefined) {
    if (prefix) out.push({ name: prefix, value: 'null', type: 'json' })
    return out
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => out.push(...flattenJSON(item, prefix ? `${prefix}[${i}]` : `[${i}]`)))
    return out
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const key = prefix ? `${prefix}.${k}` : k
      if (typeof v === 'object' && v !== null) out.push(...flattenJSON(v, key))
      else out.push({ name: key, value: v === null ? 'null' : String(v), type: 'json' })
    }
    return out
  }
  out.push({ name: prefix || '(value)', value: String(value), type: 'json' })
  return out
}

// ─── Multipart ───────────────────────────────────────────────────────────────

function parseMultipart(body: string): HttpParam[] {
  const out: HttpParam[] = []
  const nameRe = /Content-Disposition:[^\r\n]*?name="([^"]+)"/i
  for (const part of body.split(/--[^\r\n]+/)) {
    const m = nameRe.exec(part)
    if (!m) continue
    const vs = part.search(/\r?\n\r?\n/)
    const value = vs >= 0 ? part.slice(vs).replace(/^\r?\n\r?\n/, '').replace(/\r?\n$/, '') : ''
    out.push({ name: m[1], value: value.slice(0, 500), type: 'multipart' })
  }
  return out
}

// ─── XML body ────────────────────────────────────────────────────────────────

function parseXML(body: string): HttpParam[] {
  try {
    const doc = new DOMParser().parseFromString(body, 'application/xml')
    if (doc.querySelector('parsererror')) return []
    const out: HttpParam[] = []
    const walk = (node: Element, path: string) => {
      for (const attr of Array.from(node.attributes))
        out.push({ name: `${path}[@${attr.name}]`, value: attr.value, type: 'xml' })
      const text = Array.from(node.childNodes)
        .filter(n => n.nodeType === Node.TEXT_NODE).map(n => n.textContent?.trim()).filter(Boolean).join('')
      if (text) out.push({ name: path, value: text, type: 'xml' })
      for (const child of Array.from(node.children)) walk(child, path ? `${path}.${child.tagName}` : child.tagName)
    }
    if (doc.documentElement) walk(doc.documentElement, doc.documentElement.tagName)
    return out
  } catch { return [] }
}

// ─── Main entry points ───────────────────────────────────────────────────────

/** Parse all parameters from an HTTP request. */
export function parseRequestParams(
  urlOrPath: string,
  body: string,
  headers: Record<string, string[]>,
): HttpParam[] {
  const out: HttpParam[] = []
  out.push(...parseQueryParams(urlOrPath))

  const cookie = headers['Cookie']?.[0] || headers['cookie']?.[0] || ''
  if (cookie) out.push(...parseCookieHeader(cookie))

  if (body.trim()) {
    const ct = (headers['Content-Type']?.[0] || headers['content-type']?.[0] || '').toLowerCase()
    if (ct.includes('application/json')) out.push(...parseJSONBody(body))
    else if (ct.includes('application/x-www-form-urlencoded')) out.push(...parseFormEncoded(body, 'body'))
    else if (ct.includes('multipart/form-data')) out.push(...parseMultipart(body))
    else if (ct.includes('xml')) out.push(...parseXML(body))
    else {
      const j = parseJSONBody(body)
      if (j.length > 0) out.push(...j)
      else { const f = parseFormEncoded(body, 'body'); if (f.length > 0) out.push(...f) }
    }
  }
  return out
}

/** Parse all parameters from an HTTP response (Set-Cookie + body). */
export function parseResponseParams(
  body: string,
  headers: Record<string, string[]>,
): HttpParam[] {
  const out: HttpParam[] = []
  out.push(...parseSetCookieHeaders(headers))
  if (body.trim()) {
    const ct = (headers['Content-Type']?.[0] || headers['content-type']?.[0] || '').toLowerCase()
    if (ct.includes('application/json')) out.push(...parseJSONBody(body))
    else if (ct.includes('application/x-www-form-urlencoded')) out.push(...parseFormEncoded(body, 'body'))
    else if (ct.includes('xml') || ct.includes('html')) { /* skip — too noisy */ }
    else {
      const j = parseJSONBody(body)
      if (j.length > 0) out.push(...j)
    }
  }
  return out
}

/** Get a human-readable label for a param type. */
export function paramTypeLabel(t: ParamType): string {
  switch (t) {
    case 'query': return 'Query'
    case 'body': return 'Body'
    case 'cookie': return 'Cookie'
    case 'json': return 'JSON'
    case 'multipart': return 'Multipart'
    case 'xml': return 'XML'
  }
}

/** Colour class for a param type badge (Burp-style). */
export function paramTypeColor(t: ParamType): string {
  switch (t) {
    case 'query': return 'text-blue-400'
    case 'body': return 'text-green-400'
    case 'cookie': return 'text-yellow-400'
    case 'json': return 'text-purple-400'
    case 'multipart': return 'text-cyan-400'
    case 'xml': return 'text-orange-400'
  }
}
