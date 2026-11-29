/**
 * Structured read/write access to a raw HTTP/1.x message.
 *
 * Every message view (Pretty / Raw / Hex / Headers / Params / Cookies) works on
 * the same raw text. The helpers here parse that text without losing header
 * order, casing or duplicates, and write edits back by changing only the part
 * that was edited — so a structured edit never reformats the rest of a request.
 */

export interface HeaderField {
  name: string
  value: string
  /** A head line with no colon, kept verbatim so malformed headers round-trip. */
  bare?: boolean
}

export interface ParsedMessage {
  startLine: string
  headers: HeaderField[]
  body: string
  /** Line ending used by the head of the message. */
  eol: '\r\n' | '\n'
  /** False when the text has no blank line ending the head. */
  hasBody: boolean
}

function findHeadEnd(raw: string): { headEnd: number; bodyStart: number } {
  const rn = raw.indexOf('\r\n\r\n')
  const n = raw.indexOf('\n\n')
  if (rn !== -1 && (n === -1 || rn < n)) return { headEnd: rn, bodyStart: rn + 4 }
  if (n !== -1) return { headEnd: n, bodyStart: n + 2 }
  return { headEnd: -1, bodyStart: -1 }
}

/**
 * Splits a raw HTTP message at the first blank line (CRLF or LF, whichever
 * comes first). Every parser in the app uses this one boundary rule.
 */
export function splitHead(raw: string): { head: string; body: string; hasBody: boolean } {
  const { headEnd, bodyStart } = findHeadEnd(raw)
  if (headEnd === -1) return { head: raw, body: '', hasBody: false }
  return { head: raw.substring(0, headEnd), body: raw.substring(bodyStart), hasBody: true }
}

export function parseMessage(raw: string): ParsedMessage {
  const { headEnd, bodyStart } = findHeadEnd(raw)
  const head = headEnd === -1 ? raw : raw.slice(0, headEnd)
  const body = bodyStart === -1 ? '' : raw.slice(bodyStart)
  const eol: '\r\n' | '\n' = raw.includes('\r\n') || !raw.includes('\n') ? '\r\n' : '\n'
  const lines = head.split(/\r?\n/)
  const startLine = lines[0] ?? ''
  const headers: HeaderField[] = []
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i]
    if (!line) continue
    const colon = line.indexOf(':')
    // A line without a colon is kept as a name-only field so it survives a
    // round trip (useful when testing malformed headers).
    if (colon <= 0) headers.push({ name: line, value: '', bare: true })
    else headers.push({ name: line.slice(0, colon).trim(), value: line.slice(colon + 1).trim() })
  }
  return { startLine, headers, body, eol, hasBody: headEnd !== -1 }
}

export function buildMessage(msg: Pick<ParsedMessage, 'startLine' | 'headers' | 'body' | 'eol'>): string {
  const eol = msg.eol
  const lines = [msg.startLine]
  for (const h of msg.headers) {
    if (!h.name && !h.value) continue
    lines.push(h.bare ? h.name : `${h.name}: ${h.value}`)
  }
  return lines.join(eol) + eol + eol + msg.body
}

export function setHeaders(raw: string, headers: HeaderField[]): string {
  const msg = parseMessage(raw)
  return buildMessage({ ...msg, headers })
}

export function setBody(raw: string, body: string): string {
  const msg = parseMessage(raw)
  return buildMessage({ ...msg, body })
}

export function getHeader(headers: HeaderField[], name: string): string {
  const lower = name.toLowerCase()
  return headers.find((h) => h.name.toLowerCase() === lower)?.value ?? ''
}

export function headersToMap(headers: HeaderField[]): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const h of headers) {
    if (!out[h.name]) out[h.name] = []
    out[h.name].push(h.value)
  }
  return out
}

// ─── Request line ────────────────────────────────────────────────────────────

export interface RequestLine {
  method: string
  target: string
  version: string
}

export function parseRequestLine(startLine: string): RequestLine {
  const first = startLine.indexOf(' ')
  if (first === -1) return { method: startLine, target: '', version: '' }
  const last = startLine.lastIndexOf(' ')
  const tail = startLine.slice(last + 1)
  if (last > first && /^HTTP\/\d/i.test(tail)) {
    return { method: startLine.slice(0, first), target: startLine.slice(first + 1, last), version: tail }
  }
  return { method: startLine.slice(0, first), target: startLine.slice(first + 1), version: '' }
}

export function buildRequestLine(line: RequestLine): string {
  return [line.method, line.target, line.version].filter((p) => p !== '').join(' ')
}

// ─── Name/value pairs (query string, urlencoded body, cookies) ───────────────

export interface Pair {
  name: string
  value: string
}

/** Decode for display. Malformed escapes are shown as typed. */
export function urlDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '))
  } catch {
    return s
  }
}

/** Encode what the user typed; leaves characters that are safe in a query or
 *  form value alone so payloads stay readable. */
export function urlEncode(s: string): string {
  return encodeURIComponent(s).replace(/%20/g, '+')
}

/** Split `a=1&b=2`. Names and values are returned exactly as on the wire. */
export function parsePairs(s: string, separator: '&' | ';' = '&'): Pair[] {
  if (!s) return []
  const out: Pair[] = []
  for (const part of s.split(separator)) {
    const p = separator === ';' ? part.trim() : part
    if (!p) continue
    const eq = p.indexOf('=')
    if (eq === -1) out.push({ name: p, value: '' })
    else out.push({ name: p.slice(0, eq), value: p.slice(eq + 1) })
  }
  return out
}

export function buildPairs(pairs: Pair[], separator: '&' | ';' = '&'): string {
  return pairs
    .filter((p) => p.name !== '' || p.value !== '')
    .map((p) => `${p.name}=${p.value}`)
    .join(separator === ';' ? '; ' : '&')
}

export function getQueryPairs(raw: string): Pair[] {
  const { target } = parseRequestLine(parseMessage(raw).startLine)
  const q = target.indexOf('?')
  if (q === -1) return []
  const hash = target.indexOf('#', q)
  return parsePairs(target.slice(q + 1, hash === -1 ? undefined : hash))
}

export function setQueryPairs(raw: string, pairs: Pair[]): string {
  const msg = parseMessage(raw)
  const line = parseRequestLine(msg.startLine)
  const q = line.target.indexOf('?')
  const hashIdx = line.target.indexOf('#')
  const hash = hashIdx === -1 ? '' : line.target.slice(hashIdx)
  const path = q === -1 ? (hashIdx === -1 ? line.target : line.target.slice(0, hashIdx)) : line.target.slice(0, q)
  const query = buildPairs(pairs)
  const target = (path || '/') + (query ? `?${query}` : '') + hash
  const startLine = buildRequestLine({ ...line, target })
  // Splice the start line only, so the rest of the message is untouched.
  return startLine + raw.slice(msg.startLine.length)
}

export function getCookiePairs(raw: string): Pair[] {
  const msg = parseMessage(raw)
  return msg.headers
    .filter((h) => h.name.toLowerCase() === 'cookie')
    .flatMap((h) => parsePairs(h.value, ';'))
}

export function setCookiePairs(raw: string, pairs: Pair[]): string {
  const msg = parseMessage(raw)
  const value = buildPairs(pairs, ';')
  const headers: HeaderField[] = []
  let placed = false
  for (const h of msg.headers) {
    if (h.name.toLowerCase() !== 'cookie') {
      headers.push(h)
    } else if (!placed) {
      placed = true
      if (value) headers.push({ name: h.name, value })
    }
  }
  if (!placed && value) headers.push({ name: 'Cookie', value })
  return buildMessage({ ...msg, headers })
}

export function isFormBody(headers: HeaderField[]): boolean {
  return getHeader(headers, 'content-type').toLowerCase().includes('application/x-www-form-urlencoded')
}

export function getFormPairs(raw: string): Pair[] {
  const msg = parseMessage(raw)
  return isFormBody(msg.headers) ? parsePairs(msg.body.replace(/\r?\n$/, '')) : []
}

export function setFormPairs(raw: string, pairs: Pair[]): string {
  return setBody(raw, buildPairs(pairs))
}

// ─── Content-Length ──────────────────────────────────────────────────────────

export function byteLength(s: string): number {
  return new TextEncoder().encode(s).length
}

/**
 * Bring the Content-Length header in line with the body. The header is added
 * when a request has a body but no Content-Length; a request with neither is
 * returned unchanged, and so is anything using Transfer-Encoding.
 */
export function syncContentLength(raw: string, options?: { crlfBody?: boolean }): string {
  const msg = parseMessage(raw)
  if (!msg.hasBody) return raw
  if (getHeader(msg.headers, 'transfer-encoding')) return raw
  // The sender transmits the body as written, except multipart bodies, which
  // it sends with CRLF line endings; measure the form that goes on the wire.
  const multipart = getHeader(msg.headers, 'content-type').toLowerCase().includes('multipart/')
  const wireBody = options?.crlfBody || multipart ? msg.body.replace(/\r\n|\n/g, '\r\n') : msg.body
  const length = String(byteLength(wireBody))
  const idx = msg.headers.findIndex((h) => h.name.toLowerCase() === 'content-length')
  if (idx === -1) {
    if (msg.body.length === 0) return raw
    return buildMessage({ ...msg, headers: [...msg.headers, { name: 'Content-Length', value: length }] })
  }
  if (msg.headers[idx].value === length) return raw
  const headers = msg.headers.map((h, i) => (i === idx ? { ...h, value: length } : h))
  return buildMessage({ ...msg, headers })
}

// ─── Set-Cookie ──────────────────────────────────────────────────────────────

export interface SetCookie {
  name: string
  value: string
  domain: string
  path: string
  expires: string
  maxAge: string
  secure: boolean
  httpOnly: boolean
  sameSite: string
  /** Missing protections worth a tester's attention. */
  issues: string[]
}

export function parseSetCookie(header: string): SetCookie {
  const parts = header.split(';')
  const first = parts[0] ?? ''
  const eq = first.indexOf('=')
  const c: SetCookie = {
    name: (eq === -1 ? first : first.slice(0, eq)).trim(),
    value: eq === -1 ? '' : first.slice(eq + 1).trim(),
    domain: '', path: '', expires: '', maxAge: '',
    secure: false, httpOnly: false, sameSite: '', issues: [],
  }
  for (const part of parts.slice(1)) {
    const i = part.indexOf('=')
    const key = (i === -1 ? part : part.slice(0, i)).trim().toLowerCase()
    const val = i === -1 ? '' : part.slice(i + 1).trim()
    if (key === 'domain') c.domain = val
    else if (key === 'path') c.path = val
    else if (key === 'expires') c.expires = val
    else if (key === 'max-age') c.maxAge = val
    else if (key === 'secure') c.secure = true
    else if (key === 'httponly') c.httpOnly = true
    else if (key === 'samesite') c.sameSite = val
  }
  if (!c.secure) c.issues.push('no Secure')
  if (!c.httpOnly) c.issues.push('no HttpOnly')
  if (!c.sameSite) c.issues.push('no SameSite')
  else if (c.sameSite.toLowerCase() === 'none' && !c.secure) c.issues.push('SameSite=None without Secure')
  return c
}

export function getSetCookies(raw: string): SetCookie[] {
  return parseMessage(raw).headers
    .filter((h) => h.name.toLowerCase() === 'set-cookie')
    .map((h) => parseSetCookie(h.value))
}

// ─── Pretty view round trip ──────────────────────────────────────────────────

/**
 * Turn text edited in the Pretty view back into a raw message: the head gets
 * the message's original line endings back (the Pretty view shows it with \n),
 * the body is taken as typed.
 */
export function fromPrettyText(text: string, eol: '\r\n' | '\n'): string {
  const normalized = text.replace(/\r\n/g, '\n')
  const split = normalized.indexOf('\n\n')
  if (split === -1) return eol === '\n' ? normalized : normalized.replace(/\n/g, eol)
  const head = normalized.slice(0, split)
  const body = normalized.slice(split + 2)
  return (eol === '\n' ? head : head.replace(/\n/g, eol)) + eol + eol + body
}
