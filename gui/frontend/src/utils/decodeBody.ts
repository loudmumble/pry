/**
 * Decode a response/request body from Wails Go bindings.
 * Handles: byte arrays (number[]), base64-encoded strings (Wails []byte encoding), and plain strings.
 *
 * Wails encodes Go []byte as standard base64 (RFC 4648): only [A-Za-z0-9+/=] characters,
 * no whitespace, length is a multiple of 4. We use strict validation to detect this encoding
 * so that already-decoded text is returned as-is (safe to call multiple times).
 */
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/

function isWailsBase64(s: string): boolean {
  // Minimum 16 chars to avoid false positives on short plaintext strings like
  // "None", "true", "text", "HTTP" which happen to be valid base64-alphabet.
  return s.length >= 16 && s.length % 4 === 0 && BASE64_RE.test(s)
}

function sanitize(text: string): string {
  // Replace non-printable control characters that cause "red highlighting" in Monaco
  // we keep \n (10), \r (13), \t (9)
  return text.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g, (char) => {
    const code = char.charCodeAt(0)
    return `\\x${code.toString(16).padStart(2, '0')}`
  })
}

export type BodyEncoding = 'auto' | 'base64' | 'text'

function base64ToBytes(s: string): Uint8Array | null {
  if (s.length % 4 !== 0 || !BASE64_RE.test(s)) return null
  try {
    const bin = atob(s)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    return bytes
  } catch {
    return null
  }
}

/**
 * Convert a body value from the Wails bindings into its real bytes.
 *
 * `encoding` says what a *string* input is:
 *  - 'base64': a Go []byte field (Wails always base64-encodes those, whatever
 *    their length). Use this for proxy/logger entries.
 *  - 'text':   a Go string field (already text). Never base64-decoded.
 *  - 'auto':   legacy sniffing for callers that don't know the source; only
 *    strings of 16+ base64 characters are decoded.
 * Byte arrays and Uint8Arrays are returned as-is, so the call is idempotent.
 */
export function bodyToBytes(body: unknown, encoding: BodyEncoding = 'auto'): Uint8Array {
  if (!body) return new Uint8Array(0)
  if (body instanceof Uint8Array) return body
  if (Array.isArray(body)) return Uint8Array.from(body as number[])
  if (typeof body === 'string') {
    if (encoding === 'base64' || (encoding === 'auto' && isWailsBase64(body))) {
      const bytes = base64ToBytes(body)
      if (bytes) return bytes
    }
    return new TextEncoder().encode(body)
  }
  return new Uint8Array(0)
}

/**
 * Decode a response/request body from Wails Go bindings to text.
 * By default the result is sanitized (control bytes → \xNN) for safe display in
 * Monaco. Pass { sanitize: false } when the raw bytes must be preserved — e.g.
 * feeding a body to prettify()/JSON.parse() or rendering HTML in an iframe,
 * where sanitizing first would corrupt the content and silently defeat both.
 * See bodyToBytes() for the meaning of `encoding`.
 */
export function decodeBody(bodyBytes: unknown, options?: { sanitize?: boolean; encoding?: BodyEncoding }): string {
  if (!bodyBytes) return ''
  const encoding = options?.encoding ?? 'auto'
  let decoded = ''

  if (typeof bodyBytes === 'string' && (encoding === 'text' || (encoding === 'auto' && !isWailsBase64(bodyBytes)))) {
    decoded = bodyBytes
  } else {
    const bytes = bodyToBytes(bodyBytes, encoding)
    if (bytes.length === 0) return ''
    decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
  }

  return options?.sanitize === false ? decoded : sanitize(decoded)
}

/** Case-insensitive lookup of a header's first value from a Wails header map. */
export function getHeaderValue(headers: Record<string, string[]> | undefined, name: string): string {
  if (!headers) return ''
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return (v || [])[0] || ''
  }
  return ''
}

/** Decide whether a response should be rendered as HTML. Prefers the
 *  Content-Type header (authoritative) and falls back to sniffing the body
 *  prefix only when no content-type is available. */
export function isHtmlResponse(body: string, contentType?: string): boolean {
  if (contentType && contentType.toLowerCase().includes('html')) return true
  if (contentType) return false
  const trimmed = body.trimStart().toLowerCase()
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html')
}

export function formatJSON(body: string, indent: number = 2): string {
  try {
    const parsed = JSON.parse(body)
    return JSON.stringify(parsed, null, indent)
  } catch {
    return body
  }
}

export function formatXML(body: string, indent: number = 2): string {
  try {
    const parser = new DOMParser()
    const doc = parser.parseFromString(body, 'application/xml')
    const error = doc.querySelector('parsererror')
    if (error) return body

    const serialize = (node: Node, level: number): string => {
      const indentStr = ' '.repeat(level * indent)
      if (node.nodeType === Node.TEXT_NODE) {
        const text = node.textContent?.trim()
        return text ? `\n${indentStr}${text}` : ''
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return ''

      const tagName = (node as Element).tagName
      const attrs: string[] = []
      for (const attr of Array.from((node as Element).attributes)) {
        attrs.push(` ${attr.name}="${attr.value}"`)
      }
      const children = Array.from(node.childNodes)
        .map(child => serialize(child, level + 1))
        .join('')

      if (children) {
        return `\n${indentStr}<${tagName}${attrs.join('')}>${children}\n${indentStr}</${tagName}>`
      }
      return `\n${indentStr}<${tagName}${attrs.join('')} />`
    }

    const root = doc.documentElement
    if (!root) return body
    return serialize(root, 0).trim()
  } catch {
    return body
  }
}

/** Escape text content for safe HTML re-serialization. DOMParser decodes
 *  entities, so we must re-encode &, <, > or the prettified output becomes
 *  invalid/broken markup. */
function escapeHtmlText(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

/** Escape an attribute value (& and the enclosing quote). */
function escapeHtmlAttr(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/"/g, '&quot;')
}

const HTML_VOID_ELEMENTS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr'
])

const HTML_INLINE_ELEMENTS = new Set([
  'a', 'abbr', 'b', 'bdo', 'br', 'button', 'cite', 'code', 'dfn',
  'em', 'i', 'img', 'input', 'kbd', 'label', 'map', 'object',
  'output', 'q', 'samp', 'select', 'small', 'span', 'strong',
  'sub', 'sup', 'textarea', 'time', 'var'
])

function serializeHtmlAttrs(el: Element): string {
  const attrs: string[] = []
  for (const attr of Array.from(el.attributes)) {
    if (attr.value === '') attrs.push(attr.name)
    else attrs.push(`${attr.name}="${escapeHtmlAttr(attr.value)}"`)
  }
  return attrs.length > 0 ? ' ' + attrs.join(' ') : ''
}

/** Compact (no added whitespace) serializer that recurses through nested inline
 *  elements — unlike a textContent flatten, which silently drops nested tags. */
function serializeHtmlInline(node: Node): string {
  if (node.nodeType === Node.TEXT_NODE) return escapeHtmlText(node.textContent || '')
  if (node.nodeType === Node.COMMENT_NODE) return `<!--${node.textContent}-->`
  if (node.nodeType !== Node.ELEMENT_NODE) return ''
  const el = node as Element
  const tag = el.tagName.toLowerCase()
  const attrStr = serializeHtmlAttrs(el)
  if (HTML_VOID_ELEMENTS.has(tag)) return `<${tag}${attrStr}>`
  const inner = Array.from(el.childNodes).map(serializeHtmlInline).join('')
  return `<${tag}${attrStr}>${inner}</${tag}>`
}

export function formatHTML(body: string, indent: number = 2): string {
  try {
    const parser = new DOMParser()
    const doc = parser.parseFromString(body, 'text/html')

    const serialize = (node: Node, level: number): string => {
      const indentStr = ' '.repeat(level * indent)

      if (node.nodeType === Node.TEXT_NODE) {
        const text = node.textContent?.trim()
        return text ? `${indentStr}${escapeHtmlText(text)}\n` : ''
      }

      if (node.nodeType === Node.COMMENT_NODE) {
        return `${indentStr}<!--${node.textContent}-->\n`
      }

      if (node.nodeType !== Node.ELEMENT_NODE) return ''

      const el = node as Element
      const tagName = el.tagName.toLowerCase()
      const attrStr = serializeHtmlAttrs(el)

      if (HTML_VOID_ELEMENTS.has(tagName)) {
        return `${indentStr}<${tagName}${attrStr}>\n`
      }

      const children = Array.from(node.childNodes)
      const hasOnlyInlineChildren = children.length > 0 &&
        children.every(c =>
          c.nodeType === Node.TEXT_NODE ||
          (c.nodeType === Node.ELEMENT_NODE && HTML_INLINE_ELEMENTS.has((c as Element).tagName.toLowerCase()))
        )

      if (hasOnlyInlineChildren) {
        const inlineContent = children.map(serializeHtmlInline).join('')
        return `${indentStr}<${tagName}${attrStr}>${inlineContent}</${tagName}>\n`
      }

      const childContent = children.map(child => serialize(child, level + 1)).join('')

      if (!childContent.trim()) {
        return `${indentStr}<${tagName}${attrStr}></${tagName}>\n`
      }

      return `${indentStr}<${tagName}${attrStr}>\n${childContent}${indentStr}</${tagName}>\n`
    }

    let result = ''
    if (doc.doctype) {
      result += '<!DOCTYPE html>\n'
    }
    const html = doc.documentElement
    if (html) {
      result += serialize(html, 0)
    }
    return result.trim() || body
  } catch {
    return body
  }
}

/** Pretty-print an application/x-www-form-urlencoded body as one decoded
 *  `key = value` per line. Decoding is best-effort: a malformed escape leaves
 *  that pair as-is rather than throwing. */
export function formatForm(body: string): string {
  if (!body.includes('=')) return body
  const dec = (s: string): string => {
    try {
      return decodeURIComponent(s.replace(/\+/g, ' '))
    } catch {
      return s
    }
  }
  return body
    .split('&')
    .map((pair) => {
      const idx = pair.indexOf('=')
      if (idx === -1) return dec(pair)
      return `${dec(pair.slice(0, idx))} = ${dec(pair.slice(idx + 1))}`
    })
    .join('\n')
}

export function prettify(body: string, contentType: string = ''): string {
  const ct = contentType.toLowerCase()
  if (ct.includes('json')) return formatJSON(body)
  if (ct.includes('html')) return formatHTML(body)
  if (ct.includes('xml')) return formatXML(body)
  if (ct.includes('x-www-form-urlencoded')) return formatForm(body)
  // No/unknown content-type: sniff JSON so APIs that omit the header still
  // pretty-print instead of falling through to a view identical to Raw.
  if (!ct) {
    const trimmed = body.trimStart()
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      return formatJSON(body)
    }
  }
  return body
}

/**
 * Reconstruct a full, canonical raw HTTP response string (status line + headers +
 * body) from a structured response. This is the single source of truth used by
 * every response view (Raw / Pretty / Hex / Headers) so the tabs cannot diverge —
 * historically the Repeater Raw tab rendered the body alone, dropping the head.
 *
 * `statusText` is Go's http.Response.Status ("200 OK"), so it already contains the
 * code; we never re-prepend `status` to avoid "200 200 OK".
 */
export function buildRawHttpResponse(
  resp: { status: number; status_text?: string; protocol?: string; headers?: Record<string, string[]> },
  decodedBody: string,
): string {
  const proto = resp.protocol || 'HTTP/1.1'
  const statusLine = resp.status_text ? `${proto} ${resp.status_text}` : `${proto} ${resp.status}`
  const headerLines = Object.entries(resp.headers || {})
    .flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`))
    .join('\r\n')
  return headerLines
    ? `${statusLine}\r\n${headerLines}\r\n\r\n${decodedBody}`
    : `${statusLine}\r\n\r\n${decodedBody}`
}

export function prettifyHttpMessage(rawHttp: string, options?: { showNonPrintable?: boolean }): { value: string; language: string } {
  if (!rawHttp) return { value: '', language: 'plaintext' }

  const headerEndRN = rawHttp.indexOf('\r\n\r\n')
  const headerEndN = rawHttp.indexOf('\n\n')

  let boundaryIdx = -1
  let bodyStart = -1
  if (headerEndRN !== -1 && (headerEndN === -1 || headerEndRN < headerEndN)) {
    boundaryIdx = headerEndRN
    bodyStart = headerEndRN + 4
  } else if (headerEndN !== -1) {
    boundaryIdx = headerEndN
    bodyStart = headerEndN + 2
  }

  if (boundaryIdx === -1) {
    return { value: rawHttp, language: 'http' }
  }

  const headerRaw = rawHttp.substring(0, boundaryIdx)
  const body = bodyStart !== -1 ? rawHttp.substring(bodyStart) : ''
  const headerLines = headerRaw.split(/\r?\n/)

  let contentType = ''
  for (const h of headerLines) {
    const m = h.match(/^content-type:\s*(.+)$/i)
    if (m) {
      contentType = m[1].trim()
      break
    }
  }

  const displayBody = options?.showNonPrintable
    ? showNonPrintable(body)
    : prettify(body, contentType)

  const result = headerLines.join('\n') + '\n\n' + displayBody

  return { value: result, language: 'http' }
}

function hexChar(c: string): string {
  const code = c.charCodeAt(0)
  if (code === 0) return '\\x00'
  if (code === 9) return '\\t'
  if (code === 10) return '\\n'
  if (code === 13) return '\\r'
  if (code < 32 || code >= 127) return `\\x${code.toString(16).padStart(2, '0')}`
  return c
}

export function showNonPrintable(body: string, showBoth: boolean = true): string {
  let result = ''
  for (const c of body) {
    if (c === '\n') result += '\\n\n'
    else if (c === '\r' && showBoth) result += '\\r'
    else result += hexChar(c)
  }
  return result
}

/** Classic offset / hex / ASCII dump of real bytes. */
export function hexDump(bytes: Uint8Array, bytesPerRow: number = 16): string {
  const lines: string[] = []
  for (let i = 0; i < bytes.length; i += bytesPerRow) {
    const chunk = bytes.subarray(i, i + bytesPerRow)
    let hexPart = ''
    let asciiPart = ''
    for (let j = 0; j < chunk.length; j++) {
      const b = chunk[j]
      hexPart += (j ? ' ' : '') + b.toString(16).padStart(2, '0')
      asciiPart += b >= 32 && b < 127 ? String.fromCharCode(b) : '.'
    }
    const addr = i.toString(16).padStart(8, '0')
    lines.push(`${addr}  ${hexPart.padEnd(bytesPerRow * 3 - 1, ' ')}  |${asciiPart}|`)
  }
  return lines.join('\n')
}

/** Hex dump of a string as its UTF-8 bytes (so multi-byte characters show
 *  their real encoding instead of a truncated UTF-16 code unit). */
export function toHex(body: string, bytesPerRow: number = 16): string {
  return hexDump(new TextEncoder().encode(body), bytesPerRow)
}
