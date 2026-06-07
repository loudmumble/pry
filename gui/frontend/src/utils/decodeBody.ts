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
  return s.length > 0 && s.length % 4 === 0 && BASE64_RE.test(s)
}

function sanitize(text: string): string {
  // Replace non-printable control characters that cause "red highlighting" in Monaco
  // we keep \n (10), \r (13), \t (9)
  return text.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g, (char) => {
    const code = char.charCodeAt(0)
    return `\\x${code.toString(16).padStart(2, '0')}`
  })
}

export function decodeBody(bodyBytes: unknown): string {
  if (!bodyBytes) return ''
  let decoded = ''
  
  if (Array.isArray(bodyBytes)) {
    if (bodyBytes.length === 0) return ''
    decoded = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(bodyBytes as number[]))
  } else if (typeof bodyBytes === 'string') {
    if (isWailsBase64(bodyBytes)) {
      try {
        const binaryStr = atob(bodyBytes)
        const bytes = new Uint8Array(binaryStr.length)
        for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i)
        decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes)
      } catch {
        decoded = bodyBytes
      }
    } else {
      decoded = bodyBytes
    }
  }

  return sanitize(decoded)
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

export function formatHTML(body: string, indent: number = 2): string {
  try {
    const parser = new DOMParser()
    const doc = parser.parseFromString(body, 'text/html')

    const voidElements = new Set([
      'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
      'link', 'meta', 'param', 'source', 'track', 'wbr'
    ])

    const inlineElements = new Set([
      'a', 'abbr', 'b', 'bdo', 'br', 'button', 'cite', 'code', 'dfn',
      'em', 'i', 'img', 'input', 'kbd', 'label', 'map', 'object',
      'output', 'q', 'samp', 'select', 'small', 'span', 'strong',
      'sub', 'sup', 'textarea', 'time', 'var'
    ])

    const serialize = (node: Node, level: number): string => {
      const indentStr = ' '.repeat(level * indent)

      if (node.nodeType === Node.TEXT_NODE) {
        const text = node.textContent?.trim()
        return text ? `${indentStr}${text}\n` : ''
      }

      if (node.nodeType === Node.COMMENT_NODE) {
        return `${indentStr}<!--${node.textContent}-->\n`
      }

      if (node.nodeType !== Node.ELEMENT_NODE) return ''

      const el = node as Element
      const tagName = el.tagName.toLowerCase()
      const attrs: string[] = []
      for (const attr of Array.from(el.attributes)) {
        if (attr.value === '') {
          attrs.push(attr.name)
        } else {
          attrs.push(`${attr.name}="${attr.value}"`)
        }
      }
      const attrStr = attrs.length > 0 ? ' ' + attrs.join(' ') : ''

      if (voidElements.has(tagName)) {
        return `${indentStr}<${tagName}${attrStr}>\n`
      }

      const children = Array.from(node.childNodes)
      const hasOnlyInlineChildren = children.length > 0 &&
        children.every(c =>
          c.nodeType === Node.TEXT_NODE ||
          (c.nodeType === Node.ELEMENT_NODE && inlineElements.has((c as Element).tagName.toLowerCase()))
        )

      if (hasOnlyInlineChildren) {
        const inlineContent = children.map(c => {
          if (c.nodeType === Node.TEXT_NODE) return c.textContent || ''
          if (c.nodeType === Node.ELEMENT_NODE) {
            const childEl = c as Element
            const childAttrs: string[] = []
            for (const attr of Array.from(childEl.attributes)) {
              childAttrs.push(`${attr.name}="${attr.value}"`)
            }
            const childAttrStr = childAttrs.length > 0 ? ' ' + childAttrs.join(' ') : ''
            return `<${childEl.tagName.toLowerCase()}${childAttrStr}>${childEl.textContent}</${childEl.tagName.toLowerCase()}>`
          }
          return ''
        }).join('')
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

export function prettify(body: string, contentType: string = ''): string {
  const ct = contentType.toLowerCase()
  if (ct.includes('json')) return formatJSON(body)
  if (ct.includes('html')) return formatHTML(body)
  if (ct.includes('xml')) return formatXML(body)
  return body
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

  const language = contentType.toLowerCase().includes('json') ? 'json'
    : contentType.toLowerCase().includes('html') ? 'html'
    : contentType.toLowerCase().includes('xml') ? 'xml'
    : 'http'

  return { value: result, language }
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

export function toHex(body: string, bytesPerRow: number = 16): string {
  const lines: string[] = []
  for (let i = 0; i < body.length; i += bytesPerRow) {
    const chunk = body.slice(i, i + bytesPerRow)
    const hexPart = Array.from(chunk).map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ')
    const asciiPart = Array.from(chunk).map(c => {
      const code = c.charCodeAt(0)
      return code >= 32 && code < 127 ? c : '.'
    }).join('')
    const addr = i.toString(16).padStart(8, '0')
    lines.push(`${addr}  ${hexPart.padEnd(bytesPerRow * 3, ' ')}  |${asciiPart}|`)
  }
  return lines.join('\n')
}
