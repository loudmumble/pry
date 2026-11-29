// Intruder "Auto §": marks the values in a request that are worth fuzzing —
// query parameters, cookies, form fields and JSON values — leaving names,
// structure and line endings exactly as they were.

import { splitHead } from './copyAs'

const M = '§'

function markPairs(s: string, sep: RegExp): string {
  // name=value pairs separated by sep; only non-empty values are marked.
  return s.split(sep).map((part, i, arr) => {
    void arr
    if (i % 2 === 1) return part // the separator itself (captured)
    const eq = part.indexOf('=')
    if (eq === -1) return part
    const name = part.slice(0, eq + 1)
    const value = part.slice(eq + 1)
    if (!value.trim()) return part
    const lead = value.match(/^\s*/)?.[0] ?? ''
    const trail = value.match(/\s*$/)?.[0] ?? ''
    const core = value.slice(lead.length, value.length - trail.length)
    return name + lead + M + core + M + trail
  }).join('')
}

/**
 * Marks every scalar value in a JSON document: the contents of string values
 * (quotes stay outside the markers) and number/true/false/null literals.
 * Object keys are left alone. Returns null if the text is not JSON-shaped
 * enough to tokenize (unbalanced string), so the caller can leave it as is.
 */
export function markJsonValues(json: string): string | null {
  let out = ''
  let i = 0
  // Stack of container kinds; for objects, whether the next string is a key.
  const stack: Array<{ kind: '{' | '['; expectKey: boolean }> = []
  const top = () => stack[stack.length - 1]
  while (i < json.length) {
    const c = json[i]
    if (c === '"') {
      let j = i + 1
      while (j < json.length && json[j] !== '"') j += json[j] === '\\' ? 2 : 1
      if (j >= json.length) return null
      const inner = json.slice(i + 1, j)
      const t = top()
      const isKey = t?.kind === '{' && t.expectKey
      out += isKey || inner === '' ? `"${inner}"` : `"${M}${inner}${M}"`
      if (isKey) t.expectKey = false
      i = j + 1
      continue
    }
    if (c === '{' || c === '[') { stack.push({ kind: c, expectKey: c === '{' }); out += c; i++; continue }
    if (c === '}' || c === ']') { stack.pop(); out += c; i++; continue }
    if (c === ',') { const t = top(); if (t?.kind === '{') t.expectKey = true; out += c; i++; continue }
    const lit = /^(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(json.slice(i))
    if (lit && !(top()?.kind === '{' && top()!.expectKey)) {
      out += M + lit[1] + M
      i += lit[1].length
      continue
    }
    out += c
    i++
  }
  return out
}

export function autoMarkPositions(raw: string): string {
  const { head, body, hasBody } = splitHead(raw)
  const eol = head.includes('\r\n') || raw.includes('\r\n\r\n') ? '\r\n' : '\n'
  const lines = head.split(/\r?\n/)

  // Query string in the request line.
  const reqLine = lines[0] ?? ''
  const m = /^(\S+\s+)([^\s?]*\?)(\S*)(.*)$/.exec(reqLine)
  if (m) lines[0] = m[1] + m[2] + markPairs(m[3], /(&)/) + m[4]

  let contentType = ''
  for (let k = 1; k < lines.length; k++) {
    const line = lines[k]
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const name = line.slice(0, colon).trim().toLowerCase()
    if (name === 'content-type') contentType = line.slice(colon + 1).trim().toLowerCase()
    if (name === 'cookie') lines[k] = line.slice(0, colon + 1) + markPairs(line.slice(colon + 1), /(;)/)
  }

  let markedBody = body
  if (body.trim()) {
    const looksJson = /^\s*[[{]/.test(body)
    if (/json/.test(contentType) || (!contentType && looksJson)) {
      markedBody = markJsonValues(body) ?? body
    } else if (/application\/x-www-form-urlencoded/.test(contentType) || (!contentType && body.includes('=') && !looksJson)) {
      markedBody = markPairs(body, /(&)/)
    }
  }

  const rebuilt = lines.join(eol)
  return hasBody || markedBody ? rebuilt + eol + eol + markedBody : rebuilt + eol + eol
}
