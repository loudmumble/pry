/**
 * Text helpers behind the shared request context menu (contextMenuItems.tsx),
 * kept free of React so they can be unit tested.
 */

/** Quotes a value for a POSIX shell command line. */
export function shq(v: string): string {
  return `'${v.replace(/'/g, "'\\''")}'`
}

/** A raw HTTP/1.1 request for a URL, keeping its query string. */
export function rawRequestForUrl(url: string, method = 'GET', headers?: Record<string, string[]>, body?: string): string {
  let path = '/'
  let host = ''
  try {
    const u = new URL(url)
    path = (u.pathname || '/') + u.search
    host = u.host
  } catch { path = url || '/' }
  const lines = [`${method.toUpperCase()} ${path} HTTP/1.1`]
  const hdrs = headers || {}
  if (!Object.keys(hdrs).some((k) => k.toLowerCase() === 'host') && host) lines.push(`Host: ${host}`)
  for (const [k, vals] of Object.entries(hdrs)) for (const v of vals || []) lines.push(`${k}: ${v}`)
  if (Object.keys(hdrs).length === 0) {
    lines.push('User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36')
    lines.push('Accept: */*')
    lines.push('Connection: close')
  }
  if (body && !Object.keys(hdrs).some((k) => k.toLowerCase() === 'content-length')) {
    lines.push(`Content-Length: ${new TextEncoder().encode(body).length}`)
  }
  return lines.join('\r\n') + '\r\n\r\n' + (body || '')
}

/** First Set-Cookie name in a raw response, to point Sequencer at a session token. */
export function firstSetCookieName(rawResponse?: string): string {
  if (!rawResponse) return ''
  const m = /^set-cookie:\s*([^=;\s]+)=/im.exec(rawResponse)
  return m ? m[1] : ''
}

const b64encode = (t: string) => {
  const bytes = new TextEncoder().encode(t)
  let bin = ''
  bytes.forEach((b) => { bin += String.fromCharCode(b) })
  return btoa(bin)
}
const b64decode = (t: string) => {
  const bin = atob(t.trim().replace(/-/g, '+').replace(/_/g, '/'))
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)))
}
const htmlEncode = (t: string) =>
  t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;')
// Entities are decoded by a <textarea> in an inert document: tags stay as
// text and nothing in the selection can run.
const htmlDecode = (t: string) => {
  const ta = document.implementation.createHTMLDocument('').createElement('textarea')
  ta.innerHTML = t
  return ta.value
}
const hexEncode = (t: string) => Array.from(new TextEncoder().encode(t)).map((b) => b.toString(16).padStart(2, '0')).join('')
const hexDecode = (t: string) => {
  const clean = t.replace(/\s+|0x|\\x/gi, '')
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new Error('not a hex string')
  return new TextDecoder().decode(new Uint8Array((clean.match(/.{2}/g) || []).map((b) => parseInt(b, 16))))
}

const urlDecode = (t: string) => decodeURIComponent(t.replace(/\+/g, ' '))

/** Conversions behind "Convert Selection". */
export const conversions = { b64encode, b64decode, htmlEncode, htmlDecode, hexEncode, hexDecode, urlDecode }

