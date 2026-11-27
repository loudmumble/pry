/** Pure helpers of the authorization tester. */

export interface AuthzRow {
  entry_id: string
  method: string
  url: string
  orig_status: number
  orig_length: number
  alt_status: number
  alt_length: number
  anon_status: number
  anon_length: number
  verdict: string
  detail: string
}

export const AUTHZ_VERDICTS: Record<string, { label: string; color: string }> = {
  bypass: { label: 'Bypass?', color: 'text-red-400' },
  different: { label: 'Different', color: 'text-yellow-400' },
  enforced: { label: 'Enforced', color: 'text-green-400' },
  public: { label: 'Public', color: 'text-burp-text-muted' },
  baseline_failed: { label: 'No baseline', color: 'text-orange-400' },
  error: { label: 'Error', color: 'text-orange-400' },
}

/** "Name: value" lines → headers. Lines without a colon are reported back. */
export function parseAuthzHeaders(text: string): { headers: { name: string; value: string }[]; invalid: string[] } {
  const headers: { name: string; value: string }[] = []
  const invalid: string[] = []
  for (const raw of text.split('\n')) {
    const line = raw.replace(/\r$/, '')
    if (!line.trim()) continue
    const colon = line.indexOf(':')
    const name = colon > 0 ? line.slice(0, colon).trim() : ''
    if (!name || /\s/.test(name)) {
      invalid.push(line.trim().slice(0, 40))
      continue
    }
    headers.push({ name, value: line.slice(colon + 1).trim() })
  }
  return { headers, invalid }
}

const STATIC_EXT = /\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|map|mp4|webm|mp3)$/i

interface Candidate {
  id: string
  method: string
  host: string
  path: string
  response_status: number
}

/**
 * Requests worth replaying: answered successfully, optionally limited to a host
 * and to non-static paths, one per method + host + path (the newest wins).
 */
export function pickAuthzCandidates<T extends Candidate>(
  history: T[],
  opts: { host: string; skipStatic: boolean; limit: number },
): T[] {
  const host = opts.host.trim().toLowerCase()
  const seen = new Set<string>()
  const out: T[] = []
  for (let i = history.length - 1; i >= 0 && out.length < opts.limit; i--) {
    const e = history[i]
    if (!e || e.method === 'OPTIONS' || e.method === 'CONNECT') continue
    if (e.response_status < 200 || e.response_status >= 300) continue
    if (host && !(e.host || '').toLowerCase().includes(host)) continue
    const pathOnly = (e.path || '').split('?')[0]
    if (opts.skipStatic && STATIC_EXT.test(pathOnly)) continue
    const key = `${e.method} ${e.host}${e.path}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(e)
  }
  return out
}
