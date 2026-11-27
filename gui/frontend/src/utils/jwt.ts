/** JSON Web Token helpers for the message viewer's JWT tab. */

export interface FoundJwt {
  token: string
  /** Offset of the token in the text it was found in. */
  start: number
}

export interface DecodedJwt {
  /** Pretty-printed JSON. */
  header: string
  payload: string
  /** base64url signature, as in the token (empty for unsigned tokens). */
  signature: string
  alg: string
}

// header.payload.signature, where the header starts with base64url of `{"`.
const JWT_RE = /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]*/g

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function b64urlDecode(s: string): Uint8Array {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function decodePart(part: string): unknown {
  return JSON.parse(new TextDecoder().decode(b64urlDecode(part)))
}

export function decodeJwt(token: string): DecodedJwt | null {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    const header = decodePart(parts[0]) as Record<string, unknown>
    const payload = decodePart(parts[1])
    if (typeof header !== 'object' || header === null) return null
    return {
      header: JSON.stringify(header, null, 2),
      payload: JSON.stringify(payload, null, 2),
      signature: parts[2],
      alg: typeof header.alg === 'string' ? header.alg : '',
    }
  } catch {
    return null
  }
}

/** Every decodable JWT in the text, in order of appearance. */
export function findJwts(text: string): FoundJwt[] {
  const out: FoundJwt[] = []
  for (const m of text.matchAll(JWT_RE)) {
    if (m.index !== undefined && decodeJwt(m[0])) out.push({ token: m[0], start: m.index })
  }
  return out
}

function encodeJson(json: string): string {
  // Re-serialised compactly; throws on invalid JSON so the caller can say so.
  return b64urlEncode(new TextEncoder().encode(JSON.stringify(JSON.parse(json))))
}

/** Header and payload with the given signature kept as is (it will no longer
 *  verify — useful for testing whether the server checks it at all). */
export function buildJwt(headerJson: string, payloadJson: string, signature: string): string {
  return `${encodeJson(headerJson)}.${encodeJson(payloadJson)}.${signature}`
}

/** The "alg: none" attack: header alg set to none, empty signature. */
export function buildUnsignedJwt(headerJson: string, payloadJson: string): string {
  const header = { ...(JSON.parse(headerJson) as Record<string, unknown>), alg: 'none' }
  return `${encodeJson(JSON.stringify(header))}.${encodeJson(payloadJson)}.`
}

const HMAC_HASH: Record<string, string> = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' }

/** Sign with an HMAC secret (HS256/384/512). The header's alg is set to match. */
export async function signJwtHmac(headerJson: string, payloadJson: string, secret: string, alg: string = 'HS256'): Promise<string> {
  const hash = HMAC_HASH[alg]
  if (!hash) throw new Error(`Unsupported algorithm ${alg} — only HS256, HS384 and HS512 can be signed with a secret`)
  const header = { ...(JSON.parse(headerJson) as Record<string, unknown>), alg }
  const signingInput = `${encodeJson(JSON.stringify(header))}.${encodeJson(payloadJson)}`
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash }, false, ['sign'])
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signingInput))
  return `${signingInput}.${b64urlEncode(new Uint8Array(sig))}`
}

/** Human-readable expiry of a payload, or '' when it has no exp claim. */
export function describeExpiry(payloadJson: string, now: number = Date.now()): string {
  try {
    const exp = (JSON.parse(payloadJson) as { exp?: unknown }).exp
    if (typeof exp !== 'number') return ''
    const when = new Date(exp * 1000)
    return exp * 1000 < now ? `expired ${when.toISOString()}` : `expires ${when.toISOString()}`
  } catch {
    return ''
  }
}

// ─── GraphQL ─────────────────────────────────────────────────────────────────

export interface GraphqlRequest {
  operationName: string
  query: string
  /** Pretty-printed JSON, '' when there are no variables. */
  variables: string
}

/** A GraphQL-over-HTTP JSON body ({"query": …}), or null. Batched arrays use
 *  the first operation. */
export function parseGraphqlBody(body: string): GraphqlRequest | null {
  const trimmed = body.trim()
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null
  try {
    let parsed: unknown = JSON.parse(trimmed)
    if (Array.isArray(parsed)) parsed = parsed[0]
    const obj = parsed as { query?: unknown; operationName?: unknown; variables?: unknown }
    if (!obj || typeof obj.query !== 'string' || !/\b(query|mutation|subscription)\b|\{/.test(obj.query)) return null
    return {
      operationName: typeof obj.operationName === 'string' ? obj.operationName : '',
      query: obj.query,
      variables: obj.variables && typeof obj.variables === 'object' ? JSON.stringify(obj.variables, null, 2) : '',
    }
  } catch {
    return null
  }
}

/** Write an edited query and variables back into the JSON body, keeping any
 *  other fields (extensions, operationName). Throws on invalid variables. */
export function buildGraphqlBody(originalBody: string, query: string, variablesJson: string): string {
  const parsed: unknown = JSON.parse(originalBody)
  const variables = variablesJson.trim() ? (JSON.parse(variablesJson) as unknown) : undefined
  const apply = (o: Record<string, unknown>) => {
    const next: Record<string, unknown> = { ...o, query }
    if (variables === undefined) delete next.variables
    else next.variables = variables
    return next
  }
  if (Array.isArray(parsed)) return JSON.stringify([apply(parsed[0] as Record<string, unknown>), ...parsed.slice(1)])
  return JSON.stringify(apply(parsed as Record<string, unknown>))
}
