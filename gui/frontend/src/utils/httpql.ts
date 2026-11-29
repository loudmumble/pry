/**
 * HTTPQL — a Caido-style query language for filtering HTTP traffic.
 *
 * Grammar (case-insensitive keywords):
 *   expr    := or
 *   or      := and ("OR" and)*
 *   and     := not ("AND" not)*        // adjacency also implies AND
 *   not     := "NOT" not | primary
 *   primary := "(" expr ")" | constraint
 *   constraint := FIELD "." OP ":" VALUE
 *
 * Fields: req.method req.host req.path req.url req.ext req.len req.raw
 *         resp.status resp.len resp.mime resp.raw
 * String ops: eq ne cont ncont like regex nregex
 * Numeric ops: eq ne gt lt gte lte
 * Values: "double" 'single' or bare token (no spaces).
 *
 * compileHTTPQL returns a predicate, or throws an Error with a readable message
 * (surfaced in the UI). An empty query compiles to "match everything".
 */

export interface HttpqlEntry {
  method: string
  host: string
  path: string
  url: string
  response_status: number
  request_body?: number[]
  response_body?: number[]
  request_headers?: Record<string, string[]>
  response_headers?: Record<string, string[]>
}

// Field names the query language understands.
export type Field = 'req.method' | 'req.host' | 'req.path' | 'req.url' | 'req.ext' | 'req.len' | 'req.raw' | 'resp.status' | 'resp.len' | 'resp.mime' | 'resp.raw'

const STRING_FIELDS = new Set(['req.method', 'req.host', 'req.path', 'req.url', 'req.ext', 'req.raw', 'resp.mime', 'resp.raw'])
const NUMBER_FIELDS = new Set(['req.len', 'resp.len', 'resp.status'])
const STRING_OPS = new Set(['eq', 'ne', 'cont', 'ncont', 'like', 'regex', 'nregex'])
const NUMBER_OPS = new Set(['eq', 'ne', 'gt', 'lt', 'gte', 'lte'])

// ---------- tokenizer ----------
type Tok =
  | { t: 'lparen' } | { t: 'rparen' }
  | { t: 'and' } | { t: 'or' } | { t: 'not' }
  | { t: 'constraint'; field: string; op: string; value: string }

function tokenize(input: string): Tok[] {
  const toks: Tok[] = []
  let i = 0
  const n = input.length
  while (i < n) {
    const ch = input[i]
    if (/\s/.test(ch)) { i++; continue }
    if (ch === '(') { toks.push({ t: 'lparen' }); i++; continue }
    if (ch === ')') { toks.push({ t: 'rparen' }); i++; continue }

    // keyword or constraint — read a run of selector chars
    const kwMatch = /^(and|or|not)\b/i.exec(input.slice(i))
    if (kwMatch && !/[.:]/.test(input[i + kwMatch[0].length] || '')) {
      const kw = kwMatch[0].toLowerCase() as 'and' | 'or' | 'not'
      toks.push({ t: kw })
      i += kwMatch[0].length
      continue
    }

    // constraint: SELECTOR ":" VALUE
    const sel = /^[A-Za-z_][\w.]*/.exec(input.slice(i))
    if (!sel) throw new Error(`Unexpected character '${ch}' at position ${i}`)
    const selector = sel[0]
    i += selector.length
    if (input[i] !== ':') throw new Error(`Expected ':' after '${selector}'`)
    i++
    // value: quoted or bare
    let value = ''
    if (input[i] === '"' || input[i] === "'") {
      const q = input[i]; i++
      while (i < n && input[i] !== q) {
        if (input[i] === '\\' && i + 1 < n) { value += input[i + 1]; i += 2; continue }
        value += input[i]; i++
      }
      if (input[i] !== q) throw new Error(`Unterminated string for '${selector}'`)
      i++
    } else {
      const vm = /^[^\s()]+/.exec(input.slice(i))
      if (!vm) throw new Error(`Expected a value after '${selector}:'`)
      value = vm[0]; i += value.length
    }
    const dot = selector.lastIndexOf('.')
    if (dot <= 0) throw new Error(`Invalid field.op selector '${selector}'`)
    const field = selector.slice(0, dot)
    const op = selector.slice(dot + 1).toLowerCase()
    toks.push({ t: 'constraint', field, op, value })
  }
  return toks
}

// ---------- parser (→ predicate) ----------
type Pred = (e: HttpqlEntry) => boolean

function fieldString(e: HttpqlEntry, field: string): string {
  switch (field) {
    case 'req.method': return e.method || ''
    case 'req.host': return e.host || ''
    case 'req.path': return e.path || ''
    case 'req.url': return e.url || ''
    case 'req.ext': { const m = /\.([a-z0-9]+)(?:$|\?)/i.exec(e.path || ''); return m ? m[1] : '' }
    case 'req.raw': return bytesToStr(e.request_body) + '\n' + headerStr(e.request_headers)
    case 'resp.raw': return bytesToStr(e.response_body) + '\n' + headerStr(e.response_headers)
    case 'resp.mime': return headerValue(e.response_headers, 'content-type')
    default: return ''
  }
}
function fieldNumber(e: HttpqlEntry, field: string): number {
  switch (field) {
    case 'resp.status': return e.response_status || 0
    case 'req.len': return (e.request_body || []).length
    case 'resp.len': return (e.response_body || []).length
    default: return 0
  }
}
function bytesToStr(b?: number[]): string {
  if (!b || b.length === 0) return ''
  try { return new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(b)) } catch { return '' }
}
function headerStr(h?: Record<string, string[]>): string {
  if (!h) return ''
  return Object.entries(h).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')
}
function headerValue(h: Record<string, string[]> | undefined, name: string): string {
  if (!h) return ''
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(h)) if (k.toLowerCase() === lower) return (v || [])[0] || ''
  return ''
}

function likeToRegex(pattern: string): RegExp {
  // SQL-like: % = any run, _ = any single char; everything else literal.
  const esc = pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/%/g, '.*').replace(/_/g, '.')
  return new RegExp('^' + esc + '$', 'i')
}

function constraintPred(c: { field: string; op: string; value: string }): Pred {
  const { field, op, value } = c
  if (STRING_FIELDS.has(field)) {
    if (!STRING_OPS.has(op)) throw new Error(`Operator '${op}' is not valid for string field '${field}'`)
    const v = value
    const lc = v.toLowerCase()
    let re: RegExp | null = null
    if (op === 'regex' || op === 'nregex') {
      try { re = new RegExp(v, 'i') } catch (e) { throw new Error(`Invalid regex for '${field}': ${(e as Error).message}`) }
    } else if (op === 'like') {
      re = likeToRegex(v)
    }
    return (e) => {
      const s = fieldString(e, field)
      switch (op) {
        case 'eq': return s.toLowerCase() === lc
        case 'ne': return s.toLowerCase() !== lc
        case 'cont': return s.toLowerCase().includes(lc)
        case 'ncont': return !s.toLowerCase().includes(lc)
        case 'like': return re!.test(s)
        case 'regex': return re!.test(s)
        case 'nregex': return !re!.test(s)
        default: return false
      }
    }
  }
  if (NUMBER_FIELDS.has(field)) {
    if (!NUMBER_OPS.has(op)) throw new Error(`Operator '${op}' is not valid for numeric field '${field}'`)
    const num = Number(value)
    if (Number.isNaN(num)) throw new Error(`'${value}' is not a number for field '${field}'`)
    return (e) => {
      const x = fieldNumber(e, field)
      switch (op) {
        case 'eq': return x === num
        case 'ne': return x !== num
        case 'gt': return x > num
        case 'lt': return x < num
        case 'gte': return x >= num
        case 'lte': return x <= num
        default: return false
      }
    }
  }
  throw new Error(`Unknown field '${field}'`)
}

export function compileHTTPQL(query: string): Pred {
  const toks = tokenize(query)
  if (toks.length === 0) return () => true
  let pos = 0
  const peek = () => toks[pos]
  const next = () => toks[pos++]

  function parseOr(): Pred {
    let left = parseAnd()
    while (peek() && peek().t === 'or') { next(); const right = parseAnd(); const l = left, r = right; left = (e) => l(e) || r(e) }
    return left
  }
  function parseAnd(): Pred {
    let left = parseNot()
    while (peek() && (peek().t === 'and' || peek().t === 'not' || peek().t === 'lparen' || peek().t === 'constraint')) {
      if (peek().t === 'and') next() // explicit AND; adjacency also implies AND
      const right = parseNot(); const l = left, r = right; left = (e) => l(e) && r(e)
    }
    return left
  }
  function parseNot(): Pred {
    if (peek() && peek().t === 'not') { next(); const inner = parseNot(); return (e) => !inner(e) }
    return parsePrimary()
  }
  function parsePrimary(): Pred {
    const tk = peek()
    if (!tk) throw new Error('Unexpected end of query')
    if (tk.t === 'lparen') {
      next(); const inner = parseOr()
      if (!peek() || peek().t !== 'rparen') throw new Error("Missing ')'")
      next(); return inner
    }
    if (tk.t === 'constraint') { next(); return constraintPred(tk) }
    throw new Error(`Unexpected token '${tk.t}'`)
  }

  const pred = parseOr()
  if (pos !== toks.length) throw new Error('Trailing tokens after a complete expression')
  return pred
}
