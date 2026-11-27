/** Payload generation that runs in the app (Intruder payload sets). */

/** Upper bound on payloads generated in the app for one set. */
export const MAX_GENERATED_PAYLOADS = 1_000_000

/**
 * One payload per line, exactly as typed: leading and trailing spaces are part
 * of the payload (a trailing space matters after a SQL comment, for example).
 * Only the line ending is removed, and blank lines are skipped.
 */
export function payloadLines(text: string): string[] {
  return text.split('\n').map((p) => p.replace(/\r$/, '')).filter((p) => p !== '')
}

/**
 * Numbers from `from` to `to` inclusive, counting up or down depending on which
 * end is larger. Each value is computed from its index, so fractional steps do
 * not drift.
 */
export function numberRange(
  from: number, to: number, stepIn: number,
  format: 'decimal' | 'hex' | 'octal' = 'decimal', minLength = 0,
): string[] {
  const list: string[] = []
  const step = Math.abs(stepIn)
  if (!(step > 0) || !isFinite(from) || !isFinite(to)) return list
  const dir = to >= from ? 1 : -1
  const count = Math.min(MAX_GENERATED_PAYLOADS, Math.floor(Math.abs(to - from) / step + 1e-9) + 1)
  const decimals = Math.max(decimalPlaces(step), decimalPlaces(from))
  for (let n = 0; n < count; n++) {
    const i = from + dir * n * step
    let val: string
    if (format === 'hex') val = Math.trunc(i).toString(16)
    else if (format === 'octal') val = Math.trunc(i).toString(8)
    else val = decimals > 0 ? i.toFixed(decimals) : String(i)
    if (minLength > 0) val = val.padStart(minLength, '0')
    list.push(val)
  }
  return list
}

function decimalPlaces(n: number): number {
  const s = String(n)
  const dot = s.indexOf('.')
  return dot === -1 || s.includes('e') ? 0 : s.length - dot - 1
}
