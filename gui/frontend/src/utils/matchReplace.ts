// The match/replace targets the proxy applies, with the labels and hints the
// rule editors show. Kept in one place so Proxy → Options and Settings offer
// the same rules (they used to offer "request"/"response"/"both", which the
// backend does not know, so every rule made in the GUI did nothing).

export interface MatchReplaceTargetInfo {
  value: string
  label: string
  /** What Match means for this target; null when Match is not used. */
  match: string | null
  replace: string
  /** The rule can be limited to one header name. */
  headerName?: boolean
}

export const MATCH_REPLACE_TARGETS: MatchReplaceTargetInfo[] = [
  { value: 'request_header', label: 'Request header', match: 'Text in a header value', replace: 'Replacement', headerName: true },
  { value: 'request_header_add', label: 'Request header — add', match: null, replace: 'Header to add, e.g. X-Forwarded-For: 127.0.0.1' },
  { value: 'request_header_remove', label: 'Request header — remove', match: 'Header name (regex when Regex is on)', replace: '' },
  { value: 'request_first_line', label: 'Request first line', match: 'Text in "METHOD URL"', replace: 'Replacement, e.g. POST https://…' },
  { value: 'request_url', label: 'Request URL', match: 'Text in the URL', replace: 'Replacement' },
  { value: 'request_body', label: 'Request body', match: 'Text in the body', replace: 'Replacement' },
  { value: 'response_header', label: 'Response header', match: 'Text in a header value', replace: 'Replacement', headerName: true },
  { value: 'response_header_add', label: 'Response header — add', match: null, replace: 'Header to add, e.g. Access-Control-Allow-Origin: *' },
  { value: 'response_header_remove', label: 'Response header — remove', match: 'Header name (regex when Regex is on)', replace: '' },
  { value: 'response_body', label: 'Response body', match: 'Text in the body', replace: 'Replacement' },
]

export const DEFAULT_MATCH_REPLACE_TARGET = 'request_header'

export function targetInfo(value: string): MatchReplaceTargetInfo | undefined {
  return MATCH_REPLACE_TARGETS.find((t) => t.value === value)
}

export function targetLabel(value: string): string {
  return targetInfo(value)?.label ?? `${value} (not applied)`
}

export interface MatchReplaceDraft {
  target?: string
  match?: string
  replace?: string
  is_regex?: boolean
}

/** Returns an error message, or null when the rule can be saved. */
export function matchReplaceError(r: MatchReplaceDraft): string | null {
  const t = targetInfo(r.target ?? '')
  if (!t) return `Unknown target "${r.target}"`
  if (t.match === null) {
    const colon = (r.replace ?? '').indexOf(':')
    if (colon <= 0 || !(r.replace ?? '').slice(0, colon).trim()) return 'Write the header to add as "Name: value"'
    return null
  }
  if (!r.match) return 'A rule needs something to match'
  if (r.is_regex) {
    try { new RegExp(r.match) } catch { return `Match is not a valid regular expression: ${r.match}` }
  }
  return null
}
