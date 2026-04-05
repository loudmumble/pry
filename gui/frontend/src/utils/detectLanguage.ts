/**
 * Detect Monaco editor language from Content-Type header or body sniffing.
 */
export function detectBodyLanguage(contentType?: string, body?: string): string {
  if (contentType) {
    const ct = contentType.toLowerCase()
    if (ct.includes('json')) return 'json'
    if (ct.includes('html')) return 'html'
    if (ct.includes('xml')) return 'xml'
    if (ct.includes('javascript') || ct.includes('ecmascript')) return 'javascript'
    if (ct.includes('css')) return 'css'
    if (ct.includes('yaml') || ct.includes('yml')) return 'yaml'
  }
  if (body) {
    const trimmed = body.trimStart()
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json'
    if (trimmed.startsWith('<!') || trimmed.startsWith('<html') || trimmed.startsWith('<HTML')) return 'html'
    if (trimmed.startsWith('<?xml') || trimmed.startsWith('<')) return 'xml'
  }
  return 'plaintext'
}

/**
 * Detect language for raw HTTP request text.
 * Raw HTTP messages (headers + body) always use the custom 'http' language
 * which handles header highlighting and body-aware syntax (JSON, XML, HTML)
 * within a single Monarch tokenizer. Returning a body-specific language like
 * 'html' or 'json' would cause Monaco to apply that language's syntax
 * highlighting to the HTTP headers, breaking the display.
 */
export function detectRawRequestLanguage(rawRequest: string): string {
  if (!rawRequest) return 'plaintext'
  if (isRawHttp(rawRequest)) return 'http'
  // Not raw HTTP — detect body language for standalone body display
  return detectBodyLanguage(undefined, rawRequest)
}

/**
 * Detect language for raw HTTP response text (status + headers + body).
 * Always returns 'http' for raw HTTP responses so that the custom Monarch
 * tokenizer handles both header and body highlighting correctly.
 */
export function detectRawResponseLanguage(rawResponse: string): string {
  if (!rawResponse) return 'plaintext'
  if (isRawHttp(rawResponse)) return 'http'
  // Not raw HTTP — detect body language for standalone body display
  return detectBodyLanguage(undefined, rawResponse)
}

function isRawHttp(text: string): boolean {
  const firstLine = text.split(/\r?\n/)[0] ?? ''
  return /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s/.test(firstLine) ||
    /^HTTP\/[\d.]+\s/.test(firstLine)
}

/**
 * Extract Content-Type value from raw HTTP headers string.
 * Works with both \r\n and \n line endings and Record<string, string[]> header maps.
 */
export function extractContentType(headers: string): string | undefined {
  const match = headers.match(/^content-type:\s*(.+)$/im)
  return match?.[1]?.trim()
}

/**
 * Extract Content-Type from a headers map (Record<string, string[]>).
 */
export function extractContentTypeFromMap(headers: Record<string, string[]> | undefined): string | undefined {
  if (!headers) return undefined
  for (const [key, vals] of Object.entries(headers)) {
    if (key.toLowerCase() === 'content-type' && vals && vals.length > 0) {
      return vals[0]
    }
  }
  return undefined
}
