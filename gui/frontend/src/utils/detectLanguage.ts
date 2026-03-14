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
 * Extracts Content-Type from request headers, then detects body language.
 * Returns body language if body exists, otherwise 'plaintext'.
 */
export function detectRawRequestLanguage(rawRequest: string): string {
  if (!rawRequest) return 'plaintext'
  const headerEnd = rawRequest.indexOf('\r\n\r\n')
  const headerEndAlt = rawRequest.indexOf('\n\n')
  const splitIdx = headerEnd !== -1 ? headerEnd : headerEndAlt
  if (splitIdx === -1) return isRawHttp(rawRequest) ? 'http' : 'plaintext'
  const headerSection = rawRequest.substring(0, splitIdx)
  const bodySection = rawRequest.substring(splitIdx).replace(/^[\r\n]+/, '')
  if (!bodySection) return 'http'
  const ct = extractContentType(headerSection)
  const bodyLang = detectBodyLanguage(ct, bodySection)
  return bodyLang === 'plaintext' ? 'http' : bodyLang
}

/**
 * Detect language for raw HTTP response text (status + headers + body).
 * Extracts Content-Type from response headers, then detects body language.
 */
export function detectRawResponseLanguage(rawResponse: string): string {
  if (!rawResponse) return 'plaintext'
  const headerEnd = rawResponse.indexOf('\r\n\r\n')
  const headerEndAlt = rawResponse.indexOf('\n\n')
  const splitIdx = headerEnd !== -1 ? headerEnd : headerEndAlt
  if (splitIdx === -1) return isRawHttp(rawResponse) ? 'http' : 'plaintext'
  const headerSection = rawResponse.substring(0, splitIdx)
  const bodySection = rawResponse.substring(splitIdx).replace(/^[\r\n]+/, '')
  if (!bodySection) return 'http'
  const ct = extractContentType(headerSection)
  const bodyLang = detectBodyLanguage(ct, bodySection)
  return bodyLang === 'plaintext' ? 'http' : bodyLang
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
