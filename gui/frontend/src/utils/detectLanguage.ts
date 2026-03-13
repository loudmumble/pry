/**
 * Detect Monaco editor language from Content-Type header or body sniffing.
 */
export function detectBodyLanguage(contentType?: string, body?: string): string {
  // Check Content-Type header
  if (contentType) {
    const ct = contentType.toLowerCase()
    if (ct.includes('json')) return 'json'
    if (ct.includes('html')) return 'html'
    if (ct.includes('xml')) return 'xml'
    if (ct.includes('javascript') || ct.includes('ecmascript')) return 'javascript'
    if (ct.includes('css')) return 'css'
    if (ct.includes('yaml') || ct.includes('yml')) return 'yaml'
  }
  // Sniff body content
  if (body) {
    const trimmed = body.trimStart()
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json'
    if (trimmed.startsWith('<!') || trimmed.startsWith('<html') || trimmed.startsWith('<HTML')) return 'html'
    if (trimmed.startsWith('<?xml') || trimmed.startsWith('<')) return 'xml'
  }
  return 'plaintext'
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
