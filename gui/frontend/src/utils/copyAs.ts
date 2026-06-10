/**
 * Shared copy-as helpers for generating CLI/code snippets from HTTP request data.
 * Used across all context menus (Intercept, Repeater, Intruder, HTTP History).
 */

interface CopyParams {
  method: string
  url: string
  headers?: Record<string, string[]>
  body?: string
}

/** Parse raw HTTP request into structured CopyParams */
export function parseRawRequest(raw: string, fallbackUrl?: string, fallbackScheme?: string): CopyParams {
  const headerEndRN = raw.indexOf('\r\n\r\n')
  const headerEndN = raw.indexOf('\n\n')
  
  let headerEnd = -1
  let bodyStart = -1
  if (headerEndRN !== -1 && (headerEndN === -1 || headerEndRN < headerEndN)) {
    headerEnd = headerEndRN
    bodyStart = headerEndRN + 4
  } else if (headerEndN !== -1) {
    headerEnd = headerEndN
    bodyStart = headerEndN + 2
  }

  const headerRaw = headerEnd !== -1 ? raw.substring(0, headerEnd) : raw
  const body = bodyStart !== -1 ? raw.substring(bodyStart) : ''

  const lines = headerRaw.split(/\r?\n/)
  const firstLine = lines[0] || ''
  const parts = firstLine.split(' ')
  const method = parts[0] || 'GET'
  const path = parts[1] || '/'

  const headers: Record<string, string[]> = {}
  let host = ''

  for (let i = 1; i < lines.length; i++) {
    const colonIdx = lines[i].indexOf(':')
    if (colonIdx > 0) {
      const key = lines[i].substring(0, colonIdx).trim()
      const value = lines[i].substring(colonIdx + 1).trim()
      if (!headers[key]) headers[key] = []
      headers[key].push(value)
      if (key.toLowerCase() === 'host') {
        host = value
      }
    }
  }

  const url = fallbackUrl || (host ? `${fallbackScheme ?? 'http'}://${host}${path}` : path)

  return { method, url, headers, body }
}

/** Parse raw HTTP response into structured params */
export function parseRawResponse(raw: string) {
  const headerEndRN = raw.indexOf('\r\n\r\n')
  const headerEndN = raw.indexOf('\n\n')
  
  let headerEnd = -1
  let bodyStart = -1
  if (headerEndRN !== -1 && (headerEndN === -1 || headerEndRN < headerEndN)) {
    headerEnd = headerEndRN
    bodyStart = headerEndRN + 4
  } else if (headerEndN !== -1) {
    headerEnd = headerEndN
    bodyStart = headerEndN + 2
  }

  const headerRaw = headerEnd !== -1 ? raw.substring(0, headerEnd) : raw
  const body = bodyStart !== -1 ? raw.substring(bodyStart) : ''

  const lines = headerRaw.split(/\r?\n/)
  const firstLine = lines[0] || ''
  
  const headers: Record<string, string[]> = {}

  for (let i = 1; i < lines.length; i++) {
    const colonIdx = lines[i].indexOf(':')
    if (colonIdx > 0) {
      const key = lines[i].substring(0, colonIdx).trim()
      const value = lines[i].substring(colonIdx + 1).trim()
      if (!headers[key]) headers[key] = []
      headers[key].push(value)
    }
  }

  return { statusLine: firstLine, headers, body }
}

/** Extract the header lines from a raw HTTP message (request or response).
 *  Uses indexOf-based boundary detection to avoid truncating bodies with blank lines. */
export function getHeaderLines(raw: string): string {
  const headerEndRN = raw.indexOf('\r\n\r\n')
  const headerEndN = raw.indexOf('\n\n')
  let headerEnd = -1
  if (headerEndRN !== -1 && (headerEndN === -1 || headerEndRN < headerEndN)) {
    headerEnd = headerEndRN
  } else if (headerEndN !== -1) {
    headerEnd = headerEndN
  }
  const headerRaw = headerEnd !== -1 ? raw.substring(0, headerEnd) : raw
  return headerRaw.split(/\r?\n/).join('\n')
}

export function copyAsCurl(method: string, url: string, headers?: Record<string, string[]>, body?: string): string {
  const parts: string[] = [`curl -X ${method}`]

  if (headers) {
    for (const [key, values] of Object.entries(headers)) {
      for (const value of (values || [])) {
        parts.push(`-H '${key}: ${value}'`)
      }
    }
  }

  if (body && body.trim()) {
    parts.push(`-d '${body.replace(/'/g, "'\\''")}'`)
  }

  parts.push(`'${url}'`)
  return parts.join(' \\\n  ')
}

export function copyAsFetch(method: string, url: string, headers?: Record<string, string[]>, body?: string): string {
  const opts: string[] = [`  method: "${method}"`]

  if (headers && Object.keys(headers).length > 0) {
    const hdrLines: string[] = []
    Object.entries(headers).forEach(([k, values]) => {
      (values || []).forEach(v => {
        hdrLines.push(`    "${k}": "${v}"`)
      })
    })
    opts.push(`  headers: {\n${hdrLines.join(',\n')}\n  }`)
  }

  if (body && body.trim()) {
    opts.push(`  body: ${JSON.stringify(body)}`)
  }

  return `fetch("${url}", {\n${opts.join(',\n')}\n})\n.then(r => r.text())\n.then(console.log)`
}

export function copyAsWget(url: string, headers?: Record<string, string[]>): string {
  const parts: string[] = ['wget']

  if (headers) {
    for (const [key, values] of Object.entries(headers)) {
      for (const value of (values || [])) {
        parts.push(`--header='${key}: ${value}'`)
      }
    }
  }

  parts.push(`'${url}'`)
  return parts.join(' \\\n  ')
}

export function copyAsPowershell(method: string, url: string, headers?: Record<string, string[]>, body?: string): string {
  const lines: string[] = []

  if (headers && Object.keys(headers).length > 0) {
    lines.push('$headers = @{')
    for (const [key, values] of Object.entries(headers)) {
      // PowerShell hashtables don't support duplicate keys easily, 
      // but usually we can join them with a comma or just use the last one.
      // For accuracy, we'll just pick the first one or join them if it's common.
      const value = (values || []).join(', ')
      lines.push(`    "${key}" = "${value}"`)
    }
    lines.push('}')
  }

  if (body && body.trim()) {
    lines.push(`$body = '${body.replace(/'/g, "''")}'`)
    lines.push(
      `Invoke-WebRequest -Uri "${url}" -Method ${method}${headers && Object.keys(headers).length > 0 ? ' -Headers $headers' : ''} -Body $body`
    )
  } else {
    lines.push(
      `Invoke-WebRequest -Uri "${url}" -Method ${method}${headers && Object.keys(headers).length > 0 ? ' -Headers $headers' : ''}`
    )
  }

  return lines.join('\n')
}

export function copyAsPython(method: string, url: string, headers?: Record<string, string[]>, body?: string): string {
  const lines: string[] = ['import requests', '']

  const methodLower = method.toLowerCase()
  const args: string[] = [`"${url}"`]

  if (headers && Object.keys(headers).length > 0) {
    args.push(`headers=${JSON.stringify(headers, null, 4)}`)
  }

  if (body && body.trim()) {
    args.push(`data=${JSON.stringify(body)}`)
  }

  lines.push(`response = requests.${methodLower}(${args.join(', ')})`)
  lines.push('print(response.status_code)')
  lines.push('print(response.text)')

  return lines.join('\n')
}

export function copyAsFfuf(url: string): string {
  // Replace path with FUZZ placeholder
  const fuzzUrl = url.replace(/\/[^/]*$/, '/FUZZ')
  return `ffuf -u '${fuzzUrl}' -w /path/to/wordlist.txt -mc 200,301,302,403`
}

export function copyAsGobuster(url: string): string {
  return `gobuster dir -u '${url}' -w /path/to/wordlist.txt -t 50 -o results.txt`
}

export function copyAsSqlmap(url: string): string {
  return `sqlmap -u '${url}' --batch --level=3 --risk=2`
}

/** Write text to clipboard with a fallback */
export function copyAsDirsearch(url: string): string {
  try {
    const parsed = new URL(url)
    return `dirsearch -u ${parsed.origin} -e php,asp,aspx,jsp,html,js`
  } catch {
    return `dirsearch -u ${url} -e php,asp,aspx,jsp,html,js`
  }
}

export function writeClipboard(text: string): void {
  void navigator.clipboard.writeText(text)
}

/** Extract URL from a raw request string */
export function extractUrlFromRaw(raw: string, scheme?: string): string {
  const match = raw.match(/(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(\S+)/)
  const path = match?.[1] || '/'
  const hostMatch = raw.match(/^Host:\s*(.+)$/im)
  const host = hostMatch?.[1]?.trim() || ''
  const proto = scheme || (host.endsWith(':443') ? 'https' : 'http')
  return host ? `${proto}://${host}${path}` : path
}

/** Change HTTP method in a raw request string */
export function changeMethodInRaw(raw: string, newMethod: string): string {
  return raw.replace(/^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s/, `${newMethod} `)
}

/** Update the URL (scheme+host+path) in a raw HTTP request string.
 *  Rewrites the request line path and the Host header to match the new URL. */
export function updateUrlInRaw(raw: string, newUrl: string): string {
  let parsed: URL
  try {
    parsed = new URL(newUrl)
  } catch {
    return raw
  }
  const newPath = parsed.pathname + parsed.search
  const newHost = parsed.host

  // Detect the dominant line separator from the raw text itself, independent of
  // whether a header/body boundary is present. Tying it to boundary detection
  // (the old behaviour) silently rewrote \n requests to \r\n on every keystroke.
  const sep = raw.includes('\r\n') ? '\r\n' : '\n'

  const headerEndRN = raw.indexOf('\r\n\r\n')
  const headerEndN = raw.indexOf('\n\n')
  let headerEnd = -1
  let bodyStart = -1
  if (headerEndRN !== -1 && (headerEndN === -1 || headerEndRN < headerEndN)) {
    headerEnd = headerEndRN
    bodyStart = headerEndRN + 4
  } else if (headerEndN !== -1) {
    headerEnd = headerEndN
    bodyStart = headerEndN + 2
  }

  const headerSection = headerEnd !== -1 ? raw.substring(0, headerEnd) : raw
  const body = bodyStart !== -1 ? raw.substring(bodyStart) : ''
  const lines = headerSection.split(/\r?\n/)

  if (lines.length > 0) {
    const parts = lines[0].split(' ')
    if (parts.length >= 3) {
      parts[1] = newPath
    } else if (parts.length === 2) {
      parts[1] = newPath
    }
    lines[0] = parts.join(' ')
  }

  let hostFound = false
  for (let i = 1; i < lines.length; i++) {
    const colonIdx = lines[i].indexOf(':')
    if (colonIdx > 0) {
      const key = lines[i].substring(0, colonIdx).trim()
      if (key.toLowerCase() === 'host') {
        lines[i] = `Host: ${newHost}`
        hostFound = true
        break
      }
    }
  }
  if (!hostFound && lines.length > 1) {
    lines.splice(1, 0, `Host: ${newHost}`)
  }

  const newHeaders = lines.join(sep)
  // Preserve the original message shape: only re-emit the header/body separator
  // when the original actually had one. Appending it unconditionally injected a
  // spurious blank-line terminator into requests that had no body section.
  if (bodyStart === -1) {
    return newHeaders
  }
  return newHeaders + sep + sep + body
}
