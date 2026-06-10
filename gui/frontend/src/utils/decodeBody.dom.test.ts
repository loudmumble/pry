// @vitest-environment jsdom
// formatHTML uses DOMParser, so these run in jsdom rather than the node env.
import { describe, it, expect } from 'vitest'
import { formatHTML, isHtmlResponse } from './decodeBody'

describe('formatHTML', () => {
  it('preserves nested inline elements (does not flatten to textContent)', () => {
    const out = formatHTML('<p>text <strong>bold <em>both</em></strong> end</p>')
    expect(out).toContain('<em>both</em>')
    expect(out).toContain('<strong>bold <em>both</em></strong>')
  })

  it('re-escapes text content so output stays valid HTML', () => {
    const out = formatHTML('<p>5 &lt; 10 &amp; 20 &gt; 15</p>')
    expect(out).toContain('5 &lt; 10 &amp; 20 &gt; 15')
    expect(out).not.toContain('5 < 10')
  })

  it('escapes attribute values', () => {
    const out = formatHTML('<a href="?a=1&amp;b=2" title="x &quot;y&quot;">l</a>')
    expect(out).toContain('href="?a=1&amp;b=2"')
    expect(out).toContain('&quot;')
  })

  it('indents nested block structure', () => {
    const out = formatHTML('<div><p>hi</p></div>')
    expect(out).toContain('<div>')
    expect(out).toMatch(/\n\s+<p>hi<\/p>/)
  })
})

describe('isHtmlResponse', () => {
  it('uses Content-Type when present (authoritative)', () => {
    expect(isHtmlResponse('<div>frag</div>', 'text/html; charset=utf-8')).toBe(true)
    expect(isHtmlResponse('<html></html>', 'application/json')).toBe(false)
  })

  it('detects HTML fragments and leading-comment docs via content-type', () => {
    expect(isHtmlResponse('<!-- c -->\n<!DOCTYPE html><html></html>', 'text/html')).toBe(true)
    expect(isHtmlResponse('<table><tr><td>x</td></tr></table>', 'text/html')).toBe(true)
  })

  it('falls back to prefix sniffing only when no content-type', () => {
    expect(isHtmlResponse('  <!DOCTYPE html><html></html>')).toBe(true)
    expect(isHtmlResponse('plain text')).toBe(false)
  })
})
