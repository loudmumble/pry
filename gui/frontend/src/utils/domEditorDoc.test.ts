import { describe, it, expect } from 'vitest'
import { buildEditorDoc, EDITOR_FRAME_SANDBOX, assetUrl, rewriteSrcset, rewriteCssText, editorCsp, assetPrefix } from './domEditorDoc'

const opts = { assetBase: '/__pry/dom/tok/', appOrigin: 'wails://wails' }
const P = assetPrefix(opts)
const enc = (u: string) => P + encodeURIComponent(u)

describe('buildEditorDoc', () => {
  it('puts CSP, base and scripts first in head, before a page CSP meta', () => {
    const out = buildEditorDoc('<html><head><meta http-equiv="Content-Security-Policy" content="script-src none"></head><body>x</body></html>', 'https://a.test/p/', 'INSPECT()', opts)
    const page = out.indexOf('script-src none')
    expect(out.indexOf('<meta http-equiv="Content-Security-Policy" content="default-src wails://wails') < page).toBe(true)
    expect(out.indexOf('<base href="https://a.test/p/">') < page).toBe(true)
    expect(out.indexOf('INSPECT()') < page).toBe(true)
    expect(out.indexOf('XMLHttpRequest.prototype.open') < page).toBe(true)
  })
  it('adds a head when the page has none', () => {
    expect(buildEditorDoc('<html><body>x</body></html>', 'https://a.test/', 'I()').includes('<html><head><base')).toBe(true)
    expect(buildEditorDoc('hello', 'https://a.test/', 'I()').startsWith('<!DOCTYPE html><html><head><base')).toBe(true)
  })
  it('escapes the base URL and cannot be broken out of', () => {
    const out = buildEditorDoc('<head></head>', 'https://a.test/"><script>alert(1)</script>', 'x("</script>")')
    expect(out.includes('"><script>alert(1)')).toBe(false)
    expect(out.includes('x("<\\/script>")')).toBe(true)
  })
  it('never grants the app origin', () => {
    expect(EDITOR_FRAME_SANDBOX.includes('allow-same-origin')).toBe(false)
    expect(EDITOR_FRAME_SANDBOX.includes('allow-popups')).toBe(false)
  })
})

describe('asset rewriting', () => {
  it('routes http(s) references through the asset route', () => {
    expect(assetUrl(P, '../img/a.png', 'https://a.test/x/y.html')).toBe(enc('https://a.test/img/a.png'))
    expect(assetUrl(P, '//cdn.test/a.js', 'https://a.test/')).toBe(enc('https://cdn.test/a.js'))
  })
  it('leaves data:, blob:, fragments, javascript: and already-routed URLs alone', () => {
    for (const r of ['data:image/png;base64,AA', 'blob:https://a.test/1', '#top', 'javascript:void(0)', '', enc('https://a.test/')]) {
      expect(assetUrl(P, r, 'https://a.test/')).toBe(null)
    }
  })
  it('rewrites every srcset candidate and keeps descriptors', () => {
    expect(rewriteSrcset('a.png 1x, b.png 2x', P, 'https://a.test/')).toBe(`${enc('https://a.test/a.png')} 1x,${' ' + enc('https://a.test/b.png')} 2x`)
  })
  it('rewrites CSS url() and @import', () => {
    const out = rewriteCssText(`b{background:url('i.png')} @import "m.css"; c{x:url(data:x)}`, P, 'https://a.test/s/')
    expect(out.includes(`url("${enc('https://a.test/s/i.png')}")`)).toBe(true)
    expect(out.includes(`@import "${enc('https://a.test/s/m.css')}"`)).toBe(true)
    expect(out.includes('url(data:x)')).toBe(true)
  })
  it('CSP confines network loads to the app origin and blocks direct form posts', () => {
    const csp = editorCsp('wails://wails')
    expect(csp.includes('default-src wails://wails data: blob:')).toBe(true)
    expect(csp.includes('connect-src wails://wails;')).toBe(true)
    expect(csp.includes("form-action 'none'")).toBe(true)
    expect(/https?:/.test(csp)).toBe(false)
  })
})
