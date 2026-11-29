// Builds the srcdoc the DOM Editor renders.
//
// The page is fetched through Pry's proxy, and so is everything it loads:
//   * static references (src, srcset, poster, <link href>, <object data>,
//     inline style url(...), <style> blocks) are rewritten to the app's asset
//     route, which requests them through the proxy;
//   * a shim installed before any page script rewrites URLs the page builds at
//     run time (fetch, XMLHttpRequest, EventSource, sendBeacon, src/href
//     setters, setAttribute, and markup inserted later);
//   * a Content-Security-Policy placed first in <head> only allows loads from
//     the asset route (plus data: and blob:), so anything both of those miss
//     is blocked instead of being fetched around the proxy.
// Links and form submissions are handed to the editor, which loads the next
// page the same way.
//
// The frame is sandboxed without allow-same-origin, so the page gets an
// opaque origin and cannot reach the application; the inspector talks to the
// editor only through postMessage.

function escAttr(v: string): string {
  return v.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

// A script body must not contain "</script" or the HTML parser ends it early.
function safeScript(js: string): string {
  return js.replace(/<\/(script)/gi, '<\\/$1')
}

/** Absolute URL of a reference through the asset route, or null to leave it. */
export function assetUrl(prefix: string, ref: string | null | undefined, base: string): string | null {
  if (ref == null) return null
  const s = ref.trim()
  if (!s || s.startsWith('#')) return null
  let abs: URL
  try {
    abs = new URL(s, base)
  } catch {
    return null
  }
  if (abs.protocol !== 'http:' && abs.protocol !== 'https:') return null
  if (abs.href.startsWith(prefix)) return null
  return prefix + encodeURIComponent(abs.href)
}

export function rewriteSrcset(value: string, prefix: string, base: string): string {
  return value
    .split(',')
    .map((part) => {
      const m = /^(\s*)(\S+)(.*)$/.exec(part)
      if (!m) return part
      const u = assetUrl(prefix, m[2], base)
      return u ? m[1] + u + m[3] : part
    })
    .join(',')
}

export function rewriteCssText(css: string, prefix: string, base: string): string {
  return css
    .replace(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^'")\s]*))\s*\)/gi, (m, a, b, c) => {
      const u = assetUrl(prefix, (a ?? '') + (b ?? '') + (c ?? ''), base)
      return u ? `url("${u}")` : m
    })
    .replace(/@import\s+(?:"([^"]*)"|'([^']*)')/gi, (m, a, b) => {
      const u = assetUrl(prefix, (a ?? '') + (b ?? ''), base)
      return u ? `@import "${u}"` : m
    })
}

// Attributes that make the page load something, by element.
const SRC_TAGS = 'img,script,iframe,frame,embed,source,track,audio,video,input'
const ASSET_ATTRS: Array<[selector: string, attr: string]> = [
  [SRC_TAGS.split(',').map((t) => `${t}[src]`).join(','), 'src'],
  ['link[href]', 'href'],
  ['object[data]', 'data'],
  ['video[poster]', 'poster'],
  ['[background]', 'background'],
  ['image[href],use[href]', 'href'],
  ['image[xlink\\:href],use[xlink\\:href]', 'xlink:href'],
]

/** Rewrites a parsed document in place; returns the effective base URL. */
export function rewriteDocument(doc: Document, prefix: string, pageUrl: string): string {
  // Honour the page's own <base>, then drop it: ours is inserted first.
  let base = pageUrl
  const ownBase = doc.querySelector('base[href]')
  if (ownBase) {
    try { base = new URL(ownBase.getAttribute('href') || '', pageUrl).href } catch { /* keep page URL */ }
  }
  doc.querySelectorAll('base').forEach((b) => b.remove())

  for (const [selector, attr] of ASSET_ATTRS) {
    doc.querySelectorAll(selector).forEach((el) => {
      const u = assetUrl(prefix, el.getAttribute(attr), base)
      if (u) el.setAttribute(attr, u)
    })
  }
  doc.querySelectorAll('img[srcset],source[srcset]').forEach((el) => {
    el.setAttribute('srcset', rewriteSrcset(el.getAttribute('srcset') || '', prefix, base))
  })
  // Integrity hashes no longer match once the URL changes origin, and some
  // servers' CORS answers would not reach the frame anyway.
  doc.querySelectorAll('[integrity]').forEach((el) => el.removeAttribute('integrity'))
  doc.querySelectorAll('[style]').forEach((el) => {
    el.setAttribute('style', rewriteCssText(el.getAttribute('style') || '', prefix, base))
  })
  doc.querySelectorAll('style').forEach((el) => {
    el.textContent = rewriteCssText(el.textContent || '', prefix, base)
  })
  // A meta refresh would navigate the frame directly; hand it to the editor.
  doc.querySelectorAll('meta[http-equiv]').forEach((el) => {
    if ((el.getAttribute('http-equiv') || '').toLowerCase() === 'refresh') el.remove()
  })
  return base
}

/** CSP that confines every load to the asset route on the app's origin. */
export function editorCsp(appOrigin: string, assetBase?: string): string {
  const originRoute = assetBase ? `${appOrigin}${assetBase}` : appOrigin
  const src = `${originRoute} data: blob:`
  return [
    `default-src ${src}`,
    `script-src ${src} 'unsafe-inline' 'unsafe-eval'`,
    `style-src ${src} 'unsafe-inline'`,
    `img-src ${src}`,
    `font-src ${src}`,
    `media-src ${src}`,
    `connect-src ${originRoute}`,
    `frame-src ${originRoute} data: blob: about:`,
    `worker-src ${src}`,
    `form-action 'none'`,
  ].join('; ')
}

// Installed before any page script runs.
function shimScript(prefix: string): string {
  return `(function(){
var P=${JSON.stringify(prefix)};
function conv(u){try{if(u==null)return u;var s=String(u).trim();if(!s||s.charAt(0)==='#')return u;var a=new URL(s,document.baseURI);if(a.protocol!=='http:'&&a.protocol!=='https:')return u;if(a.href.indexOf(P)===0)return u;return P+encodeURIComponent(a.href);}catch(e){return u;}}
function convSet(v){return String(v).split(',').map(function(p){var m=/^(\\s*)(\\S+)(.*)$/.exec(p);return m?m[1]+conv(m[2])+m[3]:p;}).join(',');}
var of=window.fetch;if(of){window.fetch=function(i,o){try{if(typeof Request!=='undefined'&&i instanceof Request){i=new Request(conv(i.url),i);}else{i=conv(i);}}catch(e){}return of.call(this,i,o);};}
var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=conv(u);return xo.apply(this,arguments);};
if(window.EventSource){var ES=window.EventSource;window.EventSource=function(u,c){return new ES(conv(u),c);};window.EventSource.prototype=ES.prototype;}
if(navigator.sendBeacon){var sb=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){return sb(conv(u),d);};}
var props=[['HTMLImageElement','src'],['HTMLImageElement','srcset',1],['HTMLScriptElement','src'],['HTMLIFrameElement','src'],['HTMLFrameElement','src'],['HTMLEmbedElement','src'],['HTMLSourceElement','src'],['HTMLSourceElement','srcset',1],['HTMLTrackElement','src'],['HTMLMediaElement','src'],['HTMLInputElement','src'],['HTMLLinkElement','href'],['HTMLObjectElement','data'],['HTMLVideoElement','poster']];
props.forEach(function(p){var C=window[p[0]];if(!C)return;var d=Object.getOwnPropertyDescriptor(C.prototype,p[1]);if(!d||!d.set)return;Object.defineProperty(C.prototype,p[1],{configurable:true,enumerable:d.enumerable,get:d.get,set:function(v){d.set.call(this,p[2]?convSet(v):conv(v));}});});
var LINKY={src:1,poster:1,data:1,background:1};
function attrNeeds(el,n){n=n.toLowerCase();if(n==='srcset')return 2;if(LINKY[n])return 1;if((n==='href'||n==='xlink:href')&&/^(link|image|use)$/i.test(el.tagName))return 1;return 0;}
var sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){var k=attrNeeds(this,String(n));if(k===2)v=convSet(v);else if(k===1)v=conv(v);return sa.call(this,n,v);};
function fix(el){if(!el||el.nodeType!==1)return;['src','poster','data','background','href','xlink:href','srcset'].forEach(function(n){if(!el.hasAttribute||!el.hasAttribute(n))return;var k=attrNeeds(el,n);if(!k)return;var v=el.getAttribute(n);var w=k===2?convSet(v):conv(v);if(w!==v)sa.call(el,n,w);});if(el.removeAttribute&&el.hasAttribute('integrity'))el.removeAttribute('integrity');}
new MutationObserver(function(ms){ms.forEach(function(m){m.addedNodes.forEach(function(n){fix(n);if(n.querySelectorAll)n.querySelectorAll('*').forEach(fix);});});}).observe(document.documentElement,{childList:true,subtree:true});
})();`
}

export interface AssetOptions {
  /** Path of the asset session, e.g. "/__pry/dom/<token>/". */
  assetBase: string
  /** The application's origin (window.location.origin). */
  appOrigin: string
}

export function assetPrefix(opts: AssetOptions): string {
  return opts.appOrigin + opts.assetBase + 'fetch?u='
}

/** Parses the page, rewrites its asset URLs, and serializes it again. */
export function proxyPageAssets(html: string, pageUrl: string, opts: AssetOptions): { html: string; base: string } {
  const doc = new DOMParser().parseFromString(html, 'text/html')
  const base = rewriteDocument(doc, assetPrefix(opts), pageUrl)
  const doctype = doc.doctype ? `<!DOCTYPE ${doc.doctype.name}>` : '<!DOCTYPE html>'
  return { html: doctype + doc.documentElement.outerHTML, base }
}

/**
 * Inserts the editor's boot block first in <head>: the CSP (when assets are
 * proxied), a <base> for links the page builds, the asset shim, and the
 * inspector — ahead of anything the page declares.
 */
export function buildEditorDoc(html: string, baseUrl: string, inspector: string, opts?: AssetOptions): string {
  let boot = ''
  if (opts) {
    boot += `<meta data-pry-csp="1" http-equiv="Content-Security-Policy" content="${escAttr(editorCsp(opts.appOrigin, opts.assetBase))}">`
  }
  boot += `<base href="${escAttr(baseUrl)}">`
  if (opts) {
    boot += `<script>${safeScript(shimScript(assetPrefix(opts)))}</script>`
  }
  boot +=
    `<script>(function(){var run=function(){${safeScript(inspector)}};` +
    `if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',run)}else{run()}})();</script>`
  const head = /<head(\s[^>]*)?>/i.exec(html)
  if (head) {
    const at = head.index + head[0].length
    return html.slice(0, at) + boot + html.slice(at)
  }
  const htmlTag = /<html(\s[^>]*)?>/i.exec(html)
  if (htmlTag) {
    const at = htmlTag.index + htmlTag[0].length
    return html.slice(0, at) + '<head>' + boot + '</head>' + html.slice(at)
  }
  return '<!DOCTYPE html><html><head>' + boot + '</head><body>' + html + '</body></html>'
}

// Sandbox for the editor frame: scripts and forms run (submissions are handed
// to the editor), but never with the application's origin. Popups are not
// allowed: a new window would load outside the proxy.
export const EDITOR_FRAME_SANDBOX = 'allow-scripts allow-forms allow-modals'
