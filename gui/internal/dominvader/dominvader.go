// Package dominvader implements a DOM Invader-style headless DOM-XSS detector:
// it injects unique canaries into controllable sources (location.hash, a query
// param, window.name), loads the page in a real headless browser with the
// dangerous DOM sinks instrumented, and reports every source→sink flow it
// observes (innerHTML, document.write, eval, setTimeout(string), etc.).
package dominvader

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// Hit is one observed source→sink flow.
type Hit struct {
	Sink   string `json:"sink"`
	Source string `json:"source"`
}

// Result is the outcome of a DOM Invader scan.
type Result struct {
	URL    string `json:"url"`
	Canary string `json:"canary"`
	Hits   []Hit  `json:"hits"`
}

// canary tokens, one per source so a hit can be attributed to its source.
const (
	hashCanary  = "diHASHxss9"
	queryCanary = "diQUERYxss9"
	nameCanary  = "diNAMExss9"
)

// instrumentationJS hooks the dangerous DOM sinks and records when any source
// canary reaches one. It runs before page scripts (EvalOnNewDocument).
const instrumentationJS = `
(function () {
  var SRC = { "` + hashCanary + `": "location.hash", "` + queryCanary + `": "query", "` + nameCanary + `": "window.name" };
  window.__domInvaderHits = [];
  function record(sink, source) {
    window.__domInvaderHits.push({ sink: sink, source: source });
  }
  function check(sink, val) {
    if (typeof val !== "string") return;
    for (var c in SRC) { if (val.indexOf(c) !== -1) record(sink, SRC[c]); }
  }
  try { window.name = "` + nameCanary + `"; } catch (e) {}
  ["innerHTML", "outerHTML"].forEach(function (prop) {
    var d = Object.getOwnPropertyDescriptor(Element.prototype, prop);
    if (d && d.set) {
      Object.defineProperty(Element.prototype, prop, {
        configurable: true, get: d.get,
        set: function (v) { check(prop, v); return d.set.call(this, v); }
      });
    }
  });
  var iah = Element.prototype.insertAdjacentHTML;
  if (iah) Element.prototype.insertAdjacentHTML = function (p, s) { check("insertAdjacentHTML", s); return iah.apply(this, arguments); };
  var dw = document.write;
  document.write = function (s) { check("document.write", s); return dw.apply(document, arguments); };
  var _eval = window.eval;
  window.eval = function (s) { check("eval", s); return _eval.call(window, s); };
  ["setTimeout", "setInterval"].forEach(function (fn) {
    var orig = window[fn];
    window[fn] = function (h) { if (typeof h === "string") check(fn, h); return orig.apply(window, arguments); };
  });
})();
`

// Scan loads targetURL with canaries injected into its sources and returns the
// observed DOM-XSS source→sink flows. chromePath may be "" to auto-detect.
func Scan(ctx context.Context, targetURL, chromePath string, timeout time.Duration) (*Result, error) {
	if targetURL == "" {
		return nil, fmt.Errorf("target URL is required")
	}
	parsedURL, uerr := url.Parse(strings.TrimSpace(targetURL))
	if uerr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, fmt.Errorf("target URL must be an http:// or https:// URL")
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if chromePath == "" {
		if p, ok := launcher.LookPath(); ok {
			chromePath = p
		} else {
			return nil, fmt.Errorf("chromium/chrome not found (install chromium for DOM Invader)")
		}
	}

	l := launcher.New().Bin(chromePath).Headless(true)
	if os.Getenv("PRY_CHROMIUM_NO_SANDBOX") == "1" {
		l = l.NoSandbox(true)
	}
	controlURL, err := l.Launch()
	if err != nil {
		return nil, fmt.Errorf("launch chrome: %w", err)
	}
	defer l.Cleanup()

	browser := rod.New().ControlURL(controlURL)
	if err := browser.Connect(); err != nil {
		return nil, fmt.Errorf("connect to chrome: %w", err)
	}
	defer browser.Close()

	page, err := browser.Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, fmt.Errorf("create page: %w", err)
	}
	page = page.Context(ctx)

	// Instrument sinks before any page script runs.
	if _, err := page.EvalOnNewDocument(instrumentationJS); err != nil {
		return nil, fmt.Errorf("inject instrumentation: %w", err)
	}

	if err := page.Navigate(injectCanaries(targetURL)); err != nil {
		return nil, fmt.Errorf("navigate: %w", err)
	}
	_ = page.WaitLoad()
	// Let async sink writes (timers, framework hydration) settle.
	select {
	case <-time.After(750 * time.Millisecond):
	case <-ctx.Done():
	}

	obj, err := page.Eval(`() => JSON.stringify(window.__domInvaderHits || [])`)
	if err != nil {
		return nil, fmt.Errorf("read hits: %w", err)
	}

	hits := dedupHits(parseHits(obj.Value.Str()))
	return &Result{URL: targetURL, Canary: hashCanary, Hits: hits}, nil
}

// injectCanaries appends the query + hash canaries to the URL. The name canary
// is set by the instrumentation script.
func injectCanaries(target string) string {
	u := target
	if strings.Contains(u, "#") {
		u = u[:strings.Index(u, "#")]
	}
	if strings.Contains(u, "?") {
		u += "&__di=" + queryCanary
	} else {
		u += "?__di=" + queryCanary
	}
	return u + "#" + hashCanary
}

func parseHits(jsonStr string) []Hit {
	// Minimal, dependency-free parse of [{"sink":"..","source":".."}].
	var hits []Hit
	s := strings.TrimSpace(jsonStr)
	if len(s) < 2 {
		return hits
	}
	for _, part := range strings.Split(s, "},{") {
		sink := extractField(part, "sink")
		source := extractField(part, "source")
		if sink != "" {
			hits = append(hits, Hit{Sink: sink, Source: source})
		}
	}
	return hits
}

func extractField(s, field string) string {
	key := `"` + field + `":"`
	i := strings.Index(s, key)
	if i == -1 {
		return ""
	}
	rest := s[i+len(key):]
	j := strings.Index(rest, `"`)
	if j == -1 {
		return rest
	}
	return rest[:j]
}

func dedupHits(in []Hit) []Hit {
	seen := map[string]bool{}
	out := []Hit{}
	for _, h := range in {
		k := h.Sink + "|" + h.Source
		if !seen[k] {
			seen[k] = true
			out = append(out, h)
		}
	}
	return out
}
