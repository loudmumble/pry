package main

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/loudmumble/pry/pkg/crawler"
	"github.com/loudmumble/pry/pkg/proxy"
	"golang.org/x/net/html"
)

// DiscoveredAssets summarizes passively harvested endpoints, parameter names,
// and JS secrets/sinks for a host (or all hosts when host == "").
type DiscoveredAssets struct {
	Host      string              `json:"host"`
	Endpoints []string            `json:"endpoints"`
	Params    []string            `json:"params"`
	Secrets   []crawler.JSFinding `json:"secrets"`
}

type hostAssets struct {
	endpoints map[string]struct{}
	params    map[string]struct{}
	secrets   []crawler.JSFinding
	secretKey map[string]bool
}

// PassiveDiscoveryStore passively harvests API endpoints, hidden parameter
// names (from JSON bodies, form bodies, query strings, and HTML form inputs),
// and JS secrets/DOM sinks from proxied traffic with zero extra network requests.
type PassiveDiscoveryStore struct {
	mu         sync.Mutex
	byHost     map[string]*hostAssets
	maxPerHost int
	generation uint64
}

var reJSParam = regexp.MustCompile(`(?i)[?&]([A-Za-z0-9_-]{1,48})=`)

func newPassiveDiscoveryStore(maxPerHost int) *PassiveDiscoveryStore {
	if maxPerHost <= 0 {
		maxPerHost = 1000
	}
	return &PassiveDiscoveryStore{
		byHost:     make(map[string]*hostAssets),
		maxPerHost: maxPerHost,
	}
}

func (s *PassiveDiscoveryStore) getOrCreateLocked(host string) *hostAssets {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		h = "unknown"
	}
	ha, ok := s.byHost[h]
	if !ok {
		ha = &hostAssets{
			endpoints: make(map[string]struct{}),
			params:    make(map[string]struct{}),
			secretKey: make(map[string]bool),
		}
		s.byHost[h] = ha
	}
	return ha
}

// extractHTMLFormInputNames tokenizes HTML and extracts the exact `name`
// attribute from <input>, <select>, and <textarea> tags, handling unquoted
// values, spaces around '=', and ignoring attributes like data-name.
func extractHTMLFormInputNames(body string, out *[]string) {
	z := html.NewTokenizer(strings.NewReader(body))
	count := 0
	for count < 200 {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() == io.EOF {
				break
			}
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tn, hasAttr := z.TagName()
		if !hasAttr {
			continue
		}
		tag := strings.ToLower(string(tn))
		if tag != "input" && tag != "select" && tag != "textarea" {
			continue
		}
		for {
			k, v, more := z.TagAttr()
			if strings.EqualFold(string(k), "name") {
				name := strings.TrimSpace(string(v))
				if name != "" && len(name) <= 64 {
					*out = append(*out, name)
					count++
				}
			}
			if !more {
				break
			}
		}
	}
}

// Ingest inspects a captured proxy request/response pair and records
// discovered endpoints, parameter names, and JS analyzer findings.
func (s *PassiveDiscoveryStore) Ingest(entry *proxy.RequestEntry) {
	if entry == nil || entry.Host == "" {
		return
	}

	s.mu.Lock()
	gen := s.generation
	s.mu.Unlock()

	var endpoints []string
	var params []string
	var secrets []crawler.JSFinding

	// 1. Query params from URL
	if u, err := url.Parse(entry.URL); err == nil {
		for k := range u.Query() {
			if k != "" && len(k) <= 64 {
				params = append(params, k)
			}
		}
	}

	// 2. Request body JSON keys or URL-encoded form params
	if len(entry.RequestBody) > 0 && len(entry.RequestBody) <= 512<<10 {
		reqCT := ""
		for k, vs := range entry.RequestHeaders {
			if strings.EqualFold(k, "Content-Type") && len(vs) > 0 {
				reqCT = strings.ToLower(vs[0])
				break
			}
		}
		reqBody := strings.TrimSpace(string(entry.RequestBody))
		if strings.Contains(reqCT, "application/x-www-form-urlencoded") {
			if vals, err := url.ParseQuery(string(entry.RequestBody)); err == nil {
				for k := range vals {
					if k != "" && len(k) <= 64 {
						params = append(params, k)
					}
				}
			}
		} else if strings.Contains(reqCT, "json") || strings.HasPrefix(reqBody, "{") || strings.HasPrefix(reqBody, "[") {
			extractJSONKeys(reqBody, &params)
		}
	}

	// 3. Response body inspection (JS, JSON, HTML forms)
	if len(entry.ResponseBody) > 0 && len(entry.ResponseBody) <= 1<<20 {
		ct := ""
		for k, vs := range entry.ResponseHeaders {
			if strings.EqualFold(k, "Content-Type") && len(vs) > 0 {
				ct = strings.ToLower(vs[0])
				break
			}
		}
		respBody := string(entry.ResponseBody)
		isJS := strings.Contains(ct, "javascript") || strings.HasSuffix(strings.ToLower(entry.Path), ".js")
		isJSON := strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(respBody), "{")
		isHTML := strings.Contains(ct, "html")

		if isJS {
			analyzer := crawler.NewJSAnalyzer()
			findings := analyzer.Analyze(context.Background(), entry.URL, respBody)
			for _, f := range findings {
				if strings.Contains(strings.ToLower(f.Type), "route") || strings.Contains(strings.ToLower(f.Type), "endpoint") {
					if f.Evidence != "" {
						endpoints = append(endpoints, f.Evidence)
					}
				} else {
					secrets = append(secrets, f)
				}
			}
			for _, m := range reJSParam.FindAllStringSubmatch(respBody, 100) {
				if len(m) > 1 {
					params = append(params, m[1])
				}
			}
		} else if isJSON {
			extractJSONKeys(respBody, &params)
		} else if isHTML {
			extractHTMLFormInputNames(respBody, &params)
		}
	}

	if len(endpoints) == 0 && len(params) == 0 && len(secrets) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// If Clear() ran while this Ingest was analyzing traffic, discard stale data.
	if s.generation != gen {
		return
	}
	ha := s.getOrCreateLocked(entry.Host)
	for _, ep := range endpoints {
		if len(ha.endpoints) < s.maxPerHost {
			ha.endpoints[ep] = struct{}{}
		}
	}
	for _, p := range params {
		if len(ha.params) < s.maxPerHost {
			ha.params[p] = struct{}{}
		}
	}
	for _, sec := range secrets {
		key := sec.Type + "|" + sec.Evidence
		if !ha.secretKey[key] && len(ha.secrets) < 200 {
			ha.secretKey[key] = true
			ha.secrets = append(ha.secrets, sec)
		}
	}
}

func extractJSONKeys(raw string, out *[]string) {
	var parsed interface{}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return
	}
	var walk func(node interface{}, depth int)
	walk = func(node interface{}, depth int) {
		if depth > 6 || len(*out) > 200 {
			return
		}
		switch v := node.(type) {
		case map[string]interface{}:
			for k, child := range v {
				if k != "" && len(k) <= 64 {
					*out = append(*out, k)
				}
				walk(child, depth+1)
			}
		case []interface{}:
			limit := len(v)
			if limit > 5 {
				limit = 5
			}
			for i := 0; i < limit; i++ {
				walk(v[i], depth+1)
			}
		}
	}
	walk(parsed, 0)
}

// Snapshot returns sorted discovered endpoints, parameter names, and JS findings
// for host (or aggregated across all hosts when host == "").
func (s *PassiveDiscoveryStore) Snapshot(host string) DiscoveredAssets {
	s.mu.Lock()
	defer s.mu.Unlock()

	epSet := make(map[string]struct{})
	paramSet := make(map[string]struct{})
	var secrets []crawler.JSFinding

	collect := func(ha *hostAssets) {
		for ep := range ha.endpoints {
			epSet[ep] = struct{}{}
		}
		for p := range ha.params {
			paramSet[p] = struct{}{}
		}
		secrets = append(secrets, ha.secrets...)
	}

	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		for _, ha := range s.byHost {
			collect(ha)
		}
	} else if ha, ok := s.byHost[h]; ok {
		collect(ha)
	}

	endpoints := make([]string, 0, len(epSet))
	for ep := range epSet {
		endpoints = append(endpoints, ep)
	}
	sort.Strings(endpoints)

	params := make([]string, 0, len(paramSet))
	for p := range paramSet {
		params = append(params, p)
	}
	sort.Strings(params)

	return DiscoveredAssets{
		Host:      h,
		Endpoints: endpoints,
		Params:    params,
		Secrets:   secrets,
	}
}

// Clear removes discovered assets for host (or all hosts when host == "")
// and advances the generation counter so in-flight Ingest calls cannot
// re-populate cleared entries.
func (s *PassiveDiscoveryStore) Clear(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		s.byHost = make(map[string]*hostAssets)
	} else {
		delete(s.byHost, h)
	}
}

var (
	passiveDiscoveryOnce sync.Once
	passiveDiscoveryInst *PassiveDiscoveryStore
)

func getPassiveDiscoveryStore() *PassiveDiscoveryStore {
	passiveDiscoveryOnce.Do(func() {
		passiveDiscoveryInst = newPassiveDiscoveryStore(1000)
	})
	return passiveDiscoveryInst
}

// GetDiscoveredAssets returns passively harvested endpoints, parameter names,
// and JS findings for host (or all hosts when host is empty).
func (a *App) GetDiscoveredAssets(host string) DiscoveredAssets {
	return getPassiveDiscoveryStore().Snapshot(host)
}

// ClearDiscoveredAssets clears passively harvested assets for host (or all hosts).
func (a *App) ClearDiscoveredAssets(host string) {
	getPassiveDiscoveryStore().Clear(host)
}
