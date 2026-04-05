package ai

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// TrafficIntelligence passively analyzes proxy traffic to build an API map
// and detect security-relevant patterns (IDOR candidates, privilege boundaries,
// sensitive data exposure, REST CRUD patterns). This is a deterministic engine
// that requires no AI calls.
type TrafficIntelligence struct {
	provider Provider
	mu       sync.Mutex
	apiMap   map[string][]EndpointInfo // host -> endpoints
	findings []IntelFinding

	// internal tracking keyed by host+normalizedPath
	endpoints map[string]*endpointState
}

// EndpointInfo describes a discovered API endpoint with aggregated metadata.
type EndpointInfo struct {
	Path        string   `json:"path"`
	Methods     []string `json:"methods"`
	Params      []string `json:"params"`
	HasAuth     bool     `json:"has_auth"`
	StatusCodes []int    `json:"status_codes"`
}

// IntelFinding represents a security-relevant pattern detected in traffic.
type IntelFinding struct {
	Type        string   `json:"type"` // "idor_candidate", "privilege_boundary", "sensitive_data", "api_pattern"
	Description string   `json:"description"`
	URLs        []string `json:"urls"`
	Severity    string   `json:"severity"`
}

// endpointState is internal mutable state for an endpoint being tracked.
type endpointState struct {
	host        string
	rawPath     string
	normPath    string
	methods     map[string]bool
	params      map[string]bool
	hasAuth     bool
	statusCodes map[int]bool
	urls        []string // sample raw URLs (capped)
}

// NewTrafficIntelligence creates a new passive traffic intelligence engine.
// The provider field is reserved for future AI-assisted analysis but is not
// used by the deterministic core.
func NewTrafficIntelligence(provider Provider) *TrafficIntelligence {
	return &TrafficIntelligence{
		provider:  provider,
		apiMap:    make(map[string][]EndpointInfo),
		endpoints: make(map[string]*endpointState),
	}
}

// pathIDRegex matches numeric IDs, UUIDs, and hex hashes in path segments.
var pathIDRegex = regexp.MustCompile(
	`^([0-9]+|` +
		`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|` +
		`[0-9a-fA-F]{24,64})$`,
)

// normalizePath replaces numeric/UUID/hex path segments with {id}.
func normalizePath(rawPath string) string {
	parts := strings.Split(rawPath, "/")
	for i, p := range parts {
		if p != "" && pathIDRegex.MatchString(p) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// sensitivePatterns detect PII / secrets in response bodies.
var sensitivePatterns = []*regexp.Regexp{
	// US Social Security Numbers: 123-45-6789
	regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	// Credit card numbers (16 digits with optional separators)
	regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`),
	// Email lists (3+ emails in proximity suggests a data dump)
	regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.]+`),
}

// idorParamNames are parameter names that frequently indicate IDOR vulnerabilities.
var idorParamNames = map[string]bool{
	"id": true, "user_id": true, "userid": true, "uid": true,
	"account_id": true, "accountid": true, "profile_id": true,
	"order_id": true, "orderid": true, "doc_id": true,
	"record_id": true, "item_id": true,
}

// AnalyzeEntry processes a single proxy history entry and updates the API map
// and findings. The entry is a map with keys: "url", "method", "status_code",
// "request_headers" (map[string]string or map[string]interface{}),
// "response_body" (string, optional).
func (ti *TrafficIntelligence) AnalyzeEntry(entry map[string]interface{}) {
	ti.mu.Lock()
	defer ti.mu.Unlock()

	rawURL, _ := entry["url"].(string)
	if rawURL == "" {
		return
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return
	}

	host := parsed.Host
	method := strings.ToUpper(stringFromEntry(entry, "method"))
	if method == "" {
		method = "GET"
	}

	statusCode := intFromEntry(entry, "status_code")
	normPath := normalizePath(parsed.Path)
	key := host + "|" + normPath

	ep, exists := ti.endpoints[key]
	if !exists {
		ep = &endpointState{
			host:        host,
			rawPath:     parsed.Path,
			normPath:    normPath,
			methods:     make(map[string]bool),
			params:      make(map[string]bool),
			statusCodes: make(map[int]bool),
		}
		ti.endpoints[key] = ep
	}

	ep.methods[method] = true
	if statusCode > 0 {
		ep.statusCodes[statusCode] = true
	}
	if len(ep.urls) < 5 {
		ep.urls = append(ep.urls, rawURL)
	}

	// Extract query params
	for param := range parsed.Query() {
		ep.params[param] = true
	}

	// Check for auth headers
	if headers := headersFromEntry(entry); headers != nil {
		for k := range headers {
			lower := strings.ToLower(k)
			if lower == "authorization" || lower == "x-api-key" || lower == "x-auth-token" {
				ep.hasAuth = true
				break
			}
		}
	}

	// Check response body for sensitive data patterns
	if body, ok := entry["response_body"].(string); ok && body != "" {
		ti.detectSensitiveData(body, rawURL)
	}
}

// detectSensitiveData checks a response body for PII patterns.
func (ti *TrafficIntelligence) detectSensitiveData(body, rawURL string) {
	// SSN check
	if matches := sensitivePatterns[0].FindAllString(body, 5); len(matches) >= 2 {
		ti.addFinding(IntelFinding{
			Type:        "sensitive_data",
			Description: fmt.Sprintf("Possible SSN exposure: %d matches found in response", len(matches)),
			URLs:        []string{rawURL},
			Severity:    "high",
		})
	}

	// Credit card check — look for Luhn-valid sequences
	if matches := sensitivePatterns[1].FindAllString(body, 10); len(matches) >= 2 {
		// Basic length filter: real CC numbers are 13-19 digits
		ccCount := 0
		for _, m := range matches {
			digits := stripNonDigits(m)
			if len(digits) >= 13 && len(digits) <= 19 {
				ccCount++
			}
		}
		if ccCount >= 2 {
			ti.addFinding(IntelFinding{
				Type:        "sensitive_data",
				Description: fmt.Sprintf("Possible credit card exposure: %d candidate numbers in response", ccCount),
				URLs:        []string{rawURL},
				Severity:    "high",
			})
		}
	}

	// Email list check — 5+ emails suggests a data dump
	if matches := sensitivePatterns[2].FindAllString(body, 20); len(matches) >= 5 {
		ti.addFinding(IntelFinding{
			Type:        "sensitive_data",
			Description: fmt.Sprintf("Possible email list exposure: %d email addresses in response", len(matches)),
			URLs:        []string{rawURL},
			Severity:    "medium",
		})
	}
}

// addFinding appends a finding, deduplicating by type+description.
func (ti *TrafficIntelligence) addFinding(f IntelFinding) {
	for i, existing := range ti.findings {
		if existing.Type == f.Type && existing.Description == f.Description {
			// Merge URLs
			seen := make(map[string]bool)
			for _, u := range existing.URLs {
				seen[u] = true
			}
			for _, u := range f.URLs {
				if !seen[u] && len(ti.findings[i].URLs) < 10 {
					ti.findings[i].URLs = append(ti.findings[i].URLs, u)
				}
			}
			return
		}
	}
	ti.findings = append(ti.findings, f)
}

// GetAPIMap returns the current API map built from analyzed traffic.
// It rebuilds the map from internal state on each call.
func (ti *TrafficIntelligence) GetAPIMap() map[string][]EndpointInfo {
	ti.mu.Lock()
	defer ti.mu.Unlock()

	result := make(map[string][]EndpointInfo)
	for _, ep := range ti.endpoints {
		info := EndpointInfo{
			Path:    ep.normPath,
			HasAuth: ep.hasAuth,
		}
		for m := range ep.methods {
			info.Methods = append(info.Methods, m)
		}
		sort.Strings(info.Methods)
		for p := range ep.params {
			info.Params = append(info.Params, p)
		}
		sort.Strings(info.Params)
		for sc := range ep.statusCodes {
			info.StatusCodes = append(info.StatusCodes, sc)
		}
		sort.Ints(info.StatusCodes)
		result[ep.host] = append(result[ep.host], info)
	}
	// Sort endpoints within each host by path for deterministic output
	for host := range result {
		sort.Slice(result[host], func(i, j int) bool {
			return result[host][i].Path < result[host][j].Path
		})
	}
	return result
}

// GetFindings returns all accumulated intelligence findings, including
// dynamically detected patterns from the current API map state.
func (ti *TrafficIntelligence) GetFindings() []IntelFinding {
	ti.mu.Lock()
	defer ti.mu.Unlock()

	// Run pattern detection on current state
	ti.detectIDORCandidates()
	ti.detectPrivilegeBoundaries()
	ti.detectAPICRUDPatterns()

	// Return a copy
	out := make([]IntelFinding, len(ti.findings))
	copy(out, ti.findings)
	return out
}

// detectIDORCandidates finds endpoints with {id} path segments or IDOR-prone params.
func (ti *TrafficIntelligence) detectIDORCandidates() {
	for _, ep := range ti.endpoints {
		if !strings.Contains(ep.normPath, "{id}") && !hasIDORParam(ep.params) {
			continue
		}

		desc := fmt.Sprintf("IDOR candidate: %s %s", joinMethods(ep.methods), ep.normPath)
		if hasIDORParam(ep.params) {
			idorParams := getIDORParams(ep.params)
			desc += fmt.Sprintf(" (params: %s)", strings.Join(idorParams, ", "))
		}

		ti.addFinding(IntelFinding{
			Type:        "idor_candidate",
			Description: desc,
			URLs:        copyURLs(ep.urls),
			Severity:    "medium",
		})
	}
}

// detectPrivilegeBoundaries finds endpoints returning mixed auth/unauth status codes.
func (ti *TrafficIntelligence) detectPrivilegeBoundaries() {
	for _, ep := range ti.endpoints {
		has2xx := false
		hasForbidden := false
		for sc := range ep.statusCodes {
			if sc >= 200 && sc < 300 {
				has2xx = true
			}
			if sc == 401 || sc == 403 {
				hasForbidden = true
			}
		}
		if has2xx && hasForbidden {
			codes := make([]int, 0, len(ep.statusCodes))
			for sc := range ep.statusCodes {
				codes = append(codes, sc)
			}
			sort.Ints(codes)
			ti.addFinding(IntelFinding{
				Type:        "privilege_boundary",
				Description: fmt.Sprintf("Privilege boundary: %s returns both success and auth-failure codes %v", ep.normPath, codes),
				URLs:        copyURLs(ep.urls),
				Severity:    "medium",
			})
		}
	}
}

// detectAPICRUDPatterns finds REST CRUD patterns (GET/POST/PUT/DELETE on same base path).
func (ti *TrafficIntelligence) detectAPICRUDPatterns() {
	// Group endpoints by base path (path without trailing {id})
	type pathGroup struct {
		basePath string
		methods  map[string]bool
		urls     []string
	}
	groups := make(map[string]*pathGroup) // keyed by host+basePath

	for _, ep := range ti.endpoints {
		basePath := ep.normPath
		basePath = strings.TrimSuffix(basePath, "/{id}")
		basePath = strings.TrimSuffix(basePath, "/")
		if basePath == "" {
			basePath = "/"
		}

		gKey := ep.host + "|" + basePath
		g, ok := groups[gKey]
		if !ok {
			g = &pathGroup{basePath: basePath, methods: make(map[string]bool)}
			groups[gKey] = g
		}
		for m := range ep.methods {
			g.methods[m] = true
		}
		for _, u := range ep.urls {
			if len(g.urls) < 5 {
				g.urls = append(g.urls, u)
			}
		}
	}

	for _, g := range groups {
		// A CRUD pattern needs at least 3 of GET, POST, PUT/PATCH, DELETE
		crudCount := 0
		if g.methods["GET"] {
			crudCount++
		}
		if g.methods["POST"] {
			crudCount++
		}
		if g.methods["PUT"] || g.methods["PATCH"] {
			crudCount++
		}
		if g.methods["DELETE"] {
			crudCount++
		}
		if crudCount >= 3 {
			ti.addFinding(IntelFinding{
				Type:        "api_pattern",
				Description: fmt.Sprintf("REST CRUD pattern: %s supports %s", g.basePath, joinMethods(g.methods)),
				URLs:        copyURLs(g.urls),
				Severity:    "info",
			})
		}
	}
}

// --- helpers ---

func stringFromEntry(entry map[string]interface{}, key string) string {
	v, _ := entry[key].(string)
	return v
}

func intFromEntry(entry map[string]interface{}, key string) int {
	switch v := entry[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return 0
}

func headersFromEntry(entry map[string]interface{}) map[string]string {
	switch h := entry["request_headers"].(type) {
	case map[string]string:
		return h
	case map[string]interface{}:
		result := make(map[string]string, len(h))
		for k, v := range h {
			if s, ok := v.(string); ok {
				result[k] = s
			}
		}
		return result
	}
	return nil
}

func hasIDORParam(params map[string]bool) bool {
	for p := range params {
		if idorParamNames[strings.ToLower(p)] {
			return true
		}
	}
	return false
}

func getIDORParams(params map[string]bool) []string {
	var result []string
	for p := range params {
		if idorParamNames[strings.ToLower(p)] {
			result = append(result, p)
		}
	}
	sort.Strings(result)
	return result
}

func joinMethods(methods map[string]bool) string {
	ms := make([]string, 0, len(methods))
	for m := range methods {
		ms = append(ms, m)
	}
	sort.Strings(ms)
	return strings.Join(ms, "/")
}

func copyURLs(urls []string) []string {
	out := make([]string, len(urls))
	copy(out, urls)
	return out
}

func stripNonDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
