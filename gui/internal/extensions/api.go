// Package extensions implements a goja-based JavaScript extension system
// following the Burp Montoya API shape.
package extensions

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Issue represents a security issue found by a scanner check extension.
type Issue struct {
	Name        string `json:"name"`
	Detail      string `json:"detail"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Remediation string `json:"remediation"`
	URL         string `json:"url"`
}

// RequestInfo is a simplified HTTP request representation for JS extensions.
type RequestInfo struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Host    string            `json:"host"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// ResponseInfo is a simplified HTTP response representation for JS extensions.
type ResponseInfo struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// HTTPResponse is the return type for makeHttpRequest exposed to JS extensions.
type HTTPResponse struct {
	Status  int               `json:"status"`
	Body    string            `json:"body"`
	Headers map[string]string `json:"headers"`
}

// RequestModEntry carries both headers and body for request modification.
// Extensions can modify headers (add/remove/change) and body content.
type RequestModEntry struct {
	Headers map[string][]string
	Body    []byte
}

// RequestModifierFunc is a callback that mutates request headers and/or body in-place.
// Wired into the proxy pipeline via Proxy.SetRequestModHandler in gui/app.go StartProxy.
type RequestModifierFunc func(entry *RequestModEntry)

// ResponseModEntry carries response headers and body for response modification.
type ResponseModEntry struct {
	Headers map[string][]string
	Body    []byte
}

// ResponseModifierFunc is a callback that mutates response headers and/or body in-place.
// Wired into the proxy pipeline via Proxy.SetResponseModHandler in gui/app.go StartProxy.
type ResponseModifierFunc func(entry *ResponseModEntry)

// ProxyHistoryProvider returns recent proxy history entries.
// Set by the App layer to bridge extension API to proxy data.
type ProxyHistoryProvider func(limit int) []map[string]interface{}

// ScanIssuesProvider returns current scanner findings.
// Set by the App layer to bridge extension API to tracker data.
type ScanIssuesProvider func() []map[string]interface{}

// SiteMapProvider returns a tree of discovered hosts and paths grouped from
// proxy history. Set by the App layer; used by helpers.getSiteMap() in JS.
type SiteMapProvider func() []map[string]interface{}

// IssueCreator programmatically creates a tracker issue.
// Set by the App layer to bridge extension API to the tracker.
type IssueCreator func(title, severity, description, url string) error

// ExtensionAPI implements helper functions exposed to JavaScript extensions.
type ExtensionAPI struct {
	mu                  sync.RWMutex
	outputs             []OutputEntry
	CollaboratorPayload func(protocol string) (string, error)
	PollCollaborator    func() ([]map[string]interface{}, error)
	httpClient          *http.Client

	// Request modifier callbacks registered by extensions, keyed by extension ID.
	// Filtered by enabled state when retrieved via RequestModifiersForEnabled.
	requestModifiersMu sync.RWMutex
	requestModifiers   map[string][]RequestModifierFunc

	// Response modifier callbacks, same pattern as request modifiers.
	responseModifiersMu sync.RWMutex
	responseModifiers   map[string][]ResponseModifierFunc

	// Providers set by the App layer for state access
	GetProxyHistory ProxyHistoryProvider
	GetScanIssues   ScanIssuesProvider
	GetSiteMap      SiteMapProvider
	CreateIssue     IssueCreator

	// Per-extension persistent configuration storage
	GetStorage func(extID, key string) string
	SetStorage func(extID, key, value string) error

	// ShouldMarkInternal, when set, gates whether MakeHTTPRequest attaches the
	// internal recursion-guard header for reqURL. Returning false withholds the
	// token on requests that bypass the proxy request-modifier hook (e.g. TLS
	// pass-through or scope-enforced out-of-scope transparent forwarding).
	ShouldMarkInternal func(rawURL string) bool

	proxied       bool
	internalToken string
}

// InternalMarkerToken returns the per-process random token attached to
// proxy-routed extension HTTP requests so the proxy can skip recursive
// extension callbacks without trusting a spoofable static header.
func (api *ExtensionAPI) InternalMarkerToken() string {
	api.mu.Lock()
	defer api.mu.Unlock()
	return api.internalToken
}

func (api *ExtensionAPI) GenerateCollaboratorPayload(protocol string) string {
	if api.CollaboratorPayload == nil {
		return ""
	}
	payload, err := api.CollaboratorPayload(protocol)
	if err != nil {
		return ""
	}
	return payload
}

// OutputEntry stores a log message from an extension.
type OutputEntry struct {
	Message string `json:"message"`
	Level   string `json:"level"`
}

const maxExtensionOutputs = 500

// NewExtensionAPI creates a new API helper instance with a 5-second HTTP
// timeout matching the extension execution guard.
func NewExtensionAPI() *ExtensionAPI {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return &ExtensionAPI{
		httpClient:    &http.Client{Timeout: 5 * time.Second},
		internalToken: hex.EncodeToString(raw[:]),
	}
}

// SetProxyURL routes extension-initiated helpers.makeHttpRequest calls through
// Pry's running MITM proxy so they appear in HTTP history and Logger. Pass ""
// to restore direct requests.
func (api *ExtensionAPI) SetProxyURL(rawProxyURL string) {
	api.mu.Lock()
	defer api.mu.Unlock()
	if strings.TrimSpace(rawProxyURL) == "" {
		api.httpClient = &http.Client{Timeout: 5 * time.Second}
		api.proxied = false
		return
	}
	u, err := url.Parse(rawProxyURL)
	if err != nil {
		return
	}
	api.httpClient = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local MITM proxy
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			api.mu.Lock()
			token := api.internalToken
			shouldMark := api.ShouldMarkInternal
			api.mu.Unlock()
			if token != "" && req.URL != nil && (shouldMark == nil || shouldMark(req.URL.String())) {
				req.Header.Set("X-Pry-Ext-Internal", token)
			} else {
				req.Header.Del("X-Pry-Ext-Internal")
			}
			return nil
		},
	}
	api.proxied = true
}

// MakeHTTPRequest performs an HTTP request and returns the response.
// Exposed to JS extensions as helpers.makeHttpRequest(method, url, headers, body).
func (api *ExtensionAPI) MakeHTTPRequest(method, reqURL string, headers map[string]string, body string) HTTPResponse {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, reqURL, bodyReader)
	if err != nil {
		api.AddOutput("makeHttpRequest error: "+err.Error(), "error")
		return HTTPResponse{}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	api.mu.Lock()
	client := api.httpClient
	proxied := api.proxied
	token := api.internalToken
	shouldMark := api.ShouldMarkInternal
	api.mu.Unlock()
	if proxied && token != "" && (shouldMark == nil || shouldMark(reqURL)) {
		req.Header.Set("X-Pry-Ext-Internal", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		api.AddOutput("makeHttpRequest error: "+err.Error(), "error")
		return HTTPResponse{}
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	respHeaders := make(map[string]string)
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}
	return HTTPResponse{
		Status:  resp.StatusCode,
		Body:    string(respBody),
		Headers: respHeaders,
	}
}

// RegisterRequestModifier stores a request modifier callback associated with an extension.
// Wired into the proxy pipeline via Proxy.SetRequestModHandler in gui/app.go StartProxy.
func (api *ExtensionAPI) RegisterRequestModifier(extID string, fn RequestModifierFunc) {
	api.requestModifiersMu.Lock()
	defer api.requestModifiersMu.Unlock()
	if api.requestModifiers == nil {
		api.requestModifiers = make(map[string][]RequestModifierFunc)
	}
	api.requestModifiers[extID] = append(api.requestModifiers[extID], fn)
}

// RequestModifiersForEnabled returns modifier callbacks only from enabled extensions.
func (api *ExtensionAPI) RequestModifiersForEnabled(enabledIDs map[string]bool) []RequestModifierFunc {
	api.requestModifiersMu.RLock()
	defer api.requestModifiersMu.RUnlock()
	var result []RequestModifierFunc
	for extID, fns := range api.requestModifiers {
		if enabledIDs[extID] {
			result = append(result, fns...)
		}
	}
	return result
}

// RemoveModifiers removes all modifier callbacks for an extension (used on Unload).
func (api *ExtensionAPI) RemoveModifiers(extID string) {
	api.requestModifiersMu.Lock()
	delete(api.requestModifiers, extID)
	api.requestModifiersMu.Unlock()
	api.responseModifiersMu.Lock()
	delete(api.responseModifiers, extID)
	api.responseModifiersMu.Unlock()
}

// RegisterResponseModifier stores a response modifier callback associated with an extension.
func (api *ExtensionAPI) RegisterResponseModifier(extID string, fn ResponseModifierFunc) {
	api.responseModifiersMu.Lock()
	defer api.responseModifiersMu.Unlock()
	if api.responseModifiers == nil {
		api.responseModifiers = make(map[string][]ResponseModifierFunc)
	}
	api.responseModifiers[extID] = append(api.responseModifiers[extID], fn)
}

// ResponseModifiersForEnabled returns modifier callbacks only from enabled extensions.
func (api *ExtensionAPI) ResponseModifiersForEnabled(enabledIDs map[string]bool) []ResponseModifierFunc {
	api.responseModifiersMu.RLock()
	defer api.responseModifiersMu.RUnlock()
	var result []ResponseModifierFunc
	for extID, fns := range api.responseModifiers {
		if enabledIDs[extID] {
			result = append(result, fns...)
		}
	}
	return result
}

// RequestModifiers returns all registered request modifier callbacks (all extensions).
// Deprecated: prefer RequestModifiersForEnabled for proper lifecycle management.
func (api *ExtensionAPI) RequestModifiers() []RequestModifierFunc {
	api.requestModifiersMu.RLock()
	defer api.requestModifiersMu.RUnlock()
	var result []RequestModifierFunc
	for _, fns := range api.requestModifiers {
		result = append(result, fns...)
	}
	return result
}

// Base64Encode encodes a string to base64.
func (api *ExtensionAPI) Base64Encode(input string) string {
	return base64.StdEncoding.EncodeToString([]byte(input))
}

// Base64Decode decodes a base64 string.
func (api *ExtensionAPI) Base64Decode(input string) string {
	decoded, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return ""
	}
	return string(decoded)
}

// URLEncode encodes a string for use in URLs.
func (api *ExtensionAPI) URLEncode(input string) string {
	return url.QueryEscape(input)
}

// URLDecode decodes a URL-encoded string.
func (api *ExtensionAPI) URLDecode(input string) string {
	decoded, err := url.QueryUnescape(input)
	if err != nil {
		return input
	}
	return decoded
}

// AnalyzeRequest parses raw HTTP request text into a RequestInfo struct.
func (api *ExtensionAPI) AnalyzeRequest(raw string) RequestInfo {
	lines := strings.SplitN(raw, "\r\n", -1)
	if len(lines) == 0 {
		lines = strings.SplitN(raw, "\n", -1)
	}
	info := RequestInfo{Headers: make(map[string]string)}
	if len(lines) == 0 {
		return info
	}
	parts := strings.Fields(lines[0])
	if len(parts) >= 1 {
		info.Method = parts[0]
	}
	if len(parts) >= 2 {
		info.Path = parts[1]
	}
	bodyStart := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			bodyStart = i + 1
			break
		}
		colonIdx := strings.Index(lines[i], ":")
		if colonIdx > 0 {
			key := strings.TrimSpace(lines[i][:colonIdx])
			val := strings.TrimSpace(lines[i][colonIdx+1:])
			info.Headers[key] = val
			if strings.EqualFold(key, "Host") {
				info.Host = val
			}
		}
	}
	if bodyStart > 0 && bodyStart < len(lines) {
		info.Body = strings.Join(lines[bodyStart:], "\n")
	}
	if info.Host != "" {
		info.URL = "https://" + info.Host + info.Path
	}
	return info
}

// AnalyzeResponse parses raw HTTP response text into a ResponseInfo struct.
func (api *ExtensionAPI) AnalyzeResponse(raw string) ResponseInfo {
	lines := strings.SplitN(raw, "\r\n", -1)
	if len(lines) == 0 {
		lines = strings.SplitN(raw, "\n", -1)
	}
	info := ResponseInfo{Headers: make(map[string]string)}
	if len(lines) == 0 {
		return info
	}
	parts := strings.Fields(lines[0])
	if len(parts) >= 2 {
		for _, c := range parts[1] {
			if c >= '0' && c <= '9' {
				info.Status = info.Status*10 + int(c-'0')
			}
		}
	}
	bodyStart := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			bodyStart = i + 1
			break
		}
		colonIdx := strings.Index(lines[i], ":")
		if colonIdx > 0 {
			key := strings.TrimSpace(lines[i][:colonIdx])
			val := strings.TrimSpace(lines[i][colonIdx+1:])
			info.Headers[key] = val
		}
	}
	if bodyStart > 0 && bodyStart < len(lines) {
		info.Body = strings.Join(lines[bodyStart:], "\n")
	}
	return info
}

// AddOutput records a log message from an extension (bounded ring buffer).
func (api *ExtensionAPI) AddOutput(message, level string) {
	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.outputs) >= maxExtensionOutputs {
		copy(api.outputs, api.outputs[1:])
		api.outputs[len(api.outputs)-1] = OutputEntry{Message: message, Level: level}
		return
	}
	api.outputs = append(api.outputs, OutputEntry{Message: message, Level: level})
}

// DrainOutputs returns and clears all pending output entries.
func (api *ExtensionAPI) DrainOutputs() []OutputEntry {
	api.mu.Lock()
	defer api.mu.Unlock()
	out := make([]OutputEntry, len(api.outputs))
	copy(out, api.outputs)
	api.outputs = api.outputs[:0]
	return out
}
