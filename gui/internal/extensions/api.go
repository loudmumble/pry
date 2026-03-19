// Package extensions implements a goja-based JavaScript extension system
// following the Burp Montoya API shape.
package extensions

import (
	"encoding/base64"
	"net/url"
	"strings"
	"sync"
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

// ExtensionAPI implements helper functions exposed to JavaScript extensions.
type ExtensionAPI struct {
	mu                  sync.RWMutex
	outputs             []OutputEntry
	CollaboratorPayload func(protocol string) (string, error)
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

// NewExtensionAPI creates a new API helper instance.
func NewExtensionAPI() *ExtensionAPI {
	return &ExtensionAPI{}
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

// AddOutput records a log message from an extension.
func (api *ExtensionAPI) AddOutput(message, level string) {
	api.mu.Lock()
	defer api.mu.Unlock()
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
