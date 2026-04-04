package macro

// Sprint 7 macro improvements: JSON path extraction, conditional branching,
// proxy recording, shared cookie jar, and supporting functions.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/loudmumble/pry/internal/config"
)

// --- 7.10: JSON Path extraction (called from runExtraction case "json") ---

// evaluateJSONPath extracts a value from JSON using dot notation.
// Supports: $.data.token, $.access_token, $.items[0].id
func evaluateJSONPath(body []byte, path string) (string, error) {
	if len(body) == 0 {
		return "", fmt.Errorf("empty body")
	}

	p := path
	if strings.HasPrefix(p, "$.") {
		p = p[2:]
	} else if strings.HasPrefix(p, "$") {
		p = p[1:]
	}
	if p == "" {
		return "", fmt.Errorf("empty path after prefix removal")
	}

	var root interface{}
	if err := json.Unmarshal(body, &root); err != nil {
		return "", fmt.Errorf("invalid JSON: %w", err)
	}

	segments := strings.Split(p, ".")
	current := root

	for _, seg := range segments {
		if current == nil {
			return "", fmt.Errorf("null value at segment %q", seg)
		}

		name, idx, hasIdx := parseArrayIndex(seg)

		if name != "" {
			obj, ok := current.(map[string]interface{})
			if !ok {
				return "", fmt.Errorf("expected object at %q, got %T", name, current)
			}
			current, ok = obj[name]
			if !ok {
				return "", fmt.Errorf("key %q not found", name)
			}
		}

		if hasIdx {
			arr, ok := current.([]interface{})
			if !ok {
				return "", fmt.Errorf("expected array at %q, got %T", seg, current)
			}
			if idx < 0 || idx >= len(arr) {
				return "", fmt.Errorf("index %d out of range (len=%d)", idx, len(arr))
			}
			current = arr[idx]
		}
	}

	switch v := current.(type) {
	case string:
		return v, nil
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10), nil
		}
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case bool:
		return strconv.FormatBool(v), nil
	case nil:
		return "", nil
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
}

// parseArrayIndex splits "items[0]" into ("items", 0, true).
func parseArrayIndex(seg string) (string, int, bool) {
	bracketStart := strings.Index(seg, "[")
	if bracketStart < 0 {
		return seg, 0, false
	}
	bracketEnd := strings.Index(seg, "]")
	if bracketEnd < 0 || bracketEnd <= bracketStart+1 {
		return seg, 0, false
	}
	name := seg[:bracketStart]
	idxStr := seg[bracketStart+1 : bracketEnd]
	idx, err := strconv.Atoi(idxStr)
	if err != nil {
		return seg, 0, false
	}
	return name, idx, true
}

// --- 7.11: evaluateCondition (called from Execute loop in macro.go) ---

// evaluateCondition checks a StepCondition against a StepResult.
// Returns true if the condition passes, false if it fails.
func evaluateCondition(cond *StepCondition, sr StepResult) bool {
	switch cond.Type {
	case "status_equals":
		return fmt.Sprintf("%d", sr.StatusCode) == cond.Value
	case "body_contains":
		return strings.Contains(sr.Body, cond.Value)
	case "extraction_empty":
		val, ok := sr.Extractions[cond.Value]
		return !ok || val == ""
	default:
		return true
	}
}

// --- 7.13: Recording from proxy traffic ---

// StartRecording sets the session handler into recording mode.
func (sh *SessionHandler) StartRecording() {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.recording = true
	sh.recorded = nil
}

// StopRecording ends recording mode and returns a Macro built from captured traffic.
func (sh *SessionHandler) StopRecording() *Macro {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.recording = false

	m := NewMacro("Recorded Macro")
	m.Steps = sh.recorded
	sh.recorded = nil
	return m
}

// RecordRequest captures a request/response pair as a MacroStep during recording.
// If not in recording mode, this is a no-op.
func (sh *SessionHandler) RecordRequest(req *http.Request, resp *http.Response) {
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if !sh.recording {
		return
	}

	step := MacroStep{
		Method:  req.Method,
		URL:     req.URL.String(),
		Headers: make(map[string]string),
	}

	for k, vals := range req.Header {
		if len(vals) > 0 {
			step.Headers[k] = vals[0]
		}
	}

	if req.Body != nil {
		bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, config.MaxBodyCaptureSize))
		if err == nil && len(bodyBytes) > 0 {
			step.Body = string(bodyBytes)
			req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		}
	}

	if resp != nil {
		for _, c := range resp.Cookies() {
			step.Extractions = append(step.Extractions, Extraction{
				Name:    c.Name,
				Source:  "cookie",
				Pattern: c.Name,
			})
		}

		ct := resp.Header.Get("Content-Type")
		if resp.Body != nil && strings.Contains(ct, "json") {
			respBody, err := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
			if err == nil && len(respBody) > 0 {
				resp.Body = io.NopCloser(bytes.NewReader(respBody))
				var jsonData map[string]interface{}
				if json.Unmarshal(respBody, &jsonData) == nil {
					for _, tokenKey := range []string{"token", "access_token", "csrf_token", "refresh_token", "session_token", "api_key"} {
						if _, ok := jsonData[tokenKey]; ok {
							step.Extractions = append(step.Extractions, Extraction{
								Name:    tokenKey,
								Source:  "json",
								Pattern: "$." + tokenKey,
							})
						}
					}
				}
			}
		}
	}

	sh.recorded = append(sh.recorded, step)
}

// --- 7.14: Shared cookie jar with proxy ---

// SetCookieJar configures the session handler to use an external cookie jar.
func (sh *SessionHandler) SetCookieJar(jar http.CookieJar) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.CookieJar = jar
}
