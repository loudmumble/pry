// Package mcp provides an MCP stdio server for pry.
// Tools: repeat, encode, decode, hash, smart-decode, analyze, compare,
// history-list, history-get, history-clear, scope-add, scope-remove,
// match-replace-add, match-replace-list, match-replace-remove, match-replace-test.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/proxy"
	"github.com/loudmumble/pry/internal/scanner"
)

const serverName = "pry"
const serverVersion = "0.2.0"

// Serve runs the MCP stdio server.
func Serve(in io.Reader, out io.Writer) error {
	s := &server{
		comparer:     proxy.NewComparerStore(),
		scope:        proxy.NewScope(),
		matchReplace: proxy.NewMatchReplaceEngine(),
		out:          out,
	}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		var request map[string]interface{}
		if err := json.Unmarshal([]byte(line), &request); err != nil {
			writeError(out, nil, -32700, "Parse error")
			continue
		}

		method, _ := request["method"].(string)
		id := request["id"]

		switch method {
		case "initialize":
			writeResult(out, id, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo": map[string]interface{}{
					"name":    serverName,
					"version": serverVersion,
				},
			})
		case "notifications/initialized":
			// No response needed
		case "tools/list":
			writeResult(out, id, map[string]interface{}{
				"tools": toolList(),
			})
		case "tools/call":
			params, _ := request["params"].(map[string]interface{})
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]interface{})
			result := s.callTool(name, args)
			writeResult(out, id, result)
		default:
			writeError(out, id, -32601, fmt.Sprintf("Method not found: %s", method))
		}
	}

	return scanner.Err()
}

// ServeStdio runs the MCP server on stdin/stdout.
func ServeStdio() error {
	return Serve(os.Stdin, os.Stdout)
}

type server struct {
	comparer     *proxy.ComparerStore
	scope        *proxy.Scope
	matchReplace *proxy.MatchReplaceEngine
	out          io.Writer
}

func toolList() []map[string]interface{} {
	return []map[string]interface{}{
		{
			"name":        "repeat",
			"description": "Send an HTTP request and return the response. Supports all methods, custom headers, and request body.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"url":     map[string]interface{}{"type": "string", "description": "Target URL."},
					"method":  map[string]interface{}{"type": "string", "description": "HTTP method (default: GET)."},
					"headers": map[string]interface{}{"type": "object", "description": "Request headers as key-value pairs."},
					"body":    map[string]interface{}{"type": "string", "description": "Request body."},
					"timeout": map[string]interface{}{"type": "number", "description": "Timeout in seconds (default: 30)."},
				},
				"required": []string{"url"},
			},
		},
		{
			"name":        "encode",
			"description": "Encode data using specified encoding: base64, base64url, url, url_all, html, hex, ascii_hex, unicode, gzip, deflate.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"input":    map[string]interface{}{"type": "string", "description": "Data to encode."},
					"encoding": map[string]interface{}{"type": "string", "description": "Encoding type."},
				},
				"required": []string{"input", "encoding"},
			},
		},
		{
			"name":        "decode",
			"description": "Decode data using specified encoding: base64, base64url, url, html, hex, gzip, deflate.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"input":    map[string]interface{}{"type": "string", "description": "Data to decode."},
					"encoding": map[string]interface{}{"type": "string", "description": "Decoding type."},
				},
				"required": []string{"input", "encoding"},
			},
		},
		{
			"name":        "hash",
			"description": "Hash data using specified algorithm: md5, sha1, sha256, sha384, sha512.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"input":     map[string]interface{}{"type": "string", "description": "Data to hash."},
					"algorithm": map[string]interface{}{"type": "string", "description": "Hash algorithm."},
				},
				"required": []string{"input", "algorithm"},
			},
		},
		{
			"name":        "smart-decode",
			"description": "Auto-detect encoding layers and decode recursively, showing each step.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"input": map[string]interface{}{"type": "string", "description": "Encoded data to analyze."},
				},
				"required": []string{"input"},
			},
		},
		{
			"name":        "compare",
			"description": "Compare two strings with line-by-line diff showing additions, removals, and modifications.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"item1": map[string]interface{}{"type": "string", "description": "First item."},
					"item2": map[string]interface{}{"type": "string", "description": "Second item."},
					"mode":  map[string]interface{}{"type": "string", "description": "Diff mode: lines (default) or bytes."},
				},
				"required": []string{"item1", "item2"},
			},
		},
		{
			"name":        "analyze",
			"description": "Perform passive security analysis on an HTTP response: security headers, technologies, cookies, CORS, sensitive data detection.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"url": map[string]interface{}{"type": "string", "description": "URL to analyze (sends GET request)."},
				},
				"required": []string{"url"},
			},
		},
		{
			"name":        "scope-add",
			"description": "Add a regex pattern to the proxy scope filter (include or exclude).",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"pattern": map[string]interface{}{"type": "string", "description": "Regex pattern."},
					"type":    map[string]interface{}{"type": "string", "enum": []string{"include", "exclude"}, "description": "Pattern type."},
				},
				"required": []string{"pattern", "type"},
			},
		},
		{
			"name":        "scope-check",
			"description": "Check if a URL is within the current scope.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"url": map[string]interface{}{"type": "string", "description": "URL to check."},
				},
				"required": []string{"url"},
			},
		},
		{
			"name":        "match-replace-add",
			"description": "Add a match/replace rule for request or response modification.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"name":        map[string]interface{}{"type": "string", "description": "Rule name."},
					"target":      map[string]interface{}{"type": "string", "enum": []string{"request_header", "request_body", "request_url", "response_header", "response_body"}, "description": "What to match against."},
					"match":       map[string]interface{}{"type": "string", "description": "String or regex pattern to match."},
					"replace":     map[string]interface{}{"type": "string", "description": "Replacement string."},
					"is_regex":    map[string]interface{}{"type": "boolean", "description": "Treat match as regex (default: false)."},
					"header_name": map[string]interface{}{"type": "string", "description": "Specific header name (for header targets)."},
				},
				"required": []string{"name", "target", "match", "replace"},
			},
		},
		{
			"name":        "match-replace-list",
			"description": "List all match/replace rules.",
			"inputSchema": map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		{
			"name":        "match-replace-remove",
			"description": "Remove a match/replace rule by ID.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"id": map[string]interface{}{"type": "string", "description": "Rule ID."},
				},
				"required": []string{"id"},
			},
		},
		{
			"name":        "match-replace-toggle",
			"description": "Enable or disable a match/replace rule.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"id":      map[string]interface{}{"type": "string", "description": "Rule ID."},
					"enabled": map[string]interface{}{"type": "boolean", "description": "Enable (true) or disable (false)."},
				},
				"required": []string{"id", "enabled"},
			},
		},
		{
			"name":        "match-replace-test",
			"description": "Test a match/replace pattern against sample input without creating a rule.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"match":    map[string]interface{}{"type": "string", "description": "Match pattern."},
					"replace":  map[string]interface{}{"type": "string", "description": "Replacement."},
					"input":    map[string]interface{}{"type": "string", "description": "Sample input to test against."},
					"is_regex": map[string]interface{}{"type": "boolean", "description": "Treat as regex."},
				},
				"required": []string{"match", "replace", "input"},
			},
		},
		{
			"name":        "intruder",
			"description": "Run an intruder/fuzzer attack against a URL with payload positions marked by a marker character. Supports sniper, battering-ram, pitchfork, and cluster-bomb attack types.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"url":         map[string]interface{}{"type": "string", "description": "Target URL with marker positions."},
					"method":      map[string]interface{}{"type": "string", "description": "HTTP method (default: GET)."},
					"headers":     map[string]interface{}{"type": "string", "description": "Request headers as JSON object string."},
					"body":        map[string]interface{}{"type": "string", "description": "Request body (may contain marker positions)."},
					"attack_type": map[string]interface{}{"type": "string", "description": "Attack type: sniper, battering_ram, pitchfork, cluster_bomb (default: sniper)."},
					"payloads":    map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "List of payload values."},
					"marker":      map[string]interface{}{"type": "string", "description": "Position marker character (default: section sign)."},
				},
				"required": []string{"url", "payloads"},
			},
		},
		{
			"name":        "scan",
			"description": "Run active vulnerability checks against a target URL. Checks for XSS, SQL injection, path traversal, command injection, CORS misconfiguration, SSTI, CRLF injection, open redirects, and information disclosure.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"url":     map[string]interface{}{"type": "string", "description": "Target URL to scan."},
					"checks":  map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "List of check names to run (default: all)."},
					"timeout": map[string]interface{}{"type": "integer", "description": "Per-request timeout in seconds (default: 30)."},
				},
				"required": []string{"url"},
			},
		},
	}
}

func (s *server) callTool(name string, args map[string]interface{}) map[string]interface{} {
	switch name {
	case "repeat":
		return s.toolRepeat(args)
	case "encode":
		return s.toolEncode(args)
	case "decode":
		return s.toolDecode(args)
	case "hash":
		return s.toolHash(args)
	case "smart-decode":
		return s.toolSmartDecode(args)
	case "compare":
		return s.toolCompare(args)
	case "analyze":
		return s.toolAnalyze(args)
	case "scope-add":
		return s.toolScopeAdd(args)
	case "scope-check":
		return s.toolScopeCheck(args)
	case "match-replace-add":
		return s.toolMatchReplaceAdd(args)
	case "match-replace-list":
		return s.toolMatchReplaceList()
	case "match-replace-remove":
		return s.toolMatchReplaceRemove(args)
	case "match-replace-toggle":
		return s.toolMatchReplaceToggle(args)
	case "match-replace-test":
		return s.toolMatchReplaceTest(args)
	case "intruder":
		return s.toolIntruder(args)
	case "scan":
		return s.toolScan(args)
	default:
		return toolError(fmt.Sprintf("Unknown tool: %s", name))
	}
}

// ── Tool Implementations ────────────────────────────────────────────────────

func (s *server) toolRepeat(args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	rr := proxy.RepeatRequest{URL: urlStr}
	if m, ok := args["method"].(string); ok {
		rr.Method = m
	}
	if b, ok := args["body"].(string); ok {
		rr.Body = b
	}
	if t, ok := args["timeout"].(float64); ok {
		rr.Timeout = int(t)
	}
	if h, ok := args["headers"].(map[string]interface{}); ok {
		rr.Headers = make(map[string]string)
		for k, v := range h {
			rr.Headers[k], _ = v.(string)
		}
	}

	resp, err := proxy.Repeat(rr)
	if err != nil {
		return toolError(fmt.Sprintf("repeat failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"status":     resp.Status,
		"statusText": resp.StatusText,
		"headers":    resp.Headers,
		"body":       truncate(resp.Body, 50000),
		"size":       resp.Size,
		"durationMs": resp.DurationMs,
	})
}

func (s *server) toolEncode(args map[string]interface{}) map[string]interface{} {
	input, _ := args["input"].(string)
	encoding, _ := args["encoding"].(string)
	if input == "" || encoding == "" {
		return toolError("input and encoding are required")
	}

	result, err := proxy.Encode(input, encoding)
	if err != nil {
		return toolError(fmt.Sprintf("encode failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"encoding": encoding,
		"input":    input,
		"output":   result,
	})
}

func (s *server) toolDecode(args map[string]interface{}) map[string]interface{} {
	input, _ := args["input"].(string)
	encoding, _ := args["encoding"].(string)
	if input == "" || encoding == "" {
		return toolError("input and encoding are required")
	}

	result, err := proxy.Decode(input, encoding)
	if err != nil {
		return toolError(fmt.Sprintf("decode failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"encoding": encoding,
		"input":    input,
		"output":   result,
	})
}

func (s *server) toolHash(args map[string]interface{}) map[string]interface{} {
	input, _ := args["input"].(string)
	algorithm, _ := args["algorithm"].(string)
	if input == "" || algorithm == "" {
		return toolError("input and algorithm are required")
	}

	result, err := proxy.Hash(input, algorithm)
	if err != nil {
		return toolError(fmt.Sprintf("hash failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"algorithm": algorithm,
		"input":     input,
		"hash":      result,
	})
}

func (s *server) toolSmartDecode(args map[string]interface{}) map[string]interface{} {
	input, _ := args["input"].(string)
	if input == "" {
		return toolError("input is required")
	}

	_, steps := proxy.SmartDecode(input)
	items := make([]map[string]interface{}, len(steps))
	for i, step := range steps {
		items[i] = map[string]interface{}{
			"step":     i + 1,
			"encoding": step.Encoding,
			"input":    step.Input,
			"output":   step.Output,
		}
	}

	return toolResult(map[string]interface{}{
		"input": input,
		"steps": items,
		"total": len(items),
	})
}

func (s *server) toolCompare(args map[string]interface{}) map[string]interface{} {
	item1, _ := args["item1"].(string)
	item2, _ := args["item2"].(string)
	if item1 == "" || item2 == "" {
		return toolError("item1 and item2 are required")
	}

	mode, _ := args["mode"].(string)
	if mode == "bytes" {
		result := proxy.DiffBytes(item1, item2)
		return toolResult(map[string]interface{}{
			"mode":            result.Mode,
			"identical":       result.Identical,
			"size1":           result.Size1,
			"size2":           result.Size2,
			"differenceCount": result.DifferenceCount,
		})
	}

	result := proxy.DiffLines(item1, item2)
	return toolResult(map[string]interface{}{
		"mode":      result.Mode,
		"identical": result.Identical,
		"stats":     result.Stats,
		"diffs":     result.Diffs,
	})
}

func (s *server) toolAnalyze(args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	// Fetch the URL first
	resp, err := proxy.Repeat(proxy.RepeatRequest{URL: urlStr, Method: "GET"})
	if err != nil {
		return toolError(fmt.Sprintf("fetch failed: %s", err))
	}

	// Build a RequestEntry for analysis
	respHeaders := resp.Headers
	entry := &proxy.RequestEntry{
		URL:             urlStr,
		ResponseStatus:  resp.Status,
		ResponseHeaders: respHeaders,
		ResponseBody:    []byte(resp.Body),
	}

	result := proxy.PerformPassiveAnalysis(entry)

	return toolResult(map[string]interface{}{
		"url":             urlStr,
		"status":          resp.Status,
		"technologies":    result.Technologies,
		"securityHeaders": result.SecurityHeaders,
		"cookies":         result.Cookies,
		"cors":            result.CORS,
		"sensitiveData":   result.SensitiveData,
		"findings":        result.Findings,
	})
}

func (s *server) toolScopeAdd(args map[string]interface{}) map[string]interface{} {
	pattern, _ := args["pattern"].(string)
	if pattern == "" {
		return toolError("pattern is required")
	}
	scopeType, _ := args["type"].(string)

	var err error
	switch scopeType {
	case "include":
		err = s.scope.AddInclude(pattern)
	case "exclude":
		err = s.scope.AddExclude(pattern)
	default:
		return toolError("type must be 'include' or 'exclude'")
	}

	if err != nil {
		return toolError(fmt.Sprintf("invalid pattern: %s", err))
	}

	return toolResult(map[string]interface{}{
		"pattern": pattern,
		"type":    scopeType,
		"added":   true,
	})
}

func (s *server) toolScopeCheck(args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	return toolResult(map[string]interface{}{
		"url":     urlStr,
		"inScope": s.scope.InScope(urlStr),
	})
}

func (s *server) toolMatchReplaceAdd(args map[string]interface{}) map[string]interface{} {
	name, _ := args["name"].(string)
	target, _ := args["target"].(string)
	match, _ := args["match"].(string)
	replace, _ := args["replace"].(string)
	isRegex, _ := args["is_regex"].(bool)

	if name == "" || target == "" || match == "" {
		return toolError("name, target, and match are required")
	}

	rule, err := s.matchReplace.AddRule(name, proxy.MatchReplaceTarget(target), match, replace, isRegex)
	if err != nil {
		return toolError(fmt.Sprintf("add rule failed: %s", err))
	}

	if headerName, ok := args["header_name"].(string); ok {
		rule.HeaderName = headerName
	}

	return toolResult(map[string]interface{}{
		"id":      rule.ID,
		"name":    rule.Name,
		"target":  rule.Target,
		"match":   rule.Match,
		"replace": rule.Replace,
		"isRegex": rule.IsRegex,
		"enabled": rule.Enabled,
	})
}

func (s *server) toolMatchReplaceList() map[string]interface{} {
	rules := s.matchReplace.ListRules()
	items := make([]map[string]interface{}, len(rules))
	for i, r := range rules {
		items[i] = map[string]interface{}{
			"id":      r.ID,
			"name":    r.Name,
			"target":  r.Target,
			"match":   r.Match,
			"replace": r.Replace,
			"isRegex": r.IsRegex,
			"enabled": r.Enabled,
		}
	}
	return toolResult(map[string]interface{}{
		"total": len(items),
		"rules": items,
	})
}

func (s *server) toolMatchReplaceRemove(args map[string]interface{}) map[string]interface{} {
	id, _ := args["id"].(string)
	if id == "" {
		return toolError("id is required")
	}
	if err := s.matchReplace.RemoveRule(id); err != nil {
		return toolError(err.Error())
	}
	return toolResult(map[string]interface{}{"removed": id})
}

func (s *server) toolMatchReplaceToggle(args map[string]interface{}) map[string]interface{} {
	id, _ := args["id"].(string)
	enabled, _ := args["enabled"].(bool)
	if id == "" {
		return toolError("id is required")
	}
	if err := s.matchReplace.ToggleRule(id, enabled); err != nil {
		return toolError(err.Error())
	}
	return toolResult(map[string]interface{}{"id": id, "enabled": enabled})
}

func (s *server) toolMatchReplaceTest(args map[string]interface{}) map[string]interface{} {
	match, _ := args["match"].(string)
	replace, _ := args["replace"].(string)
	input, _ := args["input"].(string)
	isRegex, _ := args["is_regex"].(bool)

	if match == "" || input == "" {
		return toolError("match and input are required")
	}

	result, err := s.matchReplace.TestRule(match, replace, input, isRegex)
	if err != nil {
		return toolError(fmt.Sprintf("test failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"input":    input,
		"output":   result,
		"modified": input != result,
	})
}

func (s *server) toolIntruder(args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	method := "GET"
	if m, ok := args["method"].(string); ok && m != "" {
		method = strings.ToUpper(m)
	}

	attackType := proxy.AttackSniper
	if at, ok := args["attack_type"].(string); ok && at != "" {
		switch strings.ToLower(strings.ReplaceAll(at, "-", "_")) {
		case "sniper":
			attackType = proxy.AttackSniper
		case "battering_ram", "batteringram":
			attackType = proxy.AttackBatteringRam
		case "pitchfork":
			attackType = proxy.AttackPitchfork
		case "cluster_bomb", "clusterbomb":
			attackType = proxy.AttackClusterBomb
		}
	}

	var payloads []string
	if pl, ok := args["payloads"].([]interface{}); ok {
		for _, p := range pl {
			if s, ok := p.(string); ok {
				payloads = append(payloads, s)
			}
		}
	}
	if len(payloads) == 0 {
		return toolError("payloads array is required and must not be empty")
	}

	// Build HTTP template from URL, method, headers, body
	cleanURL := strings.ReplaceAll(urlStr, "\u00a7", "")
	cleanURL = strings.ReplaceAll(cleanURL, "\u00a7", "")
	parsedURL, _ := url.Parse(cleanURL)
	host := ""
	if parsedURL != nil {
		host = parsedURL.Host
	}

	var tmpl strings.Builder
	tmpl.WriteString(method + " " + urlStr + " HTTP/1.1\n")
	if host != "" {
		tmpl.WriteString("Host: " + host + "\n")
	}
	if h, ok := args["headers"].(string); ok && h != "" {
		var hdrs map[string]string
		if json.Unmarshal([]byte(h), &hdrs) == nil {
			for k, v := range hdrs {
				tmpl.WriteString(k + ": " + v + "\n")
			}
		}
	}
	tmpl.WriteString("\n")
	if body, ok := args["body"].(string); ok && body != "" {
		tmpl.WriteString(body)
	}

	cfg := proxy.IntruderConfig{
		Template:    tmpl.String(),
		Payloads:    payloads,
		AttackType:  attackType,
		Concurrency: 10,
	}

	resultCh := make(chan proxy.IntruderResult, 100)
	var results []map[string]interface{}
	go func() {
		proxy.RunIntruder(context.Background(), cfg, resultCh)
	}()

	for r := range resultCh {
		item := map[string]interface{}{
			"payload":          r.Payload,
			"status_code":      r.Status,
			"body_length":      r.Length,
			"response_time_ms": r.Duration,
		}
		if r.Error != "" {
			item["error"] = r.Error
		}
		results = append(results, item)
	}

	return toolResult(map[string]interface{}{
		"results": results,
		"total":   len(results),
	})
}

func (s *server) toolScan(args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "http://" + urlStr
	}

	timeout := 30
	if t, ok := args["timeout"].(float64); ok && t > 0 {
		timeout = int(t)
	}

	sc := scanner.New(10, time.Duration(timeout)*time.Second)

	if checksRaw, ok := args["checks"].([]interface{}); ok && len(checksRaw) > 0 {
		var names []string
		for _, c := range checksRaw {
			if name, ok := c.(string); ok {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			sc.FilterChecks(names)
		}
	}

	findings := sc.Scan(urlStr)

	items := make([]map[string]interface{}, len(findings))
	for i, f := range findings {
		items[i] = map[string]interface{}{
			"check_name":  f.CheckName,
			"severity":    string(f.Severity),
			"title":       f.CheckName,
			"description": f.Description,
			"evidence":    f.Evidence,
		}
	}

	return toolResult(map[string]interface{}{
		"url":      urlStr,
		"findings": items,
		"total":    len(items),
	})
}

// ── Helpers ─────────────────────────────────────────────────────────────────

func toolResult(data map[string]interface{}) map[string]interface{} {
	content, _ := json.Marshal(data)
	return map[string]interface{}{
		"content": []map[string]interface{}{
			{"type": "text", "text": string(content)},
		},
	}
}

func toolError(msg string) map[string]interface{} {
	errJSON, _ := json.Marshal(map[string]string{"error": msg})
	return map[string]interface{}{
		"content": []map[string]interface{}{
			{"type": "text", "text": string(errJSON)},
		},
		"isError": true,
	}
}

func writeResult(w io.Writer, id interface{}, result interface{}) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintf(w, "%s\n", data)
}

func writeError(w io.Writer, id interface{}, code int, message string) {
	resp := map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	data, _ := json.Marshal(resp)
	fmt.Fprintf(w, "%s\n", data)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + fmt.Sprintf("... [truncated, total %d bytes]", len(s))
}
