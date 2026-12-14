// Package mcp provides an MCP stdio server for pry.
// Tools: repeat, encode, decode, hash, smart-decode, analyze, compare,
// scope-add, scope-check,
// match-replace-add, match-replace-list, match-replace-remove,
// match-replace-toggle, match-replace-test,
// intruder, scan,
// crawler-start, sequencer-analyze, tracker-list, tracker-import,
// report-generate, history-search.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/burp"
	"github.com/loudmumble/pry/internal/config"
	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/loudmumble/pry/internal/report"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/sequencer"
	"github.com/loudmumble/pry/internal/tracker"
)

const serverName = "pry"

// toolTimeout is the maximum duration a single tool invocation may run.
const toolTimeout = 5 * time.Minute

const (
	mcpMaxTCPConns     = 32
	mcpTCPReadDeadline = 5 * time.Minute
)

// Serve runs the MCP stdio server. It opens the shared proxy history DB on demand.
func Serve(in io.Reader, out io.Writer) error {
	s := &server{
		comparer:     proxy.NewComparerStore(),
		scope:        proxy.NewScope(),
		matchReplace: proxy.NewMatchReplaceEngine(),
		out:          out,
	}
	s.matchReplace.SetScope(s.scope.InScope)
	s.loadMatchReplace()
	return s.run(in)
}

// ServeWithHistoryDB runs the MCP stdio server using the provided proxy history
// database instead of opening its own. This ensures the MCP server reads from
// the same database that the proxy writes to.
func ServeWithHistoryDB(in io.Reader, out io.Writer, db *proxy.HistoryDB) error {
	s := &server{
		comparer:     proxy.NewComparerStore(),
		scope:        proxy.NewScope(),
		matchReplace: proxy.NewMatchReplaceEngine(),
		out:          out,
		historyDB:    db,
	}
	s.matchReplace.SetScope(s.scope.InScope)
	s.loadMatchReplace()
	return s.run(in)
}

func (s *server) run(in io.Reader) error {
	out := s.out
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	conn, _ := in.(net.Conn)

	for {
		if conn != nil {
			_ = conn.SetReadDeadline(time.Now().Add(mcpTCPReadDeadline))
		}
		if !sc.Scan() {
			break
		}
		line := sc.Text()
		if line == "" {
			continue
		}

		var request map[string]interface{}
		if err := json.Unmarshal([]byte(line), &request); err != nil {
			writeError(out, nil, -32700, "Parse error")
			if s.strict {
				return fmt.Errorf("mcp: closing connection after a line that is not JSON-RPC")
			}
			continue
		}
		if s.strict {
			if ver, _ := request["jsonrpc"].(string); ver != "2.0" {
				writeError(out, request["id"], -32600, "Invalid Request: jsonrpc must be \"2.0\"")
				return fmt.Errorf("mcp: closing connection with non-2.0 jsonrpc")
			}
		}

		method, _ := request["method"].(string)
		id := request["id"]

		switch method {
		case "initialize":
			writeResult(out, id, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]interface{}{
					"tools":     map[string]interface{}{},
					"resources": map[string]interface{}{},
				},
				"serverInfo": map[string]interface{}{
					"name":    serverName,
					"version": config.Version,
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
		case "resources/list":
			writeResult(out, id, map[string]interface{}{
				"resources": resourceList(),
			})
		case "resources/read":
			params, _ := request["params"].(map[string]interface{})
			uri, _ := params["uri"].(string)
			s.handleResourceRead(id, uri)
		default:
			writeError(out, id, -32601, fmt.Sprintf("Method not found: %s", method))
		}
	}

	return sc.Err()
}

func (s *server) handleResourceRead(id interface{}, uri string) {
	if uri != "pry://history" {
		writeError(s.out, id, -32602, fmt.Sprintf("Unknown resource URI: %s", uri))
		return
	}
	res := s.toolHistorySearch(map[string]interface{}{"limit": float64(50)})
	raw, _ := json.Marshal(res)
	writeResult(s.out, id, map[string]interface{}{
		"contents": []map[string]interface{}{
			{
				"uri":      "pry://history",
				"mimeType": "application/json",
				"text":     string(raw),
			},
		},
	})
}

// ServeStdio runs the MCP server on stdin/stdout.
func ServeStdio() error {
	return Serve(os.Stdin, os.Stdout)
}

// ServeTCP starts a TCP-based MCP server on the given address (e.g. "127.0.0.1:9876").
// Each accepted connection gets its own MCP server instance. The context controls
// the listener lifetime; cancel it to stop accepting new connections.
func ServeTCP(ctx context.Context, addr string, historyDB *proxy.HistoryDB) (net.Listener, error) {
	return ServeTCPWithProxy(ctx, addr, nil, historyDB)
}

// ServeTCPWithProxy starts a TCP-based MCP server attached to a live running
// Proxy instance so scope rules and match/replace rules are shared across MCP
// clients and the proxy in real time.
func ServeTCPWithProxy(ctx context.Context, addr string, liveProxy *proxy.Proxy, historyDB *proxy.HistoryDB) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}

	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	sem := make(chan struct{}, mcpMaxTCPConns)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			select {
			case sem <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
			go func(c net.Conn) {
				defer func() {
					<-sem
					_ = c.Close()
				}()
				var scope *proxy.Scope
				var mr *proxy.MatchReplaceEngine
				if liveProxy != nil {
					scope = liveProxy.Scope()
					mr = liveProxy.MatchReplace()
				} else {
					scope = proxy.NewScope()
					mr = proxy.NewMatchReplaceEngine()
				}
				mr.SetScope(scope.InScope)
				s := &server{
					comparer:     proxy.NewComparerStore(),
					scope:        scope,
					matchReplace: mr,
					out:          c,
					historyDB:    historyDB,
					// A TCP peer that sends anything but JSON-RPC is dropped:
					// otherwise a web page could POST a JSON line to this port
					// from the user's browser (the HTTP header lines would be
					// skipped as parse errors and the body executed).
					strict: true,
				}
				if liveProxy == nil {
					s.loadMatchReplace()
				}
				_ = s.run(c)
			}(conn)
		}
	}()

	return ln, nil
}

type server struct {
	comparer     *proxy.ComparerStore
	scope        *proxy.Scope
	matchReplace *proxy.MatchReplaceEngine
	out          io.Writer
	historyDB    *proxy.HistoryDB // optional: injected proxy history DB
	strict       bool             // end the session on the first line that is not JSON
}

// matchReplacePath is the rules file shared with the GUI and the CLI proxy.
// Tests point it at a temporary directory.
var matchReplacePath = proxy.DefaultMatchReplacePath

// loadMatchReplace adds the saved match/replace rules to the server's engine.
func (s *server) loadMatchReplace() {
	skipped, err := s.matchReplace.LoadFile(matchReplacePath())
	if err != nil {
		log.Printf("mcp: match/replace rules not loaded: %v", err)
	}
	for _, e := range skipped {
		log.Printf("mcp: match/replace %v (skipped)", e)
	}
}

// saveMatchReplace writes the rules back so the change outlives the session.
func (s *server) saveMatchReplace() error {
	return s.matchReplace.SaveFile(matchReplacePath())
}

// resourceList returns MCP resource descriptors exposed by pry.
func resourceList() []map[string]interface{} {
	return []map[string]interface{}{
		{
			"uri":         "pry://history",
			"name":        "Proxy History",
			"description": "HTTP request/response history captured by the proxy.",
			"mimeType":    "application/json",
		},
	}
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
			"description": "Add a regex pattern (include or exclude) to this session's scope. Once set, repeat, intruder, scan and crawler-start refuse out-of-scope targets and the crawl stays in scope.",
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
					"name":          map[string]interface{}{"type": "string", "description": "Rule name."},
					"target":        map[string]interface{}{"type": "string", "enum": []string{"request_header", "request_body", "request_url", "response_header", "response_body", "request_first_line", "request_header_add", "response_header_add", "request_header_remove", "response_header_remove"}, "description": "What to match against. *_header_add adds the header in replace (\"Name: value\"); *_header_remove removes headers whose name matches match."},
					"match":         map[string]interface{}{"type": "string", "description": "String or regex pattern to match."},
					"replace":       map[string]interface{}{"type": "string", "description": "Replacement string."},
					"is_regex":      map[string]interface{}{"type": "boolean", "description": "Treat match as regex (default: false)."},
					"header_name":   map[string]interface{}{"type": "string", "description": "Specific header name (for header targets)."},
					"in_scope_only": map[string]interface{}{"type": "boolean", "description": "Apply only to in-scope requests."},
				},
				"required": []string{"name", "target"},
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
					"profile": map[string]interface{}{"type": "string", "description": "Predefined scan profile (quick, normal, deep, api, passive); cannot be combined with checks."},
					"timeout": map[string]interface{}{"type": "integer", "description": "Per-request timeout in seconds (default: 30)."},
				},
				"required": []string{"url"},
			},
		},
		// ── New tools ──
		{
			"name":        "crawler-start",
			"description": "Start a web crawl from a seed URL, discovering links, forms, and endpoints.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"url":       map[string]interface{}{"type": "string", "description": "Seed URL to crawl."},
					"max_depth": map[string]interface{}{"type": "integer", "description": "Maximum link-following depth (default: 3)."},
					"max_pages": map[string]interface{}{"type": "integer", "description": "Maximum pages to crawl (default: 100)."},
				},
				"required": []string{"url"},
			},
		},
		{
			"name":        "sequencer-analyze",
			"description": "Analyze a list of tokens for randomness quality using entropy, FIPS 140-2, and compression tests.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"tokens": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "List of tokens to analyze (minimum 2)."},
				},
				"required": []string{"tokens"},
			},
		},
		{
			"name":        "tracker-list",
			"description": "List tracked vulnerability issues with optional filters.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"status":   map[string]interface{}{"type": "string", "description": "Filter by status (new, confirmed, fixed, false_positive, accepted, retest)."},
					"severity": map[string]interface{}{"type": "string", "description": "Filter by severity (critical, high, medium, low, info)."},
					"limit":    map[string]interface{}{"type": "integer", "description": "Max results (default: 50)."},
				},
			},
		},
		{
			"name":        "tracker-import",
			"description": "Import scanner findings JSON into the issue tracker.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"findings": map[string]interface{}{"type": "string", "description": "JSON array of scanner findings to import."},
				},
				"required": []string{"findings"},
			},
		},
		{
			"name":        "tracker-add",
			"description": "Add a single vulnerability issue to the tracker. Returns the assigned issue ID.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"check_name":  map[string]interface{}{"type": "string", "description": "Issue/check name (required)."},
					"url":         map[string]interface{}{"type": "string", "description": "Affected URL (required)."},
					"severity":    map[string]interface{}{"type": "string", "description": "Severity: critical, high, medium, low, info (default: info)."},
					"confidence":  map[string]interface{}{"type": "string", "description": "Confidence: certain, firm, tentative (default: tentative)."},
					"parameter":   map[string]interface{}{"type": "string", "description": "Affected parameter."},
					"description": map[string]interface{}{"type": "string", "description": "Issue description."},
					"evidence":    map[string]interface{}{"type": "string", "description": "Supporting evidence."},
					"remediation": map[string]interface{}{"type": "string", "description": "Remediation guidance."},
				},
				"required": []string{"check_name", "url"},
			},
		},
		{
			"name":        "tracker-export",
			"description": "Export tracked issues as JSON, CSV, or SARIF. Returns the serialized document.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"format":   map[string]interface{}{"type": "string", "description": "Export format: json, csv, sarif (default: json)."},
					"status":   map[string]interface{}{"type": "string", "description": "Filter by status."},
					"severity": map[string]interface{}{"type": "string", "description": "Filter by severity."},
				},
			},
		},
		{
			"name":        "report-generate",
			"description": "Generate a vulnerability report from tracked issues.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"format": map[string]interface{}{"type": "string", "description": "Report format: html, json, or csv (default: json)."},
					"title":  map[string]interface{}{"type": "string", "description": "Report title."},
					"target": map[string]interface{}{"type": "string", "description": "Target description."},
				},
			},
		},
		{
			"name":        "history-search",
			"description": "Search proxy history by query string (FTS) or list recent entries.",
			"inputSchema": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"query": map[string]interface{}{"type": "string", "description": "Search query (FTS5 expression, or empty for recent)."},
					"limit": map[string]interface{}{"type": "integer", "description": "Max results (default: 50)."},
				},
			},
		},
	}
}

func (s *server) callTool(name string, args map[string]interface{}) map[string]interface{} {
	// Wrap every tool invocation with a 5-minute timeout.
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()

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
		return s.toolIntruder(ctx, args)
	case "scan":
		return s.toolScan(ctx, args)
	case "crawler-start":
		return s.toolCrawlerStart(ctx, args)
	case "sequencer-analyze":
		return s.toolSequencerAnalyze(args)
	case "tracker-list":
		return s.toolTrackerList(args)
	case "tracker-import":
		return s.toolTrackerImport(args)
	case "tracker-add":
		return s.toolTrackerAdd(args)
	case "tracker-export":
		return s.toolTrackerExport(args)
	case "report-generate":
		return s.toolReportGenerate(args)
	case "history-search":
		return s.toolHistorySearch(args)
	default:
		return toolError(fmt.Sprintf("Unknown tool: %s", name))
	}
}

// ── Tool Implementations ────────────────────────────────────────────────────

// requireInScope refuses a target that the scope set with scope-add excludes.
// With no scope patterns every URL is in scope.
func (s *server) requireInScope(target string) map[string]interface{} {
	if s.scope.InScope(target) {
		return nil
	}
	return toolError(fmt.Sprintf("%s is out of scope (see scope-add / scope-check)", target))
}

func scanProfileNames() []string {
	var names []string
	for _, p := range scanner.GetProfiles() {
		names = append(names, p.Name)
	}
	return names
}

func (s *server) toolRepeat(args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	if errResult := s.requireInScope(urlStr); errResult != nil {
		return errResult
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

	if name == "" || target == "" {
		return toolError("name and target are required")
	}
	headerName, _ := args["header_name"].(string)
	inScopeOnly, _ := args["in_scope_only"].(bool)

	rule, err := s.matchReplace.AddRuleFull(proxy.MatchReplaceRule{
		Name: name, Target: proxy.MatchReplaceTarget(target), Match: match, Replace: replace,
		IsRegex: isRegex, HeaderName: headerName, InScopeOnly: inScopeOnly, Enabled: true,
	})
	if err != nil {
		return toolError(fmt.Sprintf("add rule failed: %s", err))
	}
	if err := s.saveMatchReplace(); err != nil {
		return toolError(fmt.Sprintf("rule added but not saved: %s", err))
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
	if err := s.saveMatchReplace(); err != nil {
		return toolError(fmt.Sprintf("rule removed but not saved: %s", err))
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
	if err := s.saveMatchReplace(); err != nil {
		return toolError(fmt.Sprintf("rule changed but not saved: %s", err))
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

func (s *server) toolIntruder(ctx context.Context, args map[string]interface{}) map[string]interface{} {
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
		default:
			return toolError(fmt.Sprintf("unknown attack_type %q (use sniper, battering_ram, pitchfork or cluster_bomb)", at))
		}
	}

	var payloads []string
	if pl, ok := args["payloads"].([]interface{}); ok {
		for _, p := range pl {
			if str, ok := p.(string); ok {
				payloads = append(payloads, str)
			}
		}
	}
	if len(payloads) == 0 {
		return toolError("payloads array is required and must not be empty")
	}

	// Build HTTP template from URL, method, headers, body
	cleanURL := strings.ReplaceAll(urlStr, "\u00a7", "")
	if errResult := s.requireInScope(cleanURL); errResult != nil {
		return errResult
	}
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
		proxy.RunIntruder(ctx, cfg, resultCh)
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

func (s *server) toolScan(ctx context.Context, args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "http://" + urlStr
	}
	if errResult := s.requireInScope(urlStr); errResult != nil {
		return errResult
	}

	timeout := 30
	if t, ok := args["timeout"].(float64); ok && t > 0 {
		timeout = int(t)
	}

	sc := scanner.New(10, time.Duration(timeout)*time.Second)

	profileName, _ := args["profile"].(string)
	var profile *scanner.ScanProfile
	if profileName != "" {
		if profile = scanner.GetProfile(profileName); profile == nil {
			return toolError(fmt.Sprintf("unknown profile %q (use %s)", profileName, strings.Join(scanProfileNames(), ", ")))
		}
	}

	if checksRaw, ok := args["checks"].([]interface{}); ok && len(checksRaw) > 0 {
		if profile != nil {
			return toolError("profile and checks cannot be used together")
		}
		var names []string
		for _, c := range checksRaw {
			if name, ok := c.(string); ok {
				names = append(names, name)
			}
		}
		if unknown := sc.UnknownChecks(names); len(unknown) > 0 {
			return toolError(fmt.Sprintf("unknown check(s): %s", strings.Join(unknown, ", ")))
		}
		if len(names) > 0 {
			sc.FilterChecks(names)
		}
	}

	// Use a channel to respect context cancellation.
	type scanResult struct {
		findings []scanner.Finding
	}
	ch := make(chan scanResult, 1)
	go func() {
		if profile != nil {
			findings, _ := sc.ScanWithProfile(urlStr, profile.Name)
			ch <- scanResult{findings: findings}
			return
		}
		ch <- scanResult{findings: sc.Scan(urlStr)}
	}()

	var findings []scanner.Finding
	select {
	case <-ctx.Done():
		return toolError("scan timed out")
	case r := <-ch:
		findings = r.findings
	}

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

// ── New tool implementations ─────────────────────────────────────

func (s *server) toolCrawlerStart(ctx context.Context, args map[string]interface{}) map[string]interface{} {
	urlStr, _ := args["url"].(string)
	if urlStr == "" {
		return toolError("url is required")
	}

	if errResult := s.requireInScope(urlStr); errResult != nil {
		return errResult
	}

	maxDepth := 3
	if d, ok := args["max_depth"].(float64); ok && d > 0 {
		maxDepth = int(d)
	}
	maxPages := 100
	if p, ok := args["max_pages"].(float64); ok && p > 0 {
		maxPages = int(p)
	}

	cfg := crawler.CrawlConfig{
		Seeds:       []string{urlStr},
		MaxDepth:    maxDepth,
		MaxPages:    maxPages,
		Concurrency: 5,
		Timeout:     10 * time.Second,
	}
	// Keep the crawl inside the scope set with scope-add.
	for _, p := range s.scope.Patterns() {
		if ex, ok := strings.CutPrefix(p, "!"); ok {
			cfg.ExcludePatterns = append(cfg.ExcludePatterns, ex)
		} else {
			cfg.ScopePatterns = append(cfg.ScopePatterns, p)
		}
	}

	c := crawler.New(cfg)

	type crawlOut struct {
		graph *crawler.CrawlGraph
		err   error
	}
	ch := make(chan crawlOut, 1)
	go func() {
		g, err := c.Start(ctx)
		ch <- crawlOut{graph: g, err: err}
	}()

	var graph *crawler.CrawlGraph
	select {
	case <-ctx.Done():
		c.Stop()
		return toolError("crawl timed out")
	case out := <-ch:
		if out.err != nil {
			return toolError(fmt.Sprintf("crawl failed: %s", out.err))
		}
		graph = out.graph
	}

	urls := make([]string, 0, len(graph.Nodes))
	for u := range graph.Nodes {
		urls = append(urls, u)
	}

	return toolResult(map[string]interface{}{
		"seed":       urlStr,
		"pages":      len(graph.Nodes),
		"urls":       urls,
		"edge_count": len(graph.Edges),
	})
}

func (s *server) toolSequencerAnalyze(args map[string]interface{}) map[string]interface{} {
	tokensRaw, ok := args["tokens"].([]interface{})
	if !ok || len(tokensRaw) == 0 {
		return toolError("tokens array is required")
	}

	tokens := make([]string, 0, len(tokensRaw))
	for _, t := range tokensRaw {
		if str, ok := t.(string); ok {
			tokens = append(tokens, str)
		}
	}

	result, err := sequencer.AnalyzeTokens(tokens)
	if err != nil {
		return toolError(fmt.Sprintf("analysis failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"token_count":       result.TokenCount,
		"token_length":      result.TokenLength,
		"overall_score":     result.OverallScore,
		"overall_rating":    result.OverallRating,
		"compression_ratio": result.CompressionRatio,
		"autocorrelation":   result.Autocorrelation,
		"fips_all_passed":   result.FIPSResults.AllPassed,
	})
}

func (s *server) toolTrackerList(args map[string]interface{}) map[string]interface{} {
	home, _ := os.UserHomeDir()
	dbPath := filepath.Join(home, ".pry", "tracker.db")

	t, err := tracker.OpenTracker(dbPath)
	if err != nil {
		return toolError(fmt.Sprintf("open tracker: %s", err))
	}
	defer t.Close()

	filter := tracker.IssueFilter{}
	if st, ok := args["status"].(string); ok && st != "" {
		filter.Status = tracker.IssueStatus(st)
	}
	if sev, ok := args["severity"].(string); ok && sev != "" {
		filter.Severity = sev
	}

	limit := 50
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
	}

	issues, err := t.ListIssues(filter, limit, 0)
	if err != nil {
		return toolError(fmt.Sprintf("list issues: %s", err))
	}

	items := make([]map[string]interface{}, len(issues))
	for i, iss := range issues {
		items[i] = map[string]interface{}{
			"id":        iss.ID,
			"check":     iss.CheckName,
			"severity":  iss.Severity,
			"status":    string(iss.Status),
			"url":       iss.URL,
			"parameter": iss.Parameter,
		}
	}

	return toolResult(map[string]interface{}{
		"total":  len(items),
		"issues": items,
	})
}

func (s *server) toolTrackerImport(args map[string]interface{}) map[string]interface{} {
	findingsJSON, _ := args["findings"].(string)
	if findingsJSON == "" {
		return toolError("findings JSON string is required")
	}

	var findings []scanner.Finding
	if err := json.Unmarshal([]byte(findingsJSON), &findings); err != nil {
		return toolError(fmt.Sprintf("parse findings: %s", err))
	}

	home, _ := os.UserHomeDir()
	dbPath := filepath.Join(home, ".pry", "tracker.db")

	t, err := tracker.OpenTracker(dbPath)
	if err != nil {
		return toolError(fmt.Sprintf("open tracker: %s", err))
	}
	defer t.Close()

	imported, err := t.ImportFromScanner(findings)
	if err != nil {
		return toolError(fmt.Sprintf("import failed: %s", err))
	}

	return toolResult(map[string]interface{}{
		"imported": imported,
		"total":    len(findings),
	})
}

func (s *server) toolTrackerAdd(args map[string]interface{}) map[string]interface{} {
	checkName, _ := args["check_name"].(string)
	urlArg, _ := args["url"].(string)
	if checkName == "" || urlArg == "" {
		return toolError("check_name and url are required")
	}

	severity, _ := args["severity"].(string)
	if severity == "" {
		severity = "info"
	}
	confidence, _ := args["confidence"].(string)
	if confidence == "" {
		confidence = "tentative"
	}
	parameter, _ := args["parameter"].(string)
	description, _ := args["description"].(string)
	evidence, _ := args["evidence"].(string)
	remediation, _ := args["remediation"].(string)

	home, _ := os.UserHomeDir()
	dbPath := filepath.Join(home, ".pry", "tracker.db")
	t, err := tracker.OpenTracker(dbPath)
	if err != nil {
		return toolError(fmt.Sprintf("open tracker: %s", err))
	}
	defer t.Close()

	issue := tracker.Issue{
		CheckName:   checkName,
		Severity:    strings.ToLower(severity),
		Confidence:  strings.ToLower(confidence),
		URL:         urlArg,
		Parameter:   parameter,
		Description: description,
		Evidence:    evidence,
		Remediation: remediation,
	}
	if err := t.CreateIssue(issue); err != nil {
		return toolError(fmt.Sprintf("create issue: %s", err))
	}

	id := tracker.IssueID(issue.CheckName, issue.URL, issue.Parameter, issue.Evidence)
	return toolResult(map[string]interface{}{
		"id":       id,
		"check":    checkName,
		"severity": issue.Severity,
		"url":      urlArg,
	})
}

func (s *server) toolTrackerExport(args map[string]interface{}) map[string]interface{} {
	format, _ := args["format"].(string)
	format = strings.ToLower(format)
	if format == "" {
		format = "json"
	}

	home, _ := os.UserHomeDir()
	dbPath := filepath.Join(home, ".pry", "tracker.db")
	t, err := tracker.OpenTracker(dbPath)
	if err != nil {
		return toolError(fmt.Sprintf("open tracker: %s", err))
	}
	defer t.Close()

	filter := tracker.IssueFilter{}
	if st, ok := args["status"].(string); ok {
		filter.Status = tracker.IssueStatus(st)
	}
	if sev, ok := args["severity"].(string); ok {
		filter.Severity = sev
	}

	issues, err := t.ListIssues(filter, 10000, 0)
	if err != nil {
		return toolError(fmt.Sprintf("list issues: %s", err))
	}
	if filter.Status == "" {
		issues = tracker.WithoutFalsePositives(issues)
	}

	findings := make([]burp.Finding, 0, len(issues))
	for _, iss := range issues {
		host, path := splitTrackerURL(iss.URL)
		findings = append(findings, burp.Finding{
			ID:          iss.ID,
			Name:        iss.CheckName,
			Host:        host,
			Path:        path,
			Severity:    iss.Severity,
			Confidence:  iss.Confidence,
			Description: iss.Description,
			Remediation: iss.Remediation,
			Source:      "pry-tracker",
		})
	}

	var out []byte
	switch format {
	case "json":
		out, err = burp.ExportFindingsJSON(findings)
	case "csv":
		out = []byte(burp.ExportFindingsCSV(findings))
	case "sarif":
		out, err = burp.ExportFindingsSARIF(findings)
	default:
		return toolError(fmt.Sprintf("unsupported format: %s (json, csv, sarif)", format))
	}
	if err != nil {
		return toolError(fmt.Sprintf("export: %s", err))
	}

	return toolResult(map[string]interface{}{
		"format":   format,
		"count":    len(findings),
		"document": string(out),
	})
}

// splitTrackerURL separates a URL into "scheme://host" and "path?query" for
// finding-style export. Non-URL inputs are returned as the host with empty path.
func splitTrackerURL(raw string) (host, path string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw, ""
	}
	host = u.Scheme + "://" + u.Host
	path = u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return host, path
}

func (s *server) toolReportGenerate(args map[string]interface{}) map[string]interface{} {
	format := "json"
	if f, ok := args["format"].(string); ok && f != "" {
		format = strings.ToLower(f)
	}

	home, _ := os.UserHomeDir()
	dbPath := filepath.Join(home, ".pry", "tracker.db")

	t, err := tracker.OpenTracker(dbPath)
	if err != nil {
		return toolError(fmt.Sprintf("open tracker: %s", err))
	}
	defer t.Close()

	issues, err := t.ListIssues(tracker.IssueFilter{}, 10000, 0)
	if err != nil {
		return toolError(fmt.Sprintf("list issues: %s", err))
	}
	issues = tracker.WithoutFalsePositives(issues)

	cfg := report.ReportConfig{
		IncludeEvidence: true,
	}
	if title, ok := args["title"].(string); ok {
		cfg.Title = title
	}
	if target, ok := args["target"].(string); ok {
		cfg.Target = target
	}

	data := report.ReportData{
		Config:     cfg,
		Issues:     issues,
		ScanDate:   time.Now(),
		Statistics: report.ComputeStats(issues),
	}

	var output []byte
	switch format {
	case "html":
		output, err = report.GenerateHTML(data)
	case "csv":
		output, err = report.GenerateCSV(issues)
	default:
		output, err = report.GenerateJSON(data)
	}
	if err != nil {
		return toolError(fmt.Sprintf("generate report: %s", err))
	}

	return toolResult(map[string]interface{}{
		"format": format,
		"size":   len(output),
		"report": truncate(string(output), 100000),
	})
}

func (s *server) toolHistorySearch(args map[string]interface{}) map[string]interface{} {
	query, _ := args["query"].(string)
	limit := 50
	if l, ok := args["limit"].(float64); ok && l > 0 {
		limit = int(l)
		if limit > 500 {
			limit = 500
		}
	}

	// Use the shared proxy HistoryDB when available; otherwise open ~/.pry/history.db
	// using the same proxy.HistoryDB schema so we never collide with proxy writes.
	if s.historyDB != nil {
		return s.searchProxyHistoryWith(s.historyDB, query, limit)
	}

	db, err := proxy.OpenHistoryDB()
	if err != nil {
		return toolError(fmt.Sprintf("open history db: %s", err))
	}
	defer db.Close()

	return s.searchProxyHistoryWith(db, query, limit)
}

// searchProxyHistoryWith uses proxy.HistoryDB to search entries.
func (s *server) searchProxyHistoryWith(db *proxy.HistoryDB, query string, limit int) map[string]interface{} {
	var entries []*proxy.RequestEntry
	var err error

	if query == "" {
		entries, err = db.GetEntries(limit, 0)
	} else {
		entries, err = db.SearchEntries(query, limit)
	}
	if err != nil {
		return toolError(fmt.Sprintf("search failed: %s", err))
	}

	items := make([]map[string]interface{}, len(entries))
	for i, e := range entries {
		items[i] = map[string]interface{}{
			"id":          e.ID,
			"method":      e.Method,
			"host":        e.Host,
			"path":        e.Path,
			"url":         e.URL,
			"status_code": e.ResponseStatus,
			"duration_ms": e.DurationMs,
			"highlight":   e.Highlight,
			"comment":     e.Comment,
		}
	}

	return toolResult(map[string]interface{}{
		"query":   query,
		"total":   len(items),
		"results": items,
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
