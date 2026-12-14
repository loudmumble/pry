package mcp

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestServe_Initialize(t *testing.T) {
	req := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	in := strings.NewReader(req + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("parse error: %v\nraw: %s", err, out.String())
	}

	result := resp["result"].(map[string]interface{})
	info := result["serverInfo"].(map[string]interface{})
	if info["name"] != serverName {
		t.Errorf("expected name %q, got %q", serverName, info["name"])
	}
}

func TestServe_ToolsList(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	list := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	in := strings.NewReader(init + "\n" + list + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}

	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &resp); err != nil {
		t.Fatalf("parse error: %v", err)
	}

	result := resp["result"].(map[string]interface{})
	tools := result["tools"].([]interface{})

	expectedTools := map[string]bool{
		"repeat":               false,
		"encode":               false,
		"decode":               false,
		"hash":                 false,
		"smart-decode":         false,
		"compare":              false,
		"analyze":              false,
		"scope-add":            false,
		"scope-check":          false,
		"match-replace-add":    false,
		"match-replace-list":   false,
		"match-replace-remove": false,
		"match-replace-toggle": false,
		"match-replace-test":   false,
	}

	for _, tool := range tools {
		tm := tool.(map[string]interface{})
		name, _ := tm["name"].(string)
		if _, exists := expectedTools[name]; exists {
			expectedTools[name] = true
		}
	}

	for name, found := range expectedTools {
		if !found {
			t.Errorf("expected tool %q not in tools/list", name)
		}
	}
}

func TestServe_Encode(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"encode","arguments":{"input":"hello","encoding":"base64"}}}`
	in := strings.NewReader(init + "\n" + call + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}

	data := parseToolResult(t, lines[1])
	if data["output"] != "aGVsbG8=" {
		t.Errorf("expected base64 of 'hello' = 'aGVsbG8=', got %v", data["output"])
	}
}

func TestServe_Decode(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decode","arguments":{"input":"aGVsbG8=","encoding":"base64"}}}`
	in := strings.NewReader(init + "\n" + call + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	data := parseToolResult(t, lines[1])
	if data["output"] != "hello" {
		t.Errorf("expected 'hello', got %v", data["output"])
	}
}

func TestServe_Hash(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hash","arguments":{"input":"test","algorithm":"md5"}}}`
	in := strings.NewReader(init + "\n" + call + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	data := parseToolResult(t, lines[1])
	if data["hash"] != "098f6bcd4621d373cade4e832627b4f6" {
		t.Errorf("unexpected md5 hash: %v", data["hash"])
	}
}

func TestServe_Compare(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"compare","arguments":{"item1":"line1\nline2","item2":"line1\nline3"}}}`
	in := strings.NewReader(init + "\n" + call + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	data := parseToolResult(t, lines[1])
	if data["identical"] != false {
		t.Error("expected items to not be identical")
	}
}

func TestServe_MatchReplaceFlow(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	add := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"match-replace-add","arguments":{"name":"test-rule","target":"request_body","match":"foo","replace":"bar"}}}`
	list := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"match-replace-list","arguments":{}}}`
	in := strings.NewReader(init + "\n" + add + "\n" + list + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}

	// Verify add response
	addData := parseToolResult(t, lines[1])
	if addData["name"] != "test-rule" {
		t.Errorf("expected name 'test-rule', got %v", addData["name"])
	}
	if addData["enabled"] != true {
		t.Error("expected rule to be enabled by default")
	}

	// Verify list response
	listData := parseToolResult(t, lines[2])
	total := listData["total"].(float64)
	if total != 1 {
		t.Errorf("expected 1 rule, got %v", total)
	}
}

// A rule added over MCP is saved to the shared rules file, so the next MCP
// session (and the GUI and CLI proxy) sees it; removing it is saved too.
func TestServe_MatchReplacePersists(t *testing.T) {
	orig := matchReplacePath
	path := filepath.Join(t.TempDir(), "match_replace.json")
	matchReplacePath = func() string { return path }
	t.Cleanup(func() { matchReplacePath = orig })

	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	add := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"match-replace-add","arguments":{"name":"kept","target":"request_body","match":"a","replace":"b"}}}`
	var out bytes.Buffer
	if err := Serve(strings.NewReader(init+"\n"+add+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	id := parseToolResult(t, strings.Split(strings.TrimSpace(out.String()), "\n")[1])["id"].(string)

	list := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"match-replace-list","arguments":{}}}`
	out.Reset()
	if err := Serve(strings.NewReader(init+"\n"+list+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if total := parseToolResult(t, strings.Split(strings.TrimSpace(out.String()), "\n")[1])["total"].(float64); total != 1 {
		t.Fatalf("rule not restored in a new session: total=%v", total)
	}

	remove := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"match-replace-remove","arguments":{"id":"` + id + `"}}}`
	out.Reset()
	if err := Serve(strings.NewReader(init+"\n"+remove+"\n"+list+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := Serve(strings.NewReader(init+"\n"+list+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if total := parseToolResult(t, strings.Split(strings.TrimSpace(out.String()), "\n")[1])["total"].(float64); total != 0 {
		t.Fatalf("removal not saved: total=%v", total)
	}
}

func TestServe_MatchReplaceTest(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	test := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"match-replace-test","arguments":{"match":"hello","replace":"world","input":"say hello to everyone"}}}`
	in := strings.NewReader(init + "\n" + test + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	data := parseToolResult(t, lines[1])
	if data["output"] != "say world to everyone" {
		t.Errorf("expected 'say world to everyone', got %v", data["output"])
	}
	if data["modified"] != true {
		t.Error("expected modified=true")
	}
}

func TestServe_ScopeFlow(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	add := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scope-add","arguments":{"pattern":"example\\.com","type":"include"}}}`
	checkIn := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scope-check","arguments":{"url":"https://example.com/path"}}}`
	checkOut := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scope-check","arguments":{"url":"https://other.com/path"}}}`
	in := strings.NewReader(init + "\n" + add + "\n" + checkIn + "\n" + checkOut + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}

	inScopeData := parseToolResult(t, lines[2])
	if inScopeData["inScope"] != true {
		t.Error("expected example.com to be in scope")
	}

	outScopeData := parseToolResult(t, lines[3])
	if outScopeData["inScope"] != false {
		t.Error("expected other.com to be out of scope")
	}
}

func TestServe_UnknownTool(t *testing.T) {
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nonexistent","arguments":{}}}`
	in := strings.NewReader(init + "\n" + call + "\n")
	var out bytes.Buffer

	if err := Serve(in, &out); err != nil {
		t.Fatalf("Serve error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &resp); err != nil {
		t.Fatalf("parse error: %v", err)
	}

	result := resp["result"].(map[string]interface{})
	isError, _ := result["isError"].(bool)
	if !isError {
		t.Error("expected isError=true for unknown tool")
	}
}

func TestToolList_AllHaveSchemas(t *testing.T) {
	tools := toolList()
	for _, tool := range tools {
		name, _ := tool["name"].(string)
		if name == "" {
			t.Error("tool missing name")
			continue
		}
		if _, ok := tool["description"].(string); !ok {
			t.Errorf("tool %q missing description", name)
		}
		schema, ok := tool["inputSchema"].(map[string]interface{})
		if !ok {
			t.Errorf("tool %q missing inputSchema", name)
			continue
		}
		if schema["type"] != "object" {
			t.Errorf("tool %q inputSchema type not 'object'", name)
		}
	}
}

// parseToolResult extracts the inner JSON data from a tools/call response.
func parseToolResult(t *testing.T, line string) map[string]interface{} {
	t.Helper()
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	result := resp["result"].(map[string]interface{})
	content := result["content"].([]interface{})
	item := content[0].(map[string]interface{})
	text := item["text"].(string)
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(text), &data); err != nil {
		t.Fatalf("parse inner JSON: %v", err)
	}
	return data
}
