package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// callTools runs one MCP session and returns each tool call's parsed payload
// and whether it was an error.
func callTools(t *testing.T, calls ...string) ([]map[string]interface{}, []bool) {
	t.Helper()
	lines := []string{`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`}
	for i, c := range calls {
		lines = append(lines, `{"jsonrpc":"2.0","id":`+strconv.Itoa(i+1)+`,"method":"tools/call","params":`+c+`}`)
	}
	var out bytes.Buffer
	if err := Serve(strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	resp := strings.Split(strings.TrimSpace(out.String()), "\n")[1:]
	if len(resp) != len(calls) {
		t.Fatalf("got %d responses for %d calls", len(resp), len(calls))
	}
	var data []map[string]interface{}
	var errs []bool
	for _, line := range resp {
		var r struct {
			Result struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		data = append(data, parseToolResult(t, line))
		errs = append(errs, r.Result.IsError)
	}
	return data, errs
}

func TestScopeIsEnforcedByActiveTools(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	scope := `{"name":"scope-add","arguments":{"pattern":"^https://in-scope\\.example/","type":"include"}}`
	out := srv.URL + "/?q=1"
	calls := []string{
		scope,
		`{"name":"repeat","arguments":{"url":"` + out + `"}}`,
		`{"name":"scan","arguments":{"url":"` + out + `","checks":["cors"]}}`,
		`{"name":"intruder","arguments":{"url":"` + srv.URL + `/?q=§x§","payloads":["a"]}}`,
		`{"name":"crawler-start","arguments":{"url":"` + out + `"}}`,
	}
	data, errs := callTools(t, calls...)
	for i := 1; i < len(calls); i++ {
		if !errs[i] || !strings.Contains(data[i]["error"].(string), "out of scope") {
			t.Errorf("call %d: want out-of-scope refusal, got %v", i, data[i])
		}
	}
	if hits != 0 {
		t.Errorf("out-of-scope target received %d requests", hits)
	}

	// Without scope patterns the same request goes through.
	data, errs = callTools(t, `{"name":"repeat","arguments":{"url":"`+out+`"}}`)
	if errs[0] || data[0]["status"].(float64) != 200 {
		t.Fatalf("repeat without scope failed: %v", data[0])
	}

	// An include pattern that matches lets the request through.
	data, errs = callTools(t,
		`{"name":"scope-add","arguments":{"pattern":"^`+strings.ReplaceAll(srv.URL, ".", `\\.`)+`","type":"include"}}`,
		`{"name":"repeat","arguments":{"url":"`+out+`"}}`)
	if errs[1] || data[1]["status"].(float64) != 200 {
		t.Fatalf("in-scope repeat failed: %v", data[1])
	}
}

func TestScanProfileArgument(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	data, errs := callTools(t,
		`{"name":"scan","arguments":{"url":"`+srv.URL+`","profile":"nope"}}`,
		`{"name":"scan","arguments":{"url":"`+srv.URL+`","profile":"quick","checks":["cors"]}}`,
		`{"name":"scan","arguments":{"url":"`+srv.URL+`","profile":"passive"}}`,
		`{"name":"intruder","arguments":{"url":"`+srv.URL+`/?q=§x§","payloads":["a"],"attack_type":"shotgun"}}`,
	)
	if !errs[0] || !strings.Contains(data[0]["error"].(string), "unknown profile") {
		t.Errorf("unknown profile accepted: %v", data[0])
	}
	if !errs[1] || !strings.Contains(data[1]["error"].(string), "cannot be used together") {
		t.Errorf("profile+checks accepted: %v", data[1])
	}
	if errs[2] {
		t.Errorf("passive profile scan failed: %v", data[2])
	}
	if !errs[3] || !strings.Contains(data[3]["error"].(string), "unknown attack_type") {
		t.Errorf("unknown attack type accepted: %v", data[3])
	}
}
