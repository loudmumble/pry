package main

import (
	"testing"

	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/loudmumble/pry/pkg/scanner"
)

func TestLogFromRawRequest(t *testing.T) {
	raw := "POST /api/items?id=1 HTTP/1.1\r\nHost: shop.test\r\nCookie: a=1\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n{\"x\":1}"
	e := logFromRawRequest("repeater", raw, "https://shop.test", 201, map[string][]string{"Content-Type": {"application/json"}}, []byte(`{"ok":true}`), 12)
	if e.Method != "POST" || e.URL != "https://shop.test/api/items?id=1" {
		t.Errorf("method %q url %q", e.Method, e.URL)
	}
	if string(e.ReqBody) != `{"x":1}` || len(e.ReqHeaders["X-Dup"]) != 2 || e.ReqHeaders["Cookie"][0] != "a=1" {
		t.Errorf("request not recorded: %+v", e)
	}
	if e.Status != 201 || string(e.RespBody) != `{"ok":true}` || e.RespHeaders["Content-Type"][0] != "application/json" || e.Duration != 12 {
		t.Errorf("response not recorded: %+v", e)
	}

	// A full URL as the target is kept as it is.
	e = logFromRawRequest("repeater", "GET /x HTTP/1.1\nHost: a.test\n\n", "https://a.test/other?q=1", 200, nil, nil, 0)
	if e.URL != "https://a.test/other?q=1" {
		t.Errorf("url %q", e.URL)
	}
}

func TestLogFromIntruder(t *testing.T) {
	cfg := proxy.IntruderConfig{Scheme: "http"}
	res := proxy.IntruderResult{
		Status:   404,
		Length:   9,
		Duration: 5,
		Request:  "GET /user/7 HTTP/1.1\r\nHost: t.test\r\n\r\n",
		Response: "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nnot found",
	}
	e := logFromIntruder(cfg, res)
	if e.Tool != "intruder" || e.Method != "GET" || e.URL != "http://t.test/user/7" {
		t.Errorf("tool %q method %q url %q", e.Tool, e.Method, e.URL)
	}
	if string(e.RespBody) != "not found" || e.RespHeaders["Content-Type"][0] != "text/plain" || e.Status != 404 {
		t.Errorf("response %+v", e)
	}

	// Recursive grep keeps only the body.
	res.Response = "just a body"
	if e := logFromIntruder(cfg, res); string(e.RespBody) != "just a body" || e.RespHeaders != nil {
		t.Errorf("body-only response: %+v", e)
	}
}

func TestLogFromRepeatAndFinding(t *testing.T) {
	e := logFromRepeat(RepeatRequest{URL: "https://a.test/", Headers: map[string]string{"Accept": "*/*"}, Body: "b"},
		&proxy.RepeatResponse{Status: 200, Headers: map[string][]string{"Server": {"x"}}, Body: "ok", Size: 2})
	if e.Method != "GET" || e.ReqHeaders["Accept"][0] != "*/*" || string(e.ReqBody) != "b" || string(e.RespBody) != "ok" {
		t.Errorf("repeat entry %+v", e)
	}

	f := scanner.Finding{CheckName: "cors", URL: "https://a.test/api",
		RawRequest:  "GET /api HTTP/1.1\r\nHost: a.test\r\nOrigin: https://evil.test\r\n\r\n",
		RawResponse: "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.test\r\n\r\n{}"}
	e = logFromFinding(f)
	if e.Method != "GET" || e.Status != 200 || e.ReqHeaders["Origin"][0] != "https://evil.test" || string(e.RespBody) != "{}" {
		t.Errorf("finding with exchange: %+v", e)
	}
	e = logFromFinding(scanner.Finding{CheckName: "missing-hsts", URL: "https://a.test/"})
	if e.ReqHeaders["X-Pry-Log-Summary"] == nil {
		t.Errorf("finding without exchange should be marked as a summary: %+v", e)
	}
}
