package main

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/loudmumble/pry/pkg/logger"
	"github.com/loudmumble/pry/pkg/proxy"
	"github.com/loudmumble/pry/pkg/scanner"
)

// The Logger tab shows the request and response of whichever row is
// selected. Every tool that writes to the logger therefore records both in
// full, not just a URL and a status; these helpers build those entries.

// rawHead splits a raw HTTP message into its start line, headers (in order,
// duplicates kept) and body. LF-only messages are accepted.
func rawHead(raw string) (start string, headers map[string][]string, order []string, body string) {
	headers = map[string][]string{}
	head := raw
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 && (strings.Index(raw, "\n\n") < 0 || i < strings.Index(raw, "\n\n")) {
		head, body = raw[:i], raw[i+4:]
	} else if i := strings.Index(raw, "\n\n"); i >= 0 {
		head, body = raw[:i], raw[i+2:]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		start = strings.TrimSpace(lines[0])
	}
	for _, line := range lines[1:] {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if _, seen := headers[name]; !seen {
			order = append(order, name)
		}
		headers[name] = append(headers[name], strings.TrimSpace(line[colon+1:]))
	}
	return start, headers, order, body
}

// requestURL resolves the request-target of a raw request against the URL
// the request was sent to (or the Host header when that is missing).
func requestURL(target, scheme string, headers map[string][]string) string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}
	host := ""
	for name, vals := range headers {
		if strings.EqualFold(name, "Host") && len(vals) > 0 {
			host = vals[0]
		}
	}
	if scheme == "" {
		scheme = "https"
	}
	if host == "" {
		return target
	}
	return scheme + "://" + host + target
}

// logFromRawRequest records a request sent as raw text (Repeater's raw
// engines, Intruder) together with its response.
func logFromRawRequest(tool, rawRequest, sentTo string, status int, respHeaders map[string][]string, respBody []byte, durationMs int64) logger.LogEntry {
	start, reqHeaders, _, reqBody := rawHead(rawRequest)
	method, target := "", ""
	if parts := strings.Fields(start); len(parts) >= 2 {
		method, target = parts[0], parts[1]
	}
	full := sentTo
	scheme := ""
	if u, err := url.Parse(sentTo); err == nil && u.Scheme != "" {
		scheme = u.Scheme
		// sentTo is often just the origin; the path comes from the request line.
		if target != "" && (u.Path == "" || u.Path == "/") && u.RawQuery == "" {
			full = u.Scheme + "://" + u.Host + target
		}
	}
	if full == "" {
		full = requestURL(target, scheme, reqHeaders)
	}
	return logger.LogEntry{
		Tool:        tool,
		Method:      method,
		URL:         full,
		Status:      status,
		Length:      len(respBody),
		Duration:    durationMs,
		ReqHeaders:  reqHeaders,
		RespHeaders: respHeaders,
		ReqBody:     []byte(reqBody),
		RespBody:    respBody,
	}
}

// logFromRepeat records a Repeater request built from fields.
func logFromRepeat(req RepeatRequest, resp *proxy.RepeatResponse) logger.LogEntry {
	headers := make(map[string][]string, len(req.Headers))
	if len(req.HeaderList) > 0 {
		for _, kv := range req.HeaderList {
			headers[kv[0]] = append(headers[kv[0]], kv[1])
		}
	} else {
		for k, v := range req.Headers {
			headers[k] = []string{v}
		}
	}
	method := req.Method
	if method == "" {
		method = "GET"
	}
	return logger.LogEntry{
		Tool:        "repeater",
		Method:      method,
		URL:         req.URL,
		Status:      resp.Status,
		Length:      resp.Size,
		Duration:    resp.DurationMs,
		ReqHeaders:  headers,
		RespHeaders: resp.Headers,
		ReqBody:     []byte(req.Body),
		RespBody:    []byte(resp.Body),
	}
}

// logFromIntruder records one Intruder request. Its response is a raw HTTP
// message, or just a body on the recursive-grep path.
func logFromIntruder(cfg proxy.IntruderConfig, result proxy.IntruderResult) logger.LogEntry {
	var respHeaders map[string][]string
	respBody := result.Response
	if strings.HasPrefix(result.Response, "HTTP/") {
		_, respHeaders, _, respBody = rawHead(result.Response)
	}
	scheme := cfg.Scheme
	_, reqHeaders, _, _ := rawHead(result.Request)
	start, _, _, _ := rawHead(result.Request)
	target := ""
	if parts := strings.Fields(start); len(parts) >= 2 {
		target = parts[1]
	}
	e := logFromRawRequest("intruder", result.Request, requestURL(target, scheme, reqHeaders), result.Status, respHeaders, []byte(respBody), result.Duration)
	if result.Length > 0 {
		e.Length = result.Length
	}
	return e
}

// logFromFinding records a passive finding with the exchange it was found
// in, when the scanner kept it.
func logFromFinding(f scanner.Finding) logger.LogEntry {
	if f.RawRequest != "" {
		var respHeaders map[string][]string
		respBody := f.RawResponse
		status := 0
		if strings.HasPrefix(f.RawResponse, "HTTP/") {
			var start string
			start, respHeaders, _, respBody = rawHead(f.RawResponse)
			if parts := strings.Fields(start); len(parts) >= 2 {
				status, _ = strconv.Atoi(parts[1])
			}
		}
		return logFromRawRequest("scanner", f.RawRequest, f.URL, status, respHeaders, []byte(respBody), 0)
	}
	return logger.LogEntry{
		Tool:       "scanner",
		Method:     "PASSIVE",
		URL:        f.URL,
		ReqHeaders: summaryHeaders("Passive finding: " + f.CheckName),
	}
}

// summaryHeaders marks a logger row that records an event (a scan, a passive
// finding) rather than one HTTP exchange, so the viewer can say so instead of
// showing an empty request.
func summaryHeaders(note string) map[string][]string {
	return map[string][]string{"X-Pry-Log-Summary": {note}}
}
