// Package proxy — "Send to" helpers for cross-tool workflow.
// Converts proxy history entries to intruder configs, repeater requests, etc.
// This is Burp Suite Pro's "Send to Intruder/Repeater/Scanner" equivalent.
package proxy

import (
	"fmt"
	"strings"
)

// SendToRepeater converts a proxy history entry into a RepeatRequest.
func SendToRepeater(entry *RequestEntry) RepeatRequest {
	req := RepeatRequest{
		Method:          entry.Method,
		URL:             entry.URL,
		FollowRedirects: false,
		Timeout:         10,
	}
	if entry.RequestHeaders != nil {
		req.Headers = make(map[string]string)
		for k, vals := range entry.RequestHeaders {
			if len(vals) > 0 {
				req.Headers[k] = vals[0]
			}
		}
	}
	if len(entry.RequestBody) > 0 {
		req.Body = string(entry.RequestBody)
	}
	return req
}

// SendToIntruder converts a proxy history entry into an IntruderConfig.
// Builds a raw HTTP request template from the history entry.
func SendToIntruder(entry *RequestEntry) IntruderConfig {
	cfg := IntruderConfig{
		AttackType: AttackSniper,
	}

	// Build raw request template.
	var sb strings.Builder
	path := entry.Path
	if path == "" {
		path = "/"
	}
	sb.WriteString(fmt.Sprintf("%s %s HTTP/1.1\r\n", entry.Method, path))

	if entry.RequestHeaders != nil {
		for k, vals := range entry.RequestHeaders {
			for _, v := range vals {
				sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
			}
		}
	}
	sb.WriteString("\r\n")
	if len(entry.RequestBody) > 0 {
		sb.WriteString(string(entry.RequestBody))
	}
	cfg.Template = sb.String()

	// Set target host from the entry URL.
	if entry.Host != "" {
		cfg.TargetHost = entry.Host
		if entry.Protocol == "https" && !strings.Contains(entry.Host, ":") {
			cfg.TargetHost = entry.Host + ":443"
		}
		cfg.Scheme = entry.Protocol
	}

	return cfg
}

// SendToScanURL returns just the URL string suitable for passing to scanner.Scan().
func SendToScanURL(entry *RequestEntry) string {
	return entry.URL
}
