package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/config"
)

// SendRawHTTP1 sends a byte-exact HTTP/1.1 request over a raw TCP/TLS socket.
// Unlike the net/http path, it preserves the request EXACTLY as written —
// header order, header casing, duplicate headers, and a user-supplied
// Content-Length that intentionally mismatches the body — which is what makes
// request smuggling / desync / header-ordering / WAF-bypass testing possible
// (Burp's raw-engine behaviour).
//
// targetURL supplies the connection address + TLS; the request line is sent
// verbatim. verifyTLS=false (default) skips certificate verification.
func SendRawHTTP1(rawRequest, targetURL string, timeoutSec int, verifyTLS bool) (*RepeatResponse, error) {
	if strings.TrimSpace(rawRequest) == "" {
		return nil, fmt.Errorf("raw request is empty")
	}
	addr, useTLS, serverName, err := rawDialParams(rawRequest, targetURL)
	if err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)

	d := net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("raw dial %s: %w", addr, err)
	}
	defer conn.Close()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	if useTLS {
		tc := tls.Client(conn, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: !verifyTLS, //nolint:gosec — security tooling against arbitrary targets
		})
		if err := tc.Handshake(); err != nil {
			return nil, fmt.Errorf("raw TLS handshake: %w", err)
		}
		conn = tc
	}
	_ = conn.SetDeadline(deadline)

	start := time.Now()
	if _, err := conn.Write(rawHTTP1Bytes(rawRequest)); err != nil {
		return nil, fmt.Errorf("raw write: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, fmt.Errorf("raw read response: %w", err)
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
	resp.Body.Close()
	respBody = decompressBody(respBody, resp.Header.Get("Content-Encoding"))

	headers := make(map[string][]string, len(resp.Header))
	for k, v := range resp.Header {
		headers[k] = v
	}
	return &RepeatResponse{
		Status:     resp.StatusCode,
		StatusText: resp.Status,
		Protocol:   resp.Proto,
		Headers:    headers,
		Body:       string(respBody),
		Size:       len(respBody),
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

// rawHTTP1Bytes normalises line endings to CRLF and guarantees a header
// terminator, without otherwise altering the bytes (order/casing preserved).
func rawHTTP1Bytes(raw string) []byte {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	if !strings.Contains(raw, "\r\n\r\n") {
		raw += "\r\n\r\n"
	}
	return []byte(raw)
}

// rawDialParams resolves the dial address, TLS flag and SNI. An explicit
// targetURL wins; otherwise the Host header in the raw request is used.
func rawDialParams(rawRequest, targetURL string) (addr string, useTLS bool, serverName string, err error) {
	host := ""
	scheme := ""
	if targetURL != "" {
		if u, e := url.Parse(targetURL); e == nil && u.Host != "" {
			host = u.Host
			scheme = strings.ToLower(u.Scheme)
		}
	}
	if host == "" {
		for _, line := range strings.Split(strings.ReplaceAll(rawRequest, "\r\n", "\n"), "\n") {
			if strings.HasPrefix(strings.ToLower(line), "host:") {
				host = strings.TrimSpace(line[5:])
				break
			}
		}
	}
	if host == "" {
		return "", false, "", fmt.Errorf("no target host (set a URL or include a Host header)")
	}

	useTLS = scheme == "https"
	if scheme == "" {
		useTLS = strings.HasSuffix(host, ":443")
	}
	serverName = host
	if h, _, e := net.SplitHostPort(host); e == nil {
		serverName = h
	} else if useTLS {
		host = net.JoinHostPort(host, "443")
	} else {
		host = net.JoinHostPort(host, "80")
	}
	return host, useTLS, serverName, nil
}
