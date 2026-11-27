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

// rawRoundTrip is the single byte-exact transport shared by the Repeater and
// Intruder raw paths (one engine, no duplicated socket logic that could drift).
// It writes the request EXACTLY as written — header order, casing, duplicate
// headers, and a user-supplied Content-Length that intentionally mismatches the
// body — then reads one HTTP/1.1 response. targetURL supplies the connection
// address + TLS; the request line is sent verbatim.
func rawRoundTrip(rawRequest, targetURL string, timeoutSec int, verifyTLS bool) (resp *http.Response, body []byte, durMs int64, err error) {
	if strings.TrimSpace(rawRequest) == "" {
		return nil, nil, 0, fmt.Errorf("raw request is empty")
	}
	addr, useTLS, serverName, err := rawDialParams(rawRequest, targetURL)
	if err != nil {
		return nil, nil, 0, err
	}
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	deadline := time.Now().Add(time.Duration(timeoutSec) * time.Second)

	d := net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("raw dial %s: %w", addr, err)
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
			return nil, nil, 0, fmt.Errorf("raw TLS handshake: %w", err)
		}
		conn = tc
	}
	_ = conn.SetDeadline(deadline)

	start := time.Now()
	if _, err := conn.Write(rawHTTP1Bytes(rawRequest)); err != nil {
		return nil, nil, 0, fmt.Errorf("raw write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("raw read response: %w", err)
	}
	body, _ = io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
	resp.Body.Close()
	body = decompressBody(body, resp.Header.Get("Content-Encoding"))
	return resp, body, time.Since(start).Milliseconds(), nil
}

// SendRawHTTP1 sends a byte-exact HTTP/1.1 request and returns a RepeatResponse
// (Burp's raw-engine behaviour). verifyTLS=false (default) skips cert checks.
func SendRawHTTP1(rawRequest, targetURL string, timeoutSec int, verifyTLS bool) (*RepeatResponse, error) {
	resp, body, durMs, err := rawRoundTrip(rawRequest, targetURL, timeoutSec, verifyTLS)
	if err != nil {
		return nil, err
	}
	headers := make(map[string][]string, len(resp.Header))
	for k, v := range resp.Header {
		headers[k] = v
	}
	return &RepeatResponse{
		Status:     resp.StatusCode,
		StatusText: resp.Status,
		Protocol:   resp.Proto,
		Headers:    headers,
		Body:       string(body),
		Size:       len(body),
		DurationMs: durMs,
	}, nil
}

// RawSendForAttack sends a byte-exact request and returns the full raw response
// (status line + headers + body) for Intruder grep/extract + display, plus the
// status and body length. Same engine as the Repeater raw path.
func RawSendForAttack(rawRequest, targetURL string, timeoutSec int, verifyTLS bool) (status int, fullRaw string, bodyLen int, durMs int64, err error) {
	resp, body, durMs, err := rawRoundTrip(rawRequest, targetURL, timeoutSec, verifyTLS)
	if err != nil {
		return 0, "", 0, 0, err
	}
	var b strings.Builder
	b.WriteString(resp.Proto + " " + resp.Status + "\r\n")
	resp.Header.Write(&b)
	b.WriteString("\r\n")
	b.Write(body)
	return resp.StatusCode, b.String(), len(body), durMs, nil
}

// rawHTTP1Bytes prepares a raw request for the wire. The head (request line
// and headers) gets CRLF line endings and a terminating blank line; header
// order, casing and duplicates are untouched. The body is sent exactly as
// given — its line endings are data, and rewriting them changed both the
// payload and its length behind a hand-set Content-Length. (Multipart bodies
// are the exception; see below.)
func rawHTTP1Bytes(raw string) []byte {
	head, body := raw, ""
	// The head ends at the first blank line, whichever line ending is in use.
	crlf := strings.Index(raw, "\r\n\r\n")
	lf := strings.Index(raw, "\n\n")
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		head, body = raw[:crlf], raw[crlf+4:]
	case lf >= 0:
		head, body = raw[:lf], raw[lf+2:]
	default:
		head = strings.TrimRight(raw, "\r\n")
	}
	head = strings.ReplaceAll(head, "\r\n", "\n")
	head = strings.ReplaceAll(head, "\r", "\n")
	head = strings.ReplaceAll(head, "\n", "\r\n")
	// One exception: multipart framing is defined with CRLF, and a body that
	// passed through the text editor arrives with bare line feeds. Sending it
	// that way breaks every upload, so multipart bodies keep the old
	// behaviour of CRLF throughout.
	if rawIsMultipart(head) {
		body = strings.ReplaceAll(body, "\r\n", "\n")
		body = strings.ReplaceAll(body, "\n", "\r\n")
	}
	return []byte(head + "\r\n\r\n" + body)
}

func rawIsMultipart(head string) bool {
	for _, line := range strings.Split(head, "\r\n") {
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-type:") && strings.Contains(lower, "multipart/") {
			return true
		}
	}
	return false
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
