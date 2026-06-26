package turbo

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// connTarget describes where and how to open a raw connection for an attack.
type connTarget struct {
	address    string // host:port to dial
	tls        bool   // wrap in TLS
	serverName string // SNI / :authority
}

// resolveTarget decides the dial address + TLS for an attack. The explicit
// TargetURL (when set) wins; otherwise it is derived from the raw request's
// Host header. Scheme determines TLS and the default port.
func resolveTarget(rawRequest, targetURL string) (connTarget, error) {
	host := ""
	scheme := ""

	if targetURL != "" {
		u, err := url.Parse(targetURL)
		if err == nil && u.Host != "" {
			host = u.Host
			scheme = strings.ToLower(u.Scheme)
		}
	}

	if host == "" {
		// Fall back to the Host header in the raw request.
		for _, line := range strings.Split(strings.ReplaceAll(rawRequest, "\r\n", "\n"), "\n") {
			if strings.HasPrefix(strings.ToLower(line), "host:") {
				host = strings.TrimSpace(line[5:])
				break
			}
		}
	}
	if host == "" {
		return connTarget{}, fmt.Errorf("no target host (set Fallback Target URL or include a Host header)")
	}

	useTLS := scheme == "https"
	if scheme == "" {
		// No explicit scheme: infer from an embedded :443, default to plain HTTP.
		useTLS = strings.HasSuffix(host, ":443")
	}

	hostOnly := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostOnly = h
	} else {
		// No port present — append the scheme default.
		if useTLS {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	return connTarget{address: host, tls: useTLS, serverName: hostOnly}, nil
}

// dialTarget opens a TCP (optionally TLS) connection with TCP_NODELAY set so a
// withheld final byte is flushed immediately rather than coalesced by Nagle —
// essential for last-byte synchronization timing.
func dialTarget(ctx context.Context, tgt connTarget, nextProtos []string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", tgt.address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", tgt.address, err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	if !tgt.tls {
		return conn, nil
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         tgt.serverName,
		InsecureSkipVerify: true, //nolint:gosec — test tooling against arbitrary targets
		NextProtos:         nextProtos,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return tlsConn, nil
}

// rawRequestBytes returns the on-wire byte form of a raw HTTP/1.1 request:
// CRLF line endings and a guaranteed header terminator.
func rawRequestBytes(raw string) []byte {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	raw = strings.ReplaceAll(raw, "\n", "\r\n")
	if !strings.Contains(raw, "\r\n\r\n") {
		raw += "\r\n\r\n"
	}
	return []byte(raw)
}

// readResult reads one HTTP/1.1 response from br and fills a Result. reusable
// reports whether the connection may be reused for keep-alive.
func readResult(br *bufio.Reader, res Result) (Result, bool) {
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		res.Error = err.Error()
		return res, false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	res.Status = resp.StatusCode
	res.Length = len(body)
	return res, !resp.Close
}

// fireThreaded sends requests with bounded parallelism, reusing a keep-alive
// connection per worker. This is the throughput engine (honest "threaded"):
// genuinely concurrent, but not synchronized — use last-byte / single-packet
// for race conditions.
func (e *Engine) fireThreaded(ctx context.Context, reqs []queuedReq, tgt connTarget, concurrency int, emit func(Result)) {
	jobs := make(chan queuedReq)
	var wg sync.WaitGroup

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var conn net.Conn
			var br *bufio.Reader
			defer func() {
				if conn != nil {
					conn.Close()
				}
			}()

			for qr := range jobs {
				if ctx.Err() != nil {
					return
				}
				if conn == nil {
					c, err := dialTarget(ctx, tgt, nil)
					if err != nil {
						emit(Result{ID: int(e.idGen.Add(1)), Payload: qr.payload, Error: err.Error()})
						continue
					}
					conn = c
					br = bufio.NewReader(conn)
				}

				start := time.Now()
				res := Result{ID: int(e.idGen.Add(1)), Payload: qr.payload}
				if _, err := conn.Write(rawRequestBytes(qr.rawRequest)); err != nil {
					res.Error = err.Error()
					conn.Close()
					conn = nil
					emit(res)
					continue
				}
				var reusable bool
				res, reusable = readResult(br, res)
				res.DurationMs = int(time.Since(start).Milliseconds())
				if !reusable {
					conn.Close()
					conn = nil
				}
				emit(res)
			}
		}()
	}

	for _, qr := range reqs {
		select {
		case jobs <- qr:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return
		}
	}
	close(jobs)
	wg.Wait()
}

// fireLastByteSync performs James Kettle's HTTP/1.1 last-byte synchronization:
// every request is written except its final byte, then — once all connections
// are primed and the server is blocked waiting for completion — the final byte
// is released on all connections at the same instant. This collapses the race
// window to the spread of a single write across N already-open sockets, far
// tighter than firing whole requests concurrently.
func (e *Engine) fireLastByteSync(ctx context.Context, reqs []queuedReq, tgt connTarget, emit func(Result)) {
	n := len(reqs)
	if n == 0 {
		return
	}

	type primed struct {
		conn net.Conn
		br   *bufio.Reader
		last byte
		res  Result
		err  bool
	}
	conns := make([]primed, n)

	// Phase 1: dial all connections and write everything but the final byte.
	var dialWg sync.WaitGroup
	for i, qr := range reqs {
		dialWg.Add(1)
		go func(i int, qr queuedReq) {
			defer dialWg.Done()
			res := Result{ID: int(e.idGen.Add(1)), Payload: qr.payload}
			conn, err := dialTarget(ctx, tgt, nil)
			if err != nil {
				res.Error = err.Error()
				conns[i] = primed{res: res, err: true}
				return
			}
			raw := rawRequestBytes(qr.rawRequest)
			head, last := raw[:len(raw)-1], raw[len(raw)-1]
			if _, err := conn.Write(head); err != nil {
				conn.Close()
				res.Error = err.Error()
				conns[i] = primed{res: res, err: true}
				return
			}
			conns[i] = primed{conn: conn, br: bufio.NewReader(conn), last: last, res: res}
		}(i, qr)
	}
	dialWg.Wait()

	// Brief settle so every primed head is in the server's socket buffer before
	// the synchronized release.
	select {
	case <-time.After(50 * time.Millisecond):
	case <-ctx.Done():
	}

	// Phase 2: release the final byte on every connection simultaneously.
	release := make(chan struct{})
	var fireWg sync.WaitGroup
	for i := range conns {
		c := &conns[i]
		if c.err {
			emit(c.res)
			continue
		}
		fireWg.Add(1)
		go func(c *primed) {
			defer fireWg.Done()
			defer c.conn.Close()
			<-release
			start := time.Now()
			if _, err := c.conn.Write([]byte{c.last}); err != nil {
				c.res.Error = err.Error()
				emit(c.res)
				return
			}
			c.res, _ = readResult(c.br, c.res)
			c.res.DurationMs = int(time.Since(start).Milliseconds())
			emit(c.res)
		}(c)
	}
	close(release)
	fireWg.Wait()
}
