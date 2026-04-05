package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// WSIntruderConfig configures a WebSocket message fuzzing attack.
type WSIntruderConfig struct {
	TargetURL       string   `json:"target_url"`
	MessageTemplate []byte   `json:"message_template"` // with marker positions
	Payloads        []string `json:"payloads"`
	Marker          string   `json:"marker"` // default: "§"

	// Headers are additional headers to include in the upgrade request.
	Headers map[string]string `json:"headers,omitempty"`

	// ReadTimeout is how long to wait for a response after sending.
	// Default: 5s.
	ReadTimeout time.Duration `json:"read_timeout,omitempty"`

	// ReuseConnection controls whether a single WebSocket connection is
	// reused across all payloads (true) or a new connection is opened per
	// payload (false). Default: false (new connection per payload).
	ReuseConnection bool `json:"reuse_connection,omitempty"`
}

// WSIntruderResult captures the outcome of injecting a single payload.
type WSIntruderResult struct {
	Index     int           `json:"index"`
	Payload   string        `json:"payload"`
	Response  []byte        `json:"response"`
	Duration  time.Duration `json:"duration"`
	CloseCode int           `json:"close_code,omitempty"` // WebSocket close code if received
	Error     string        `json:"error,omitempty"`
}

// RunWSIntruder opens WebSocket connections and fuzzes messages by injecting
// payloads into the template at marker positions.
func RunWSIntruder(ctx context.Context, cfg WSIntruderConfig) ([]WSIntruderResult, error) {
	if cfg.TargetURL == "" {
		return nil, fmt.Errorf("target URL is required")
	}
	if len(cfg.Payloads) == 0 {
		return nil, fmt.Errorf("at least one payload is required")
	}

	marker := cfg.Marker
	if marker == "" {
		marker = "\u00a7" // §
	}

	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = 5 * time.Second
	}

	results := make([]WSIntruderResult, 0, len(cfg.Payloads))

	if cfg.ReuseConnection {
		conn, err := wsHandshake(ctx, cfg.TargetURL, cfg.Headers)
		if err != nil {
			return nil, fmt.Errorf("websocket connect: %w", err)
		}
		defer conn.Close()

		for i, payload := range cfg.Payloads {
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			default:
			}

			msg := bytes.ReplaceAll(cfg.MessageTemplate, []byte(marker), []byte(payload))
			result := wsSendAndReceive(conn, i, payload, msg, readTimeout)
			results = append(results, result)

			if result.CloseCode != 0 {
				break
			}
		}
	} else {
		for i, payload := range cfg.Payloads {
			select {
			case <-ctx.Done():
				return results, ctx.Err()
			default:
			}

			conn, err := wsHandshake(ctx, cfg.TargetURL, cfg.Headers)
			if err != nil {
				results = append(results, WSIntruderResult{
					Index:   i,
					Payload: payload,
					Error:   fmt.Sprintf("connect: %v", err),
				})
				continue
			}

			msg := bytes.ReplaceAll(cfg.MessageTemplate, []byte(marker), []byte(payload))
			result := wsSendAndReceive(conn, i, payload, msg, readTimeout)
			conn.Close()
			results = append(results, result)
		}
	}

	return results, nil
}

// wsHandshake performs a raw WebSocket upgrade handshake and returns the
// underlying connection ready for frame I/O.
func wsHandshake(ctx context.Context, targetURL string, extraHeaders map[string]string) (net.Conn, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}

	host := u.Host
	useTLS := u.Scheme == "wss" || u.Scheme == "https"

	// Ensure host has a port.
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
		if useTLS {
			host = host + ":443"
		} else {
			host = host + ":80"
		}
	}

	dialer := &net.Dialer{Timeout: 30 * time.Second}
	var conn net.Conn
	if useTLS {
		hostOnly, _, _ := net.SplitHostPort(host)
		conn, err = tls.DialWithDialer(dialer, "tcp", host, &tls.Config{
			ServerName:         hostOnly,
			InsecureSkipVerify: true,
		})
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, err
	}

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	wsKey := "cHJ5LXdzLWludHJ1ZGVy" // base64("pry-ws-intruder")

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, v := range extraHeaders {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
	}
	reqBuf.WriteString("\r\n")

	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		conn.Close()
		return nil, fmt.Errorf("write upgrade: %w", err)
	}

	// Read response headers byte-by-byte until \r\n\r\n.
	var headerBuf bytes.Buffer
	oneByte := make([]byte, 1)
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	for {
		if _, err := conn.Read(oneByte); err != nil {
			conn.Close()
			return nil, fmt.Errorf("reading handshake: %w", err)
		}
		headerBuf.Write(oneByte)
		if headerBuf.Len() >= 4 {
			tail := headerBuf.Bytes()[headerBuf.Len()-4:]
			if tail[0] == '\r' && tail[1] == '\n' && tail[2] == '\r' && tail[3] == '\n' {
				break
			}
		}
		if headerBuf.Len() > 8192 {
			conn.Close()
			return nil, fmt.Errorf("handshake response too large")
		}
	}
	conn.SetReadDeadline(time.Time{})

	headerStr := headerBuf.String()
	if !strings.Contains(headerStr, "101") {
		conn.Close()
		return nil, fmt.Errorf("server did not return 101: %s", strings.SplitN(headerStr, "\r\n", 2)[0])
	}

	return conn, nil
}

// wsSendAndReceive sends a masked WebSocket text frame and reads the first
// response frame.
func wsSendAndReceive(conn net.Conn, index int, payload string, msg []byte, readTimeout time.Duration) WSIntruderResult {
	result := WSIntruderResult{
		Index:   index,
		Payload: payload,
	}

	start := time.Now()

	// Send as a masked text frame (opcode 0x1).
	frame := buildWebSocketFrame(0x1, msg, true)
	if _, err := conn.Write(frame); err != nil {
		result.Error = fmt.Sprintf("write: %v", err)
		result.Duration = time.Since(start)
		return result
	}

	// Read response with timeout.
	conn.SetReadDeadline(time.Now().Add(readTimeout))
	opcode, respPayload, _, err := readWebSocketFrame(conn)
	result.Duration = time.Since(start)
	conn.SetReadDeadline(time.Time{})

	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			result.Error = "read timeout"
		} else {
			result.Error = fmt.Sprintf("read: %v", err)
		}
		return result
	}

	result.Response = respPayload

	// If it's a close frame, extract the close code.
	if opcode == 0x8 && len(respPayload) >= 2 {
		result.CloseCode = int(respPayload[0])<<8 | int(respPayload[1])
	}

	return result
}
