package proxy

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const websocketGUID = "258EAFA5-E914-47DA-95CA-5AB5DF11C855"

// isWebSocketUpgrade detects whether an HTTP request is a WebSocket upgrade.
func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade")
}

// WebSocketRelay handles proxying WebSocket connections bidirectionally.
// It performs the upgrade handshake with the target server, forwards the
// server's 101 response to the client, then relays frames in both directions.
type WebSocketRelay struct {
	logger interface {
		Printf(format string, v ...interface{})
	}
	HistoryDB  *HistoryDB
	RequestURL string
	frameCount int64
}

// NewWebSocketRelay creates a new WebSocket relay.
func NewWebSocketRelay(logger interface {
	Printf(format string, v ...interface{})
}) *WebSocketRelay {
	return &WebSocketRelay{logger: logger}
}

// Relay performs a WebSocket proxy between client and target.
// It forwards the upgrade request to the target, relays the 101 back to client,
// then does bidirectional frame relay until either side closes.
func (ws *WebSocketRelay) Relay(clientConn net.Conn, req *http.Request, targetHost string) error {
	// Connect to target
	targetConn, err := net.Dial("tcp", targetHost)
	if err != nil {
		return fmt.Errorf("connect to target %s: %w", targetHost, err)
	}
	defer targetConn.Close()

	// Forward the original upgrade request to the target
	if err := req.Write(targetConn); err != nil {
		return fmt.Errorf("forward upgrade request: %w", err)
	}

	// Read the target's response
	targetBuf := bufio.NewReader(targetConn)
	resp, err := http.ReadResponse(targetBuf, req)
	if err != nil {
		return fmt.Errorf("read target response: %w", err)
	}

	// Forward the 101 response to the client
	if err := resp.Write(clientConn); err != nil {
		return fmt.Errorf("forward 101 to client: %w", err)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("target returned %d instead of 101", resp.StatusCode)
	}

	// Bidirectional relay — frame-aware forwarding with logging
	var wg sync.WaitGroup
	wg.Add(2)

	// Client → Target
	go func() {
		defer wg.Done()
		ws.relayFrames(clientConn, targetConn, "client\u2192server")
		if tc, ok := targetConn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()

	// Target → Client
	go func() {
		defer wg.Done()
		// Drain any buffered data from targetBuf first
		if targetBuf.Buffered() > 0 {
			buffered := make([]byte, targetBuf.Buffered())
			targetBuf.Read(buffered)
			clientConn.Write(buffered)
		}
		ws.relayFrames(targetConn, clientConn, "server\u2192client")
		if tc, ok := clientConn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()

	wg.Wait()
	return nil
}

// RelayTLS performs a WebSocket relay over already-decrypted TLS connections.
// Used in MITM mode where both connections are already plain text.
func (ws *WebSocketRelay) RelayTLS(clientConn, targetConn net.Conn, req *http.Request) error {
	// Forward the upgrade request to the target
	if err := req.Write(targetConn); err != nil {
		return fmt.Errorf("forward upgrade request: %w", err)
	}

	// Read the target's response
	targetBuf := bufio.NewReader(targetConn)
	resp, err := http.ReadResponse(targetBuf, req)
	if err != nil {
		return fmt.Errorf("read target response: %w", err)
	}

	// Forward 101 back to client
	if err := resp.Write(clientConn); err != nil {
		return fmt.Errorf("forward 101 to client: %w", err)
	}

	if resp.StatusCode != http.StatusSwitchingProtocols {
		return fmt.Errorf("target returned %d instead of 101", resp.StatusCode)
	}

	// Bidirectional relay
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		ws.relayFrames(clientConn, targetConn, "client\u2192server")
	}()

	go func() {
		defer wg.Done()
		if targetBuf.Buffered() > 0 {
			buffered := make([]byte, targetBuf.Buffered())
			targetBuf.Read(buffered)
			clientConn.Write(buffered)
		}
		ws.relayFrames(targetConn, clientConn, "server\u2192client")
	}()

	wg.Wait()
	return nil
}

// relayFrames reads WebSocket frames from src, logs them if HistoryDB is set,
// and writes them to dst. Falls back to raw io.Copy if frame parsing fails.
func (ws *WebSocketRelay) relayFrames(src io.Reader, dst io.Writer, direction string) {
	if ws.HistoryDB == nil {
		// No history DB — fall back to raw byte copy for performance
		io.Copy(dst, src)
		return
	}

	for {
		opcode, payload, raw, err := readWebSocketFrame(src)
		if err != nil {
			return
		}

		// Forward the raw frame to destination
		if _, err := dst.Write(raw); err != nil {
			return
		}

		// Log the frame to history
		ws.logFrame(direction, opcode, payload)
	}
}

// logFrame records a WebSocket frame to the history database.
func (ws *WebSocketRelay) logFrame(direction string, opcode byte, payload []byte) {
	if ws.HistoryDB == nil {
		return
	}

	count := atomic.AddInt64(&ws.frameCount, 1)

	opcodeStr := opcodeString(opcode)
	payloadSize := len(payload)

	// Truncate payload to 512 bytes for storage
	truncated := payload
	if len(truncated) > 512 {
		truncated = truncated[:512]
	}

	host := ""
	path := ""
	protocol := "ws"
	if strings.HasPrefix(ws.RequestURL, "wss://") {
		protocol = "wss"
	}
	if idx := strings.Index(ws.RequestURL, "://"); idx >= 0 {
		rest := ws.RequestURL[idx+3:]
		if slashIdx := strings.Index(rest, "/"); slashIdx >= 0 {
			host = rest[:slashIdx]
			path = rest[slashIdx:]
		} else {
			host = rest
			path = "/"
		}
	}

	entry := &RequestEntry{
		ID:       fmt.Sprintf("ws-%d-%d", time.Now().UnixNano(), count),
		Method:   "WEBSOCKET",
		URL:      ws.RequestURL,
		Host:     host,
		Path:     path,
		Protocol: protocol,
		RequestHeaders: map[string][]string{
			"WS-Direction":   {direction},
			"WS-Opcode":      {opcodeStr},
			"WS-PayloadSize": {fmt.Sprintf("%d", payloadSize)},
		},
		RequestBody: truncated,
		Timestamp:   time.Now(),
	}

	if err := ws.HistoryDB.SaveEntry(entry); err != nil {
		ws.logger.Printf("WebSocket frame log error: %v", err)
	}
}

// readWebSocketFrame reads a single WebSocket frame and returns the opcode,
// unmasked payload (for logging), and the complete raw frame bytes (for forwarding).
func readWebSocketFrame(r io.Reader) (opcode byte, payload []byte, raw []byte, err error) {
	// Read first 2 bytes of frame header
	header := make([]byte, 2)
	if _, err = io.ReadFull(r, header); err != nil {
		return
	}
	raw = append(raw, header...)

	opcode = header[0] & 0x0F
	masked := header[1]&0x80 != 0
	length := uint64(header[1] & 0x7F)

	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err = io.ReadFull(r, ext); err != nil {
			return
		}
		raw = append(raw, ext...)
		length = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err = io.ReadFull(r, ext); err != nil {
			return
		}
		raw = append(raw, ext...)
		length = binary.BigEndian.Uint64(ext)
	}

	var maskKey []byte
	if masked {
		maskKey = make([]byte, 4)
		if _, err = io.ReadFull(r, maskKey); err != nil {
			return
		}
		raw = append(raw, maskKey...)
	}

	// Read payload
	payloadRaw := make([]byte, length)
	if _, err = io.ReadFull(r, payloadRaw); err != nil {
		return
	}
	raw = append(raw, payloadRaw...)

	// Unmask payload for logging purposes
	if masked && len(maskKey) == 4 {
		payload = make([]byte, len(payloadRaw))
		copy(payload, payloadRaw)
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	} else {
		payload = payloadRaw
	}

	return
}

// opcodeString returns a human-readable name for a WebSocket opcode.
func opcodeString(opcode byte) string {
	switch opcode {
	case 0x0:
		return "continuation"
	case 0x1:
		return "text"
	case 0x2:
		return "binary"
	case 0x8:
		return "close"
	case 0x9:
		return "ping"
	case 0xA:
		return "pong"
	default:
		return fmt.Sprintf("unknown(%d)", opcode)
	}
}

// ComputeAcceptKey computes the Sec-WebSocket-Accept value for a given key.
// This is useful for validating server responses.
func ComputeAcceptKey(key string) string {
	h := sha1.New()
	h.Write([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
