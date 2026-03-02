package proxy

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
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

	// Bidirectional relay — raw frame forwarding
	var wg sync.WaitGroup
	wg.Add(2)

	// Client → Target
	go func() {
		defer wg.Done()
		io.Copy(targetConn, clientConn)
		// Signal target we're done writing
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
		io.Copy(clientConn, targetConn)
		// Signal client we're done writing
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
		io.Copy(targetConn, clientConn)
	}()

	go func() {
		defer wg.Done()
		if targetBuf.Buffered() > 0 {
			buffered := make([]byte, targetBuf.Buffered())
			targetBuf.Read(buffered)
			clientConn.Write(buffered)
		}
		io.Copy(clientConn, targetConn)
	}()

	wg.Wait()
	return nil
}

// ComputeAcceptKey computes the Sec-WebSocket-Accept value for a given key.
// This is useful for validating server responses.
func ComputeAcceptKey(key string) string {
	h := sha1.New()
	h.Write([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
