package proxy

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// wsTestServer accepts one connection, completes the upgrade and hands the
// connection to serve.
func wsTestServer(t *testing.T, serve func(conn net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		accept := ComputeAcceptKey(req.Header.Get("Sec-WebSocket-Key"))
		conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"))
		serve(conn)
	}()
	return "ws://" + ln.Addr().String() + "/socket"
}

func waitFrame(t *testing.T, ch <-chan WSSessionFrame) WSSessionFrame {
	t.Helper()
	select {
	case f := <-ch:
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a frame")
		return WSSessionFrame{}
	}
}

func TestWSSession_SendReceivePingClose(t *testing.T) {
	url := wsTestServer(t, func(conn net.Conn) {
		// Echo one text frame in upper case, ping, expect the pong, then close.
		_, payload, _, err := readWebSocketFrame(conn)
		if err != nil {
			return
		}
		conn.Write(buildWebSocketFrame(0x1, []byte(strings.ToUpper(string(payload))), false))
		conn.Write(buildWebSocketFrame(0x9, []byte("hb"), false))
		if op, p, _, err := readWebSocketFrame(conn); err != nil || op != 0xA || string(p) != "hb" {
			return
		}
		conn.Write(buildWebSocketFrame(0x8, []byte{0x03, 0xE9}, false)) // 1001
		readWebSocketFrame(conn)
	})

	frames := make(chan WSSessionFrame, 16)
	closed := make(chan string, 1)
	s, err := OpenWSSession(context.Background(), "s1", url, map[string]string{"Origin": "http://example.test"},
		func(f WSSessionFrame) { frames <- f }, func(reason string) { closed <- reason })
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Send(0x1, []byte("hello")); err != nil {
		t.Fatalf("send: %v", err)
	}

	want := []struct {
		dir, op, payload string
	}{
		{"sent", "text", "hello"},
		{"received", "text", "HELLO"},
		{"received", "ping", "hb"},
		{"sent", "pong", "hb"},
		{"received", "close", "\x03\xe9"},
	}
	for i, w := range want {
		f := waitFrame(t, frames)
		if f.Direction != w.dir || f.OpcodeStr != w.op || string(f.Payload) != w.payload || f.SessionID != "s1" {
			t.Fatalf("frame %d: got %s %s %q, want %s %s %q", i, f.Direction, f.OpcodeStr, f.Payload, w.dir, w.op, w.payload)
		}
	}
	select {
	case reason := <-closed:
		if !strings.Contains(reason, "1001") {
			t.Errorf("close reason %q does not carry the code", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("onClose was not called")
	}
	if err := s.Send(0x1, []byte("late")); err != ErrWSSessionClosed {
		t.Errorf("send after close: got %v, want ErrWSSessionClosed", err)
	}
}

func TestWSSession_Validation(t *testing.T) {
	done := make(chan struct{})
	url := wsTestServer(t, func(conn net.Conn) { <-done })
	defer close(done)
	closed := make(chan string, 2)
	s, err := OpenWSSession(context.Background(), "s2", url, nil, nil, func(reason string) { closed <- reason })
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Send(0x9, make([]byte, 126)); err == nil || err == ErrWSSessionClosed {
		t.Errorf("oversized ping: got %v, want a validation error", err)
	}
	s.Close()
	s.Close() // closing twice must not panic or report twice
	if reason := <-closed; reason != "closed" {
		t.Errorf("reason %q", reason)
	}
	select {
	case extra := <-closed:
		t.Errorf("onClose called twice: %q", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestOpenWSSession_RejectedUpgrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		http.ReadRequest(bufio.NewReader(conn))
		conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
	}()
	if _, err := OpenWSSession(context.Background(), "s3", "ws://"+ln.Addr().String()+"/", nil, nil, nil); err == nil {
		t.Fatal("expected the 403 to fail the handshake")
	}
}

// RFC 6455 section 1.3 gives this key and the accept value it must produce.
func TestComputeAcceptKey_RFCVector(t *testing.T) {
	if got := ComputeAcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("accept key = %q", got)
	}
}
