package mcp

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A browser can reach a loopback TCP port with an HTTP POST whose body is a
// JSON-RPC line. The TCP server must drop the connection at the HTTP request
// line instead of skipping it and running the body.
func TestServeTCPDropsCrossProtocolRequests(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := ServeTCP(ctx, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := `{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}`
	req := "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\r\n" + body + "\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	out, _ := io.ReadAll(bufio.NewReader(conn))
	if strings.Contains(string(out), `"id":7`) {
		t.Fatalf("the JSON-RPC body of an HTTP request was executed: %s", out)
	}

	// A real MCP client still works.
	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := io.WriteString(c2, body+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, _ := bufio.NewReader(c2).ReadString('\n')
	if !strings.Contains(line, `"id":7`) {
		t.Fatalf("initialize over TCP failed: %q", line)
	}
}
