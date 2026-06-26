package proxy

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

// TestSendRawHTTP1_ByteExact proves the raw engine transmits the request
// verbatim — lowercase + duplicate headers, a deliberately wrong Content-Length,
// and Host placed last — none of which net/http can preserve.
func TestSendRawHTTP1_ByteExact(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var b strings.Builder
		for {
			line, err := br.ReadString('\n')
			b.WriteString(line)
			if line == "\r\n" || line == "\n" || err != nil {
				break
			}
		}
		got <- b.String()
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
	}()

	raw := "GET /x HTTP/1.1\r\n" +
		"x-FOO: 1\r\n" +
		"x-FOO: 2\r\n" +
		"Content-Length: 9999\r\n" +
		"Host: " + ln.Addr().String() + "\r\n\r\n"

	resp, err := SendRawHTTP1(raw, "http://"+ln.Addr().String(), 5, false)
	if err != nil {
		t.Fatalf("SendRawHTTP1: %v", err)
	}
	if resp.Status != 200 {
		t.Fatalf("expected 200, got %d", resp.Status)
	}

	wire := <-got
	for _, want := range []string{
		"x-FOO: 1\r\n",        // lowercase casing preserved (net/http would title-case)
		"x-FOO: 2\r\n",        // duplicate header preserved
		"Content-Length: 9999", // deliberate mismatch preserved
	} {
		if !strings.Contains(wire, want) {
			t.Errorf("raw wire missing %q\n--- got ---\n%s", want, wire)
		}
	}
	// Header order preserved: x-FOO before Host.
	if strings.Index(wire, "x-FOO") > strings.Index(wire, "Host:") {
		t.Errorf("header order not preserved:\n%s", wire)
	}
}
