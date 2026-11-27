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
		"x-FOO: 1\r\n",         // lowercase casing preserved (net/http would title-case)
		"x-FOO: 2\r\n",         // duplicate header preserved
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

// TestRawHTTP1Bytes_BodyUntouched: only the head is normalised; the body's
// bytes, including bare line feeds and blank lines, reach the wire as written.
func TestRawHTTP1Bytes_BodyUntouched(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"LF head, LF body", "POST / HTTP/1.1\nHost: a\n\nline1\nline2\n\nend", "POST / HTTP/1.1\r\nHost: a\r\n\r\nline1\nline2\n\nend"},
		{"CRLF head, mixed body", "POST / HTTP/1.1\r\nHost: a\r\n\r\na\nb\r\nc\rd", "POST / HTTP/1.1\r\nHost: a\r\n\r\na\nb\r\nc\rd"},
		{"no terminator", "GET / HTTP/1.1\nHost: a", "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"single trailing newline", "GET / HTTP/1.1\r\nHost: a\r\n", "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"terminated, no body", "GET / HTTP/1.1\r\nHost: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\r\n\r\n"},
		{"multipart keeps CRLF framing", "POST / HTTP/1.1\nContent-Type: multipart/form-data; boundary=x\n\n--x\nA: b\n\nv\n--x--\n", "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=x\r\n\r\n--x\r\nA: b\r\n\r\nv\r\n--x--\r\n"},
		{"binary-ish body", "POST / HTTP/1.1\nHost: a\n\n\x00\x01\n\xff", "POST / HTTP/1.1\r\nHost: a\r\n\r\n\x00\x01\n\xff"},
	}
	for _, c := range cases {
		if got := string(rawHTTP1Bytes(c.in)); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
