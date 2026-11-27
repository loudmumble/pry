package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"
)

func h2TestServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestRawH2Fields_Compatible(t *testing.T) {
	raw := "POST /api/items?id=1 HTTP/1.1\r\nHost: example.test\r\nUser-Agent: pry\r\nConnection: keep-alive\r\n" +
		"Transfer-Encoding: chunked\r\nTE: gzip\r\nX-Dup: 1\r\nX-Dup: 2\r\nContent-Length: 4\r\n\r\nbody"
	fields, body, err := RawH2Fields(raw, "https", false)
	if err != nil {
		t.Fatal(err)
	}
	want := []H2Field{
		{":method", "POST"}, {":scheme", "https"}, {":authority", "example.test"}, {":path", "/api/items?id=1"},
		{"user-agent", "pry"}, {"x-dup", "1"}, {"x-dup", "2"}, {"content-length", "4"},
	}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("fields:\n got %v\nwant %v", fields, want)
	}
	if string(body) != "body" {
		t.Errorf("body = %q", body)
	}
}

func TestRawH2Fields_Exact(t *testing.T) {
	raw := "GET /a b HTTP/2\nX-UPPER: Yes\nHost: example.test\n:path: /override\nTransfer-Encoding: chunked\nContent-Length: 99\n\nx"
	fields, body, err := RawH2Fields(raw, "https", true)
	if err != nil {
		t.Fatal(err)
	}
	want := []H2Field{
		{":method", "GET"}, {":scheme", "https"}, {":authority", "example.test"},
		{"X-UPPER", "Yes"}, {":path", "/override"}, {"Transfer-Encoding", "chunked"}, {"Content-Length", "99"},
	}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("fields:\n got %v\nwant %v", fields, want)
	}
	if string(body) != "x" {
		t.Errorf("body = %q", body)
	}

	// Writing :authority by hand keeps the Host line as well.
	fields, _, _ = RawH2Fields("GET / HTTP/2\n:authority: a.test\nHost: b.test\n\n", "https", true)
	want = []H2Field{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "a.test"}, {"Host", "b.test"}}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("explicit authority:\n got %v\nwant %v", fields, want)
	}

	if _, _, err := RawH2Fields("   ", "https", false); err == nil {
		t.Error("empty request should fail")
	}
	if _, _, err := RawH2Fields("GET / HTTP/2\nno-colon-here\n\n", "https", false); err == nil {
		t.Error("a header line without a colon should fail in compatible mode")
	}
}

func TestSendRawHTTP2_AgainstGoServer(t *testing.T) {
	srv := h2TestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		w.Header().Set("X-Proto", r.Proto)
		w.Header().Set("X-Method", r.Method)
		w.Header().Set("X-Path", r.URL.RequestURI())
		w.Header().Set("X-Host", r.Host)
		w.Header().Set("X-Seen", r.Header.Get("X-Test"))
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.Header().Set("X-Body-Sha", hex.EncodeToString(sum[:]))
		if r.URL.Path == "/big" {
			w.Write(bytes.Repeat([]byte("0123456789abcdef"), 1<<16)) // 1 MiB
			return
		}
		fmt.Fprintf(w, "len=%d", len(body))
	})
	host := strings.TrimPrefix(srv.URL, "https://")

	t.Run("GET", func(t *testing.T) {
		raw := "GET /hello?x=1 HTTP/2\r\nHost: " + host + "\r\nX-Test: one\r\nConnection: keep-alive\r\n\r\n"
		resp, err := SendRawHTTP2(raw, srv.URL, 10, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != 200 || resp.Protocol != "HTTP/2.0" || resp.Body != "len=0" {
			t.Errorf("status %d proto %s body %q", resp.Status, resp.Protocol, resp.Body)
		}
		for k, want := range map[string]string{"X-Proto": "HTTP/2.0", "X-Method": "GET", "X-Path": "/hello?x=1", "X-Host": host, "X-Seen": "one"} {
			if got := strings.Join(resp.Headers[k], ","); got != want {
				t.Errorf("%s = %q, want %q", k, got, want)
			}
		}
		if got := resp.Headers["Set-Cookie"]; !reflect.DeepEqual(got, []string{"a=1", "b=2"}) {
			t.Errorf("Set-Cookie = %v", got)
		}
	})

	t.Run("POST larger than the flow-control window", func(t *testing.T) {
		payload := bytes.Repeat([]byte("abcdefghij"), 30000) // 300 kB, well past 65,535
		sum := sha256.Sum256(payload)
		raw := "POST /upload HTTP/2\r\nHost: " + host + "\r\nContent-Type: application/octet-stream\r\n\r\n" + string(payload)
		resp, err := SendRawHTTP2(raw, srv.URL, 20, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Body != fmt.Sprintf("len=%d", len(payload)) {
			t.Errorf("body %q", resp.Body)
		}
		if got := strings.Join(resp.Headers["X-Body-Sha"], ""); got != hex.EncodeToString(sum[:]) {
			t.Error("the server received a different body")
		}
	})

	t.Run("large response", func(t *testing.T) {
		resp, err := SendRawHTTP2("GET /big HTTP/2\r\nHost: "+host+"\r\n\r\n", srv.URL, 20, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Size != 1<<20 {
			t.Errorf("size %d, want %d", resp.Size, 1<<20)
		}
	})

	t.Run("exact mode sends what a strict server refuses", func(t *testing.T) {
		raw := "GET / HTTP/2\r\nHost: " + host + "\r\nX-UPPER: 1\r\n\r\n"
		_, err := SendRawHTTP2(raw, srv.URL, 10, false, true)
		if err == nil || !strings.Contains(err.Error(), "PROTOCOL_ERROR") {
			t.Errorf("upper-case header name in exact mode: got %v, want a PROTOCOL_ERROR reset", err)
		}
	})
}

func TestSendRawHTTP2_ServerWithoutH2(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, err := SendRawHTTP2("GET / HTTP/2\r\nHost: x\r\n\r\n", srv.URL, 10, false, false)
	if err == nil || !strings.Contains(err.Error(), "did not agree to HTTP/2") {
		t.Errorf("got %v, want an ALPN error", err)
	}
}

// h2CaptureServer is a minimal frame-level server: it records the header list
// and body exactly as they arrive, then answers 204. Unlike net/http it does
// not validate anything, so it shows what was really put on the wire.
func h2CaptureServer(t *testing.T) (addr string, got chan []H2Field, gotBody chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got, gotBody = make(chan []H2Field, 1), make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(h2Preface))
		if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != h2Preface {
			return
		}
		writeFrame := func(typ, flags byte, stream uint32, payload []byte) {
			hdr := make([]byte, 9)
			hdr[0], hdr[1], hdr[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
			hdr[3], hdr[4] = typ, flags
			binary.BigEndian.PutUint32(hdr[5:], stream)
			conn.Write(append(hdr, payload...))
		}
		writeFrame(h2FrameSettings, 0, 0, nil)
		dec := hpack.NewDecoder(4096, nil)
		var block, body []byte
		for {
			var hdr [9]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			payload := make([]byte, int(hdr[0])<<16|int(hdr[1])<<8|int(hdr[2]))
			if _, err := io.ReadFull(conn, payload); err != nil {
				return
			}
			typ, flags := hdr[3], hdr[4]
			switch typ {
			case h2FrameHeaders, h2FrameContinuation:
				block = append(block, payload...)
			case h2FrameData:
				body = append(body, payload...)
			}
			if (typ == h2FrameHeaders || typ == h2FrameData) && flags&h2FlagEndStream != 0 {
				decoded, err := dec.DecodeFull(block)
				if err != nil {
					return
				}
				var fields []H2Field
				for _, f := range decoded {
					fields = append(fields, H2Field{Name: f.Name, Value: f.Value})
				}
				got <- fields
				gotBody <- body
				var resp bytes.Buffer
				hpack.NewEncoder(&resp).WriteField(hpack.HeaderField{Name: ":status", Value: "204"})
				writeFrame(h2FrameHeaders, h2FlagEndHeaders|h2FlagEndStream, 1, resp.Bytes())
				return
			}
		}
	}()
	return ln.Addr().String(), got, gotBody
}

// The acceptance check for the raw engine, HTTP/2 edition: duplicate headers,
// mixed case, Host placement and a deliberately wrong content-length all
// arrive as written.
func TestSendRawHTTP2_ExactWireFields(t *testing.T) {
	addr, got, gotBody := h2CaptureServer(t)
	body := strings.Repeat("A", 100)
	raw := "POST /submit HTTP/2\nx-FOO: 1\nx-FOO: 2\nTransfer-Encoding: chunked\nContent-Length: 9999\nHost: " + addr + "\n\n" + body
	resp, err := SendRawHTTP2(raw, "http://"+addr, 10, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 204 {
		t.Errorf("status %d", resp.Status)
	}
	want := []H2Field{
		{":method", "POST"}, {":scheme", "http"}, {":authority", addr}, {":path", "/submit"},
		{"x-FOO", "1"}, {"x-FOO", "2"}, {"Transfer-Encoding", "chunked"}, {"Content-Length", "9999"},
	}
	if fields := <-got; !reflect.DeepEqual(fields, want) {
		t.Errorf("wire header list:\n got %v\nwant %v", fields, want)
	}
	if b := <-gotBody; string(b) != body {
		t.Errorf("wire body is %d bytes, want %d", len(b), len(body))
	}
}
