package proxy

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2/hpack"

	"github.com/loudmumble/pry/internal/config"
)

// Raw HTTP/2 sender.
//
// net/http decides what an HTTP/2 request looks like: it lower-cases and
// re-orders headers, drops what it considers illegal and computes
// content-length itself. Testing HTTP/2-specific behaviour (downgrade
// smuggling such as H2.CL and H2.TE, header-name tricks, pseudo-header
// handling) needs a client that puts on the wire what the user wrote. This
// one writes the frames itself: one connection, one stream, the header list in
// editor order.

// H2Field is one header-list entry, in wire order.
type H2Field struct {
	Name  string
	Value string
}

const (
	h2FrameData         = 0x0
	h2FrameHeaders      = 0x1
	h2FrameRSTStream    = 0x3
	h2FrameSettings     = 0x4
	h2FramePing         = 0x6
	h2FrameGoAway       = 0x7
	h2FrameWindowUpdate = 0x8
	h2FrameContinuation = 0x9

	h2FlagEndStream  = 0x1
	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20

	h2Preface           = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	h2DefaultWindow     = 65535
	h2DefaultFrameSize  = 16384
	h2OurStreamWindow   = 1 << 24
	h2SettingsInitWin   = 0x4
	h2SettingsFrameSize = 0x5
	h2SettingsPush      = 0x2
)

var h2ErrorNames = []string{
	"NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT",
	"STREAM_CLOSED", "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR",
	"CONNECT_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED",
}

func h2ErrorName(code uint32) string {
	if int(code) < len(h2ErrorNames) {
		return h2ErrorNames[code]
	}
	return fmt.Sprintf("0x%x", code)
}

// h2ConnectionHeaders are meaningful only on an HTTP/1 connection. A server
// must treat a request carrying them as malformed, so the compatible mode
// leaves them out.
var h2ConnectionHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true,
	"transfer-encoding": true, "upgrade": true,
}

// RawH2Fields turns a request written in the editor's HTTP/1 layout into the
// HTTP/2 header list and body.
//
// The request line supplies :method and :path, the scheme supplies :scheme and
// the Host header supplies :authority. A line that itself starts with a colon
// (":path: /other") sets that pseudo-header directly.
//
// With exact unset the result is what a well-behaved client sends: names in
// lower case, connection-specific headers and Host left out, pseudo-headers
// first. With exact set nothing is changed: names keep their case, every line
// is sent, and typed pseudo-headers stay where they were typed — a server may
// well reject the result, which is the point of sending it.
func RawH2Fields(rawRequest, scheme string, exact bool) ([]H2Field, []byte, error) {
	head, body := rawRequest, ""
	crlf := strings.Index(rawRequest, "\r\n\r\n")
	lf := strings.Index(rawRequest, "\n\n")
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		head, body = rawRequest[:crlf], rawRequest[crlf+4:]
	case lf >= 0:
		head, body = rawRequest[:lf], rawRequest[lf+2:]
	}
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(head, "\r\n", "\n"), "\r", "\n"), "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	if len(lines) == 0 {
		return nil, nil, fmt.Errorf("raw request is empty")
	}

	// Request line: METHOD SP target [SP version].
	reqLine := strings.TrimRight(lines[0], " \t")
	sp := strings.IndexByte(reqLine, ' ')
	if sp <= 0 {
		return nil, nil, fmt.Errorf("malformed request line %q", reqLine)
	}
	method, target := reqLine[:sp], strings.TrimLeft(reqLine[sp+1:], " ")
	if last := strings.LastIndexByte(target, ' '); last >= 0 && strings.HasPrefix(strings.ToUpper(target[last+1:]), "HTTP/") {
		target = strings.TrimRight(target[:last], " ")
	}
	if target == "" {
		target = "/"
	}

	var typed []H2Field
	host := ""
	typedPseudo := map[string]bool{}
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			continue
		}
		from := 0
		if strings.HasPrefix(line, ":") {
			from = 1
		}
		colon := strings.IndexByte(line[from:], ':')
		if colon < 0 {
			if exact {
				typed = append(typed, H2Field{Name: line})
				continue
			}
			return nil, nil, fmt.Errorf("header line %q has no colon", line)
		}
		name := line[:from+colon]
		value := strings.TrimLeft(line[from+colon+1:], " \t")
		if !exact {
			value = strings.TrimRight(value, " \t")
		}
		lower := strings.ToLower(name)
		if from == 1 {
			typedPseudo[lower] = true
		}
		if lower == "host" && host == "" {
			host = strings.TrimSpace(value)
		}
		typed = append(typed, H2Field{Name: name, Value: value})
	}

	var fields []H2Field
	addDefault := func(name, value string) {
		if !typedPseudo[name] {
			fields = append(fields, H2Field{Name: name, Value: value})
		}
	}
	addDefault(":method", method)
	addDefault(":scheme", scheme)
	if host != "" {
		addDefault(":authority", host)
	}
	addDefault(":path", target)

	if exact {
		for _, f := range typed {
			// Host became :authority above; it is sent as well only when the
			// user wrote :authority themselves.
			if strings.EqualFold(f.Name, "host") && !typedPseudo[":authority"] {
				continue
			}
			fields = append(fields, f)
		}
		return fields, []byte(body), nil
	}

	var regular []H2Field
	for _, f := range typed {
		lower := strings.ToLower(f.Name)
		switch {
		case strings.HasPrefix(lower, ":"):
			fields = append(fields, H2Field{Name: lower, Value: f.Value})
		case lower == "host" || h2ConnectionHeaders[lower]:
			// not part of an HTTP/2 request
		case lower == "te" && !strings.EqualFold(strings.TrimSpace(f.Value), "trailers"):
			// only "te: trailers" is allowed
		default:
			regular = append(regular, H2Field{Name: lower, Value: f.Value})
		}
	}
	return append(fields, regular...), []byte(body), nil
}

type h2Conn struct {
	rw io.ReadWriter

	connSendWin   int64
	streamSendWin int64
	peerInitWin   int64
	peerFrameSize int

	dec        *hpack.Decoder
	headerBuf  []byte
	inHeaders  bool
	endAfterHB bool

	status   int
	headers  []H2Field
	body     []byte
	bodyCap  int
	gotFinal bool
	done     bool
}

func (c *h2Conn) writeFrame(typ, flags byte, stream uint32, payload []byte) error {
	hdr := make([]byte, 9, 9+len(payload))
	hdr[0], hdr[1], hdr[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	hdr[3], hdr[4] = typ, flags
	binary.BigEndian.PutUint32(hdr[5:], stream&0x7fffffff)
	_, err := c.rw.Write(append(hdr, payload...))
	return err
}

func (c *h2Conn) windowUpdate(stream, n uint32) error {
	if n == 0 {
		return nil
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], n)
	return c.writeFrame(h2FrameWindowUpdate, 0, stream, p[:])
}

// readFrame reads one frame and applies it to the connection state.
func (c *h2Conn) readFrame() error {
	var hdr [9]byte
	if _, err := io.ReadFull(c.rw, hdr[:]); err != nil {
		return fmt.Errorf("read frame: %w", err)
	}
	length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
	typ, flags := hdr[3], hdr[4]
	stream := binary.BigEndian.Uint32(hdr[5:]) & 0x7fffffff
	if length > 1<<24 {
		return fmt.Errorf("frame too large: %d bytes", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.rw, payload); err != nil {
		return fmt.Errorf("read frame payload: %w", err)
	}
	if c.inHeaders && typ != h2FrameContinuation {
		return fmt.Errorf("server sent frame type 0x%x in the middle of a header block", typ)
	}

	switch typ {
	case h2FrameSettings:
		if flags&h2FlagAck != 0 {
			return nil
		}
		for i := 0; i+6 <= len(payload); i += 6 {
			id := binary.BigEndian.Uint16(payload[i:])
			val := binary.BigEndian.Uint32(payload[i+2:])
			switch id {
			case h2SettingsInitWin:
				c.streamSendWin += int64(val) - c.peerInitWin
				c.peerInitWin = int64(val)
			case h2SettingsFrameSize:
				if val >= h2DefaultFrameSize && val <= 1<<24-1 {
					c.peerFrameSize = int(val)
				}
			}
		}
		return c.writeFrame(h2FrameSettings, h2FlagAck, 0, nil)

	case h2FramePing:
		if flags&h2FlagAck != 0 {
			return nil
		}
		return c.writeFrame(h2FramePing, h2FlagAck, 0, payload)

	case h2FrameWindowUpdate:
		if len(payload) != 4 {
			return nil
		}
		inc := int64(binary.BigEndian.Uint32(payload) & 0x7fffffff)
		if stream == 0 {
			c.connSendWin += inc
		} else if stream == 1 {
			c.streamSendWin += inc
		}

	case h2FrameGoAway:
		if c.gotFinal && c.done {
			return nil
		}
		code, debug := uint32(0), ""
		if len(payload) >= 8 {
			code = binary.BigEndian.Uint32(payload[4:])
			debug = strings.TrimSpace(string(payload[8:]))
		}
		lastStream := uint32(0)
		if len(payload) >= 4 {
			lastStream = binary.BigEndian.Uint32(payload) & 0x7fffffff
		}
		if code == 0 && lastStream >= 1 {
			return nil // graceful shutdown; our stream will still be answered
		}
		if debug != "" {
			return fmt.Errorf("server closed the connection: GOAWAY %s (%s)", h2ErrorName(code), debug)
		}
		return fmt.Errorf("server closed the connection: GOAWAY %s", h2ErrorName(code))

	case h2FrameRSTStream:
		if stream != 1 || len(payload) < 4 {
			return nil
		}
		code := binary.BigEndian.Uint32(payload)
		if code == 0 && c.gotFinal {
			c.done = true // the server finished early and does not want the rest of the body
			return nil
		}
		return fmt.Errorf("server reset the stream: RST_STREAM %s", h2ErrorName(code))

	case h2FrameHeaders:
		if stream != 1 {
			return nil
		}
		block, err := h2StripPadding(payload, flags)
		if err != nil {
			return err
		}
		if flags&h2FlagPriority != 0 {
			if len(block) < 5 {
				return fmt.Errorf("short HEADERS frame")
			}
			block = block[5:]
		}
		c.headerBuf = append(c.headerBuf[:0], block...)
		c.endAfterHB = flags&h2FlagEndStream != 0
		c.inHeaders = true
		if flags&h2FlagEndHeaders != 0 {
			return c.finishHeaders()
		}

	case h2FrameContinuation:
		if stream != 1 || !c.inHeaders {
			return fmt.Errorf("unexpected CONTINUATION frame")
		}
		c.headerBuf = append(c.headerBuf, payload...)
		if len(c.headerBuf) > 1<<20 {
			return fmt.Errorf("response header block larger than 1 MB")
		}
		if flags&h2FlagEndHeaders != 0 {
			return c.finishHeaders()
		}

	case h2FrameData:
		if stream != 1 {
			return nil
		}
		data, err := h2StripPadding(payload, flags)
		if err != nil {
			return err
		}
		if room := c.bodyCap - len(c.body); room > 0 {
			if len(data) > room {
				data = data[:room]
			}
			c.body = append(c.body, data...)
		}
		if flags&h2FlagEndStream != 0 {
			c.done = true
			return nil
		}
		if len(c.body) >= c.bodyCap {
			// Enough captured: tell the server to stop sending.
			c.done = true
			return c.writeFrame(h2FrameRSTStream, 0, 1, []byte{0, 0, 0, 8})
		}
		// Return the credit so a long response keeps flowing.
		if err := c.windowUpdate(0, uint32(length)); err != nil {
			return err
		}
		return c.windowUpdate(1, uint32(length))
	}
	return nil
}

func h2StripPadding(payload []byte, flags byte) ([]byte, error) {
	if flags&h2FlagPadded == 0 {
		return payload, nil
	}
	if len(payload) < 1 || int(payload[0]) > len(payload)-1 {
		return nil, fmt.Errorf("invalid frame padding")
	}
	return payload[1 : len(payload)-int(payload[0])], nil
}

func (c *h2Conn) finishHeaders() error {
	c.inHeaders = false
	decoded, err := c.dec.DecodeFull(c.headerBuf)
	if err != nil {
		return fmt.Errorf("decode response headers: %w", err)
	}
	if c.gotFinal {
		// Trailers.
		for _, f := range decoded {
			c.headers = append(c.headers, H2Field{Name: f.Name, Value: f.Value})
		}
	} else {
		status := 0
		var fields []H2Field
		for _, f := range decoded {
			if f.Name == ":status" {
				status, _ = strconv.Atoi(f.Value)
				continue
			}
			fields = append(fields, H2Field{Name: f.Name, Value: f.Value})
		}
		if status >= 100 && status < 200 && !c.endAfterHB {
			return nil // informational response; the real one follows
		}
		c.status, c.headers, c.gotFinal = status, fields, true
	}
	if c.endAfterHB {
		c.done = true
	}
	return nil
}

// h2Exchange speaks HTTP/2 on an established connection: preface, settings,
// one request on stream 1, and frames until that stream ends.
func h2Exchange(rw io.ReadWriter, fields []H2Field, body []byte, bodyCap int) (*h2Conn, error) {
	c := &h2Conn{
		rw:            rw,
		connSendWin:   h2DefaultWindow,
		streamSendWin: h2DefaultWindow,
		peerInitWin:   h2DefaultWindow,
		peerFrameSize: h2DefaultFrameSize,
		dec:           hpack.NewDecoder(4096, nil),
		bodyCap:       bodyCap,
	}

	// Preface, our settings, and a large receive window, in one write.
	var settings [12]byte
	binary.BigEndian.PutUint16(settings[0:], h2SettingsPush)
	binary.BigEndian.PutUint32(settings[2:], 0)
	binary.BigEndian.PutUint16(settings[6:], h2SettingsInitWin)
	binary.BigEndian.PutUint32(settings[8:], h2OurStreamWindow)
	if _, err := io.WriteString(rw, h2Preface); err != nil {
		return nil, fmt.Errorf("write preface: %w", err)
	}
	if err := c.writeFrame(h2FrameSettings, 0, 0, settings[:]); err != nil {
		return nil, err
	}
	if err := c.windowUpdate(0, 1<<30-h2DefaultWindow); err != nil {
		return nil, err
	}

	// Header block. HPACK compresses the list but does not alter it: names
	// keep their case and fields keep their order.
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range fields {
		if err := enc.WriteField(hpack.HeaderField{Name: f.Name, Value: f.Value}); err != nil {
			return nil, fmt.Errorf("encode header %q: %w", f.Name, err)
		}
	}
	rest := block.Bytes()
	first := true
	for first || len(rest) > 0 {
		chunk := rest
		if len(chunk) > h2DefaultFrameSize {
			chunk = chunk[:h2DefaultFrameSize]
		}
		rest = rest[len(chunk):]
		typ, flags := byte(h2FrameContinuation), byte(0)
		if first {
			typ = h2FrameHeaders
			if len(body) == 0 {
				flags |= h2FlagEndStream
			}
		}
		if len(rest) == 0 {
			flags |= h2FlagEndHeaders
		}
		if err := c.writeFrame(typ, flags, 1, chunk); err != nil {
			return nil, err
		}
		first = false
	}

	// Body, as far as the peer's flow-control windows allow; read frames
	// whenever they are exhausted.
	for len(body) > 0 && !c.done {
		n := int64(len(body))
		if n > int64(c.peerFrameSize) {
			n = int64(c.peerFrameSize)
		}
		if n > c.connSendWin {
			n = c.connSendWin
		}
		if n > c.streamSendWin {
			n = c.streamSendWin
		}
		if n <= 0 {
			if err := c.readFrame(); err != nil {
				return c, err
			}
			continue
		}
		flags := byte(0)
		if int(n) == len(body) {
			flags = h2FlagEndStream
		}
		if err := c.writeFrame(h2FrameData, flags, 1, body[:n]); err != nil {
			// The server may have answered and closed already; read what it sent.
			break
		}
		body = body[n:]
		c.connSendWin -= n
		c.streamSendWin -= n
	}

	for !c.done {
		if err := c.readFrame(); err != nil {
			if c.gotFinal {
				return c, nil // connection ended after a response; keep it
			}
			return c, err
		}
	}
	return c, nil
}

// SendRawHTTP2 sends a request over HTTP/2 with the header list built by
// RawH2Fields and returns the response. https targets negotiate "h2" by ALPN;
// http targets are spoken to with prior knowledge (h2c).
func SendRawHTTP2(rawRequest, targetURL string, timeoutSec int, verifyTLS, exact bool) (*RepeatResponse, error) {
	if strings.TrimSpace(rawRequest) == "" {
		return nil, fmt.Errorf("raw request is empty")
	}
	addr, useTLS, serverName, err := rawDialParams(rawRequest, targetURL)
	if err != nil {
		return nil, err
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	fields, body, err := RawH2Fields(rawRequest, scheme, exact)
	if err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	timeout := time.Duration(timeoutSec) * time.Second

	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("raw dial %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if useTLS {
		tc := tls.Client(conn, &tls.Config{
			ServerName:         serverName,
			NextProtos:         []string{"h2"},
			InsecureSkipVerify: !verifyTLS, //nolint:gosec — security tooling against arbitrary targets
		})
		if err := tc.Handshake(); err != nil {
			// Servers without HTTP/2 answer an h2-only offer with this alert.
			if strings.Contains(err.Error(), "no application protocol") {
				return nil, fmt.Errorf("the server did not agree to HTTP/2 (ALPN: no common protocol)")
			}
			return nil, fmt.Errorf("raw TLS handshake: %w", err)
		}
		if proto := tc.ConnectionState().NegotiatedProtocol; proto != "h2" {
			if proto == "" {
				proto = "none"
			}
			return nil, fmt.Errorf("the server did not agree to HTTP/2 (ALPN: %s)", proto)
		}
		conn = tc
	}

	start := time.Now()
	c, err := h2Exchange(conn, fields, body, config.MaxBodyCaptureSize)
	if err != nil {
		return nil, fmt.Errorf("HTTP/2: %w", err)
	}
	if !c.gotFinal {
		return nil, fmt.Errorf("HTTP/2: the stream ended without a response")
	}

	headers := make(map[string][]string, len(c.headers))
	encoding := ""
	for _, f := range c.headers {
		key := http.CanonicalHeaderKey(f.Name)
		headers[key] = append(headers[key], f.Value)
		if key == "Content-Encoding" {
			encoding = f.Value
		}
	}
	respBody := decompressBody(c.body, encoding)
	return &RepeatResponse{
		Status:     c.status,
		StatusText: strings.TrimSpace(fmt.Sprintf("%d %s", c.status, http.StatusText(c.status))),
		Protocol:   "HTTP/2.0",
		Headers:    headers,
		Body:       string(respBody),
		Size:       len(respBody),
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}
