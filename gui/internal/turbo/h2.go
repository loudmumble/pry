package turbo

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// h2HopHeaders are connection-specific HTTP/1.1 headers that are illegal in
// HTTP/2 and must be dropped when translating a raw request into frames.
var h2HopHeaders = map[string]bool{
	"connection":        true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"transfer-encoding": true,
	"upgrade":           true,
	"host":              true, // becomes :authority
	"content-length":    true, // re-derived from the body
}

// fireH2SinglePacket performs the HTTP/2 single-packet attack: every request in
// the group is encoded as a multiplexed stream and all of their frames are
// flushed to the socket in ONE write, so the server receives them in a single
// TCP segment and begins processing them concurrently. This is the tightest
// race primitive available and the reason TurboIntruder exists.
func (e *Engine) fireH2SinglePacket(ctx context.Context, reqs []queuedReq, tgt connTarget, emit func(Result)) {
	if len(reqs) == 0 {
		return
	}
	if !tgt.tls {
		// h2 single-packet requires ALPN over TLS; h2c (cleartext) is rarely
		// available and not worth a silent, misleading fallback.
		for _, qr := range reqs {
			emit(Result{ID: int(e.idGen.Add(1)), Payload: qr.payload,
				Error: "HTTP/2 single-packet requires an https target (TLS ALPN)"})
		}
		return
	}

	conn, err := dialTarget(ctx, tgt, []string{http2.NextProtoTLS})
	if err != nil {
		emit(Result{ID: int(e.idGen.Add(1)), Error: err.Error()})
		return
	}
	defer conn.Close()

	if tc, ok := conn.(*tls.Conn); ok {
		if proto := tc.ConnectionState().NegotiatedProtocol; proto != http2.NextProtoTLS {
			for _, qr := range reqs {
				emit(Result{ID: int(e.idGen.Add(1)), Payload: qr.payload,
					Error: fmt.Sprintf("target did not negotiate HTTP/2 (got %q)", proto)})
			}
			return
		}
	}

	// --- Connection preface + SETTINGS handshake ---
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		emit(Result{ID: int(e.idGen.Add(1)), Error: "h2 preface: " + err.Error()})
		return
	}
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if err := fr.WriteSettings(); err != nil {
		emit(Result{ID: int(e.idGen.Add(1)), Error: "h2 settings: " + err.Error()})
		return
	}

	// --- Build all stream frames into a single buffer ---
	var batch bytes.Buffer
	bfr := http2.NewFramer(&batch, nil)
	henc := hpack.NewEncoder(&hpackBuf)
	hpackBuf.Reset()

	streamPayload := make(map[uint32]string, len(reqs))
	results := make(map[uint32]*Result, len(reqs))
	order := make([]uint32, 0, len(reqs))

	for i, qr := range reqs {
		streamID := uint32(2*i + 1)
		method, scheme, authority, path, headers, body, perr := h2RequestParts(qr.rawRequest, tgt)
		res := &Result{ID: int(e.idGen.Add(1)), Payload: qr.payload}
		results[streamID] = res
		streamPayload[streamID] = qr.payload
		order = append(order, streamID)
		if perr != nil {
			res.Error = perr.Error()
			continue
		}
		_ = scheme

		hpackBuf.Reset()
		_ = henc.WriteField(hpack.HeaderField{Name: ":method", Value: method})
		_ = henc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
		_ = henc.WriteField(hpack.HeaderField{Name: ":authority", Value: authority})
		_ = henc.WriteField(hpack.HeaderField{Name: ":path", Value: path})
		for _, h := range headers {
			_ = henc.WriteField(h)
		}
		if len(body) > 0 {
			_ = henc.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))})
		}

		if err := bfr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: append([]byte(nil), hpackBuf.Bytes()...),
			EndStream:     len(body) == 0,
			EndHeaders:    true,
		}); err != nil {
			res.Error = "encode headers: " + err.Error()
			continue
		}
		if len(body) > 0 {
			if err := bfr.WriteData(streamID, true, body); err != nil {
				res.Error = "encode body: " + err.Error()
			}
		}
	}

	// --- The single packet: one write, all streams ---
	start := time.Now()
	if _, err := conn.Write(batch.Bytes()); err != nil {
		for _, sid := range order {
			if results[sid].Error == "" {
				results[sid].Error = "single-packet write: " + err.Error()
			}
		}
		for _, sid := range order {
			emit(*results[sid])
		}
		return
	}

	// --- Read responses, mapping stream IDs back to payloads ---
	remaining := len(order)
	deadline := time.Now().Add(30 * time.Second)
	_ = conn.SetReadDeadline(deadline)
	for remaining > 0 {
		if ctx.Err() != nil {
			break
		}
		frame, err := fr.ReadFrame()
		if err != nil {
			break
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.MetaHeadersFrame:
			res := results[f.StreamID]
			if res == nil {
				continue
			}
			for _, hf := range f.Fields {
				if hf.Name == ":status" {
					res.Status, _ = strconv.Atoi(hf.Value)
				}
			}
			res.DurationMs = int(time.Since(start).Milliseconds())
			if f.StreamEnded() {
				emit(*res)
				delete(results, f.StreamID)
				remaining--
			}
		case *http2.DataFrame:
			res := results[f.StreamID]
			if res == nil {
				continue
			}
			res.Length += len(f.Data())
			if f.StreamEnded() {
				res.DurationMs = int(time.Since(start).Milliseconds())
				emit(*res)
				delete(results, f.StreamID)
				remaining--
			}
		case *http2.RSTStreamFrame:
			if res := results[f.StreamID]; res != nil {
				res.Error = "stream reset: " + f.ErrCode.String()
				emit(*res)
				delete(results, f.StreamID)
				remaining--
			}
		case *http2.GoAwayFrame:
			// Server is tearing down; flush whatever is still outstanding.
			for sid, res := range results {
				if res.Error == "" {
					res.Error = "connection GOAWAY before response"
				}
				emit(*res)
				delete(results, sid)
			}
			remaining = 0
		}
	}

	// Anything still outstanding (e.g. read timeout) is reported as such.
	for _, sid := range order {
		if res := results[sid]; res != nil {
			if res.Error == "" {
				res.Error = "no response (timeout)"
			}
			emit(*res)
		}
	}
}

// hpackBuf is a package-level scratch buffer for header encoding. The engine
// serializes single-packet attacks (one gate fires at a time), so a shared
// buffer avoids per-stream allocation without racing.
var hpackBuf bytes.Buffer

// h2RequestParts extracts the HTTP/2 pseudo-header values, regular headers and
// body from a raw HTTP/1.1 request string.
func h2RequestParts(raw string, tgt connTarget) (method, scheme, authority, path string, headers []hpack.HeaderField, body []byte, err error) {
	req, perr := parseRawHTTPRequest(raw)
	if perr != nil {
		return "", "", "", "", nil, nil, perr
	}
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
	}

	authority = req.Host
	if authority == "" {
		authority = tgt.serverName
	}
	path = req.URL.RequestURI()
	if path == "" {
		path = "/"
	}

	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if h2HopHeaders[lk] {
			continue
		}
		for _, v := range vs {
			headers = append(headers, hpack.HeaderField{Name: lk, Value: v})
		}
	}
	return req.Method, "https", authority, path, headers, body, nil
}
