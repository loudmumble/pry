package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// hopByHopHeaders are connection-level headers that a proxy consumes and must
// not forward upstream (RFC 9110 §7.6.1). Proxy-Connection is the
// non-standard form some clients still send.
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// upstreamHeaders returns the headers to send upstream for a captured request:
// everything the client sent, in its own values, minus hop-by-hop headers and
// any header the client listed in Connection.
func upstreamHeaders(captured map[string][]string) http.Header {
	h := http.Header(captured).Clone()
	if h == nil {
		return http.Header{}
	}
	for _, field := range h.Values("Connection") {
		for _, name := range strings.Split(field, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
	return h
}

// httpsAuthority returns the authority to use in https:// URLs and Host
// headers for a CONNECT target: the default port is dropped, any other port
// is kept.
func httpsAuthority(hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	if port == "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return hostport
}

// writeBadGateway answers the client with a 502 that names the upstream error,
// so a failed request is visible instead of a silently closed connection.
func writeBadGateway(w io.Writer, target string, err error) {
	body := fmt.Sprintf("pry: upstream request to %s failed: %v\n", target, err)
	resp := &http.Response{
		StatusCode:    http.StatusBadGateway,
		Status:        "502 Bad Gateway",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(strings.NewReader(body)),
	}
	resp.Write(w)
}

// recordUpstreamError stores a failed request in history with the error as its
// comment, so the entry explains itself.
func (p *Proxy) recordUpstreamError(entry *RequestEntry, err error) {
	entry.ResponseStatus = http.StatusBadGateway
	entry.Comment = "upstream error: " + err.Error()
	p.addHistory(entry)
}
