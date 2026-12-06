package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/config"
)

// RepeatRequest represents a request to be sent via the repeater.
type RepeatRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	// HeaderList, when set, replaces Headers: every line in order, duplicate
	// names sent as separate header lines and names kept as written.
	HeaderList      [][2]string `json:"header_list,omitempty"`
	Body            string      `json:"body"`
	Timeout         int         `json:"timeout"`
	FollowRedirects bool        `json:"follow_redirects"`
	MaxRedirects    int         `json:"max_redirects"`
	ForceHTTP2      bool        `json:"force_http2"`
	// SameHostRedirects restricts redirect following to the original host only
	// (Burp's "on-site only" mode). Ignored unless FollowRedirects is true.
	SameHostRedirects bool `json:"same_host_redirects"`
	// VerifyTLS mirrors the user's SSLVerify setting. When false (default) the
	// repeater skips certificate verification; when true it validates like a
	// normal client. Must stay consistent with the Intruder/proxy wiring.
	VerifyTLS bool `json:"verify_tls"`
}

// RedirectHop records a single redirect in the chain.
type RedirectHop struct {
	URL        string `json:"url"`
	Status     int    `json:"status"`
	StatusText string `json:"status_text"`
}

// RepeatResponse holds the result of a repeated request.
type RepeatResponse struct {
	Status        int                 `json:"status"`
	StatusText    string              `json:"status_text"`
	Protocol      string              `json:"protocol"`
	Headers       map[string][]string `json:"headers"`
	Body          string              `json:"body"`
	Size          int                 `json:"size"`
	DurationMs    int64               `json:"duration_ms"`
	RedirectChain []RedirectHop       `json:"redirect_chain,omitempty"`
}

// Repeat sends an arbitrary HTTP request and returns the response.
func Repeat(rr RepeatRequest) (*RepeatResponse, error) {
	if rr.URL == "" {
		return nil, fmt.Errorf("URL is required")
	}

	method := strings.ToUpper(rr.Method)
	if method == "" {
		method = "GET"
	}

	timeout := rr.Timeout
	if timeout <= 0 {
		timeout = 30
	}

	var body io.Reader
	if rr.Body != "" {
		body = strings.NewReader(rr.Body)
	}

	req, err := http.NewRequest(method, rr.URL, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	applyRepeatHeaders(req, rr)

	var redirectChain []RedirectHop
	maxRedirects := rr.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 10
	}

	transport := &http.Transport{
		// Honour the user's SSLVerify setting (threaded via VerifyTLS), matching
		// the Intruder and proxy paths. Default (VerifyTLS false) skips
		// verification — standard for testing against self-signed targets.
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: !rr.VerifyTLS}, //nolint:gosec
		ForceAttemptHTTP2: rr.ForceHTTP2,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   time.Duration(timeout) * time.Second,
		Transport: transport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if !rr.FollowRedirects {
				return http.ErrUseLastResponse
			}
			// On-site-only: stop when the redirect target leaves the original host.
			if rr.SameHostRedirects && len(via) > 0 && r.URL.Host != via[0].URL.Host {
				return http.ErrUseLastResponse
			}
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			prev := via[len(via)-1]
			if prev.Response != nil {
				redirectChain = append(redirectChain, RedirectHop{
					URL:        prev.URL.String(),
					Status:     prev.Response.StatusCode,
					StatusText: prev.Response.Status,
				})
			}
			return nil
		},
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, config.MaxBodyCaptureSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	respBody = decompressBody(respBody, resp.Header.Get("Content-Encoding"))

	duration := time.Since(start).Milliseconds()

	headers := make(map[string][]string)
	for k, v := range resp.Header {
		headers[k] = v
	}

	return &RepeatResponse{
		Status:        resp.StatusCode,
		StatusText:    resp.Status,
		Protocol:      resp.Proto,
		Headers:       headers,
		Body:          string(respBody),
		Size:          len(respBody),
		DurationMs:    duration,
		RedirectChain: redirectChain,
	}, nil
}

// RepeatFromHistory takes a history entry and re-sends it.
func RepeatFromHistory(entry *RequestEntry) (*RepeatResponse, error) {
	if entry == nil {
		return nil, fmt.Errorf("entry is nil")
	}

	headers := make(map[string]string)
	for k, v := range entry.RequestHeaders {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	return Repeat(RepeatRequest{
		Method:  entry.Method,
		URL:     entry.URL,
		Headers: headers,
		Body:    string(entry.RequestBody),
	})
}

// applyRepeatHeaders sets the request's headers from HeaderList (lossless) or,
// for older callers, Headers. Host sets the request host; Content-Length is
// computed from the body.
func applyRepeatHeaders(req *http.Request, rr RepeatRequest) {
	if len(rr.HeaderList) > 0 {
		for _, kv := range rr.HeaderList {
			k, v := kv[0], kv[1]
			switch strings.ToLower(k) {
			case "host":
				req.Host = v
				continue
			case "content-length":
				continue
			}
			// Assigned directly so the name is sent as written.
			req.Header[k] = append(req.Header[k], v)
		}
		return
	}
	for k, v := range rr.Headers {
		switch strings.ToLower(k) {
		case "host":
			req.Host = v
			continue
		case "content-length":
			continue
		}
		req.Header.Set(k, v)
	}
}
