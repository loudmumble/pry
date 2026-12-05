package scanner

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// VerifyResult captures the outcome of replaying a stored Finding's PoC request
// to confirm whether the reported behavior still reproduces.
type VerifyResult struct {
	Verified      bool   `json:"verified"`
	StatusCode    int    `json:"status_code"`
	EvidenceFound bool   `json:"evidence_found"`
	RawRequest    string `json:"raw_request"`
	RawResponse   string `json:"raw_response"`
	Note          string `json:"note"`
	VerifiedAt    string `json:"verified_at"`
}

func isChunkedTransfer(te []string) bool {
	for _, v := range te {
		if strings.EqualFold(strings.TrimSpace(v), "chunked") {
			return true
		}
	}
	return false
}

// parseRawHTTPRequest reconstructs an executable *http.Request from a raw
// wire-format HTTP/1.x request string and target scheme ("http" or "https").
// Whitespace in the body is preserved verbatim and chunked bodies are decoded.
func parseRawHTTPRequest(ctx context.Context, rawReq, fallbackURL, scheme string) (*http.Request, error) {
	if strings.TrimSpace(rawReq) == "" {
		if fallbackURL == "" {
			return nil, fmt.Errorf("finding has neither raw_request nor url")
		}
		return http.NewRequestWithContext(ctx, http.MethodGet, fallbackURL, nil)
	}

	// Preserve body whitespace verbatim — only normalize line endings in the header block.
	rawNoLeading := strings.TrimLeft(rawReq, "\r\n")
	sep := "\r\n\r\n"
	idx := strings.Index(rawNoLeading, sep)
	if idx == -1 {
		sep = "\n\n"
		idx = strings.Index(rawNoLeading, sep)
	}
	var head, body string
	if idx >= 0 {
		head = rawNoLeading[:idx]
		body = rawNoLeading[idx+len(sep):]
	} else {
		head = rawNoLeading
	}
	head = strings.ReplaceAll(strings.ReplaceAll(head, "\r\n", "\n"), "\n", "\r\n")
	wire := head + "\r\n\r\n" + body

	parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		return nil, fmt.Errorf("parse raw request: %w", err)
	}

	// Decode chunked transfer-encoded bodies via parsed.Body so chunk framing is
	// not sent as application data; otherwise preserve the exact raw body bytes.
	var bodyBytes []byte
	if isChunkedTransfer(parsed.TransferEncoding) {
		decoded, derr := io.ReadAll(parsed.Body)
		_ = parsed.Body.Close()
		if derr != nil {
			return nil, fmt.Errorf("decode chunked body: %w", derr)
		}
		bodyBytes = decoded
	} else {
		_ = parsed.Body.Close()
		bodyBytes = []byte(body)
	}

	if scheme == "" {
		if strings.HasPrefix(strings.ToLower(fallbackURL), "http://") {
			scheme = "http"
		} else {
			scheme = "https"
		}
	}

	targetHost := parsed.Host
	if targetHost == "" && fallbackURL != "" {
		if u, uerr := url.Parse(fallbackURL); uerr == nil {
			targetHost = u.Host
			if u.Scheme != "" {
				scheme = u.Scheme
			}
		}
	}
	if targetHost == "" {
		return nil, fmt.Errorf("raw request missing Host header")
	}

	reqURI := parsed.RequestURI
	if strings.HasPrefix(reqURI, "http://") || strings.HasPrefix(reqURI, "https://") {
		if u, uerr := url.Parse(reqURI); uerr == nil {
			reqURI = u.RequestURI()
		}
	}
	if !strings.HasPrefix(reqURI, "/") {
		reqURI = "/" + reqURI
	}

	fullURL := scheme + "://" + targetHost + reqURI
	req, err := http.NewRequestWithContext(ctx, parsed.Method, fullURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	for k, vals := range parsed.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Host = targetHost
	return req, nil
}

// formatRawResponse renders status line, headers, and bounded body text for UI evidence display.
func formatRawResponse(resp *http.Response, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", resp.Proto, resp.Status)
	for k, vals := range resp.Header {
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	if len(body) > 64<<10 {
		b.Write(body[:64<<10])
		b.WriteString("\n... [truncated]")
	} else {
		b.Write(body)
	}
	return b.String()
}

func formatResponseHeaders(resp *http.Response) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", resp.Proto, resp.Status)
	for k, vals := range resp.Header {
		for _, v := range vals {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	return b.String()
}

// VerifyFinding replays a Finding's stored RawRequest (or URL fallback) and
// checks whether the original evidence or marker reproduces in the live response.
// Searches the full 256 KiB captured body + headers before applying the 64 KiB display limit.
func (s *Scanner) VerifyFinding(ctx context.Context, f Finding) VerifyResult {
	now := time.Now().UTC().Format(time.RFC3339)
	scheme := "https"
	if strings.HasPrefix(strings.ToLower(f.URL), "http://") {
		scheme = "http"
	}

	req, err := parseRawHTTPRequest(ctx, f.RawRequest, f.URL, scheme)
	if err != nil {
		return VerifyResult{
			Verified:   false,
			Note:       fmt.Sprintf("Could not reconstruct request: %v", err),
			VerifiedAt: now,
		}
	}

	client := s.client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	resp, err := client.Do(req)
	if err != nil {
		return VerifyResult{
			Verified:   false,
			RawRequest: f.RawRequest,
			Note:       fmt.Sprintf("Replay failed: %v", err),
			VerifiedAt: now,
		}
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	_ = resp.Body.Close()

	// Match evidence against full 256 KiB body + response headers before display truncation.
	headersText := formatResponseHeaders(resp)
	bodyStr := string(bodyBytes)
	rawRespDisplay := formatRawResponse(resp, bodyBytes)

	needle := strings.TrimSpace(f.Evidence)
	evidenceFound := false
	if needle != "" {
		needleLower := strings.ToLower(needle)
		if strings.Contains(strings.ToLower(bodyStr), needleLower) ||
			strings.Contains(strings.ToLower(headersText), needleLower) {
			evidenceFound = true
		}
	} else if strings.TrimSpace(f.Payload) != "" && strings.Contains(bodyStr, f.Payload) {
		evidenceFound = true
	}

	note := "Original evidence did not reproduce in live response"
	if evidenceFound {
		note = fmt.Sprintf("Reproduced (HTTP %d, evidence matched)", resp.StatusCode)
	}

	return VerifyResult{
		Verified:      evidenceFound,
		StatusCode:    resp.StatusCode,
		EvidenceFound: evidenceFound,
		RawRequest:    f.RawRequest,
		RawResponse:   rawRespDisplay,
		Note:          note,
		VerifiedAt:    now,
	}
}
