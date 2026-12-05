package scanner

import (
	"bufio"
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

// parseRawHTTPRequest reconstructs an executable *http.Request from a raw
// wire-format HTTP/1.x request string and target scheme ("http" or "https").
func parseRawHTTPRequest(ctx context.Context, rawReq, fallbackURL, scheme string) (*http.Request, error) {
	rawReq = strings.TrimSpace(rawReq)
	if rawReq == "" {
		if fallbackURL == "" {
			return nil, fmt.Errorf("finding has neither raw_request nor url")
		}
		return http.NewRequestWithContext(ctx, http.MethodGet, fallbackURL, nil)
	}

	// Normalize LF-only line endings in headers so http.ReadRequest parses cleanly.
	sep := "\r\n\r\n"
	idx := strings.Index(rawReq, sep)
	if idx == -1 {
		sep = "\n\n"
		idx = strings.Index(rawReq, sep)
	}
	var head, body string
	if idx >= 0 {
		head = rawReq[:idx]
		body = rawReq[idx+len(sep):]
	} else {
		head = rawReq
	}
	head = strings.ReplaceAll(strings.ReplaceAll(head, "\r\n", "\n"), "\n", "\r\n")
	wire := head + "\r\n\r\n" + body

	parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		return nil, fmt.Errorf("parse raw request: %w", err)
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
	_ = parsed.Body.Close()

	req, err := http.NewRequestWithContext(ctx, parsed.Method, fullURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vals := range parsed.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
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

// VerifyFinding replays a Finding's stored RawRequest (or URL fallback) and
// checks whether the original evidence or marker reproduces in the live response.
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

	rawResp := formatRawResponse(resp, bodyBytes)
	bodyStr := string(bodyBytes)
	combined := rawResp

	needle := strings.TrimSpace(f.Evidence)
	evidenceFound := false
	if needle != "" && strings.Contains(strings.ToLower(combined), strings.ToLower(needle)) {
		evidenceFound = true
	} else if needle == "" && strings.TrimSpace(f.Payload) != "" && strings.Contains(bodyStr, f.Payload) {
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
		RawResponse:   rawResp,
		Note:          note,
		VerifiedAt:    now,
	}
}
