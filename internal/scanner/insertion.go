package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// InsertionPoint identifies one injectable input location inside a captured
// HTTP request (query param, path segment, form field, JSON leaf, cookie, or header).
type InsertionPoint struct {
	Kind  string `json:"kind"`  // query | path | form | json | cookie | header
	Name  string `json:"name"`  // parameter/key/header name or JSON dot path
	Value string `json:"value"` // original value
	Index int    `json:"index"` // segment index (for path)
}

// ParsedRequest holds a structured representation of a raw HTTP/1.x request
// suitable for targeted insertion-point mutation and wire re-serialization.
type ParsedRequest struct {
	Method      string
	Scheme      string
	Host        string
	Path        string
	Query       url.Values
	Headers     http.Header
	HeaderOrder []string
	Body        string
	ContentType string
}

// ParseRawRequest parses a wire-format HTTP/1.x request string into a
// mutable ParsedRequest.
func ParseRawRequest(rawReq, scheme string) (*ParsedRequest, error) {
	rawReq = strings.TrimSpace(rawReq)
	if rawReq == "" {
		return nil, fmt.Errorf("empty raw request")
	}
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

	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		return nil, fmt.Errorf("read raw request: %w", err)
	}
	defer req.Body.Close()

	if scheme == "" {
		scheme = "https"
	}
	if req.Host == "" {
		return nil, fmt.Errorf("raw request missing Host header")
	}

	rawURI := req.RequestURI
	if strings.HasPrefix(rawURI, "http://") || strings.HasPrefix(rawURI, "https://") {
		if u, uerr := url.Parse(rawURI); uerr == nil {
			if u.Scheme != "" {
				scheme = u.Scheme
			}
			rawURI = u.RequestURI()
		}
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, fmt.Errorf("parse request URI: %w", err)
	}

	var order []string
	for k := range req.Header {
		order = append(order, k)
	}

	return &ParsedRequest{
		Method:      req.Method,
		Scheme:      scheme,
		Host:        req.Host,
		Path:        u.Path,
		Query:       u.Query(),
		Headers:     req.Header.Clone(),
		HeaderOrder: order,
		Body:        body,
		ContentType: strings.ToLower(req.Header.Get("Content-Type")),
	}, nil
}

// ExtractInsertionPoints enumerates all testable input locations inside req.
func ExtractInsertionPoints(req *ParsedRequest) []InsertionPoint {
	if req == nil {
		return nil
	}
	var pts []InsertionPoint

	// 1. Query parameters
	for k, vals := range req.Query {
		v := ""
		if len(vals) > 0 {
			v = vals[0]
		}
		pts = append(pts, InsertionPoint{Kind: "query", Name: k, Value: v})
	}

	// 2. Non-empty path segments (skip common static prefixes like "api", "v1")
	segs := strings.Split(strings.Trim(req.Path, "/"), "/")
	for i, seg := range segs {
		if seg == "" || seg == "api" || (strings.HasPrefix(seg, "v") && len(seg) <= 3) {
			continue
		}
		pts = append(pts, InsertionPoint{Kind: "path", Name: fmt.Sprintf("path[%d]", i), Value: seg, Index: i})
	}

	// 3. Form-urlencoded body parameters
	if strings.Contains(req.ContentType, "application/x-www-form-urlencoded") && strings.TrimSpace(req.Body) != "" {
		if vals, err := url.ParseQuery(req.Body); err == nil {
			for k, vs := range vals {
				v := ""
				if len(vs) > 0 {
					v = vs[0]
				}
				pts = append(pts, InsertionPoint{Kind: "form", Name: k, Value: v})
			}
		}
	}

	// 4. JSON body leaf values (recursive dot-paths)
	if (strings.Contains(req.ContentType, "application/json") || strings.HasPrefix(strings.TrimSpace(req.Body), "{")) && strings.TrimSpace(req.Body) != "" {
		var obj interface{}
		if err := json.Unmarshal([]byte(req.Body), &obj); err == nil {
			collectJSONInsertionPoints("", obj, &pts)
		}
	}

	// 5. Cookies
	if rawCookie := req.Headers.Get("Cookie"); rawCookie != "" {
		for _, pair := range strings.Split(rawCookie, ";") {
			pair = strings.TrimSpace(pair)
			if eq := strings.IndexByte(pair, '='); eq > 0 {
				pts = append(pts, InsertionPoint{
					Kind:  "cookie",
					Name:  strings.TrimSpace(pair[:eq]),
					Value: strings.TrimSpace(pair[eq+1:]),
				})
			}
		}
	}

	// 6. Selected injectable headers (custom X-* headers, Referer, User-Agent)
	for k, vals := range req.Headers {
		kl := strings.ToLower(k)
		if kl == "referer" || kl == "user-agent" || strings.HasPrefix(kl, "x-") {
			v := ""
			if len(vals) > 0 {
				v = vals[0]
			}
			pts = append(pts, InsertionPoint{Kind: "header", Name: k, Value: v})
		}
	}

	return pts
}

func collectJSONInsertionPoints(prefix string, node interface{}, out *[]InsertionPoint) {
	switch v := node.(type) {
	case map[string]interface{}:
		for k, child := range v {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			collectJSONInsertionPoints(p, child, out)
		}
	case string:
		if prefix != "" {
			*out = append(*out, InsertionPoint{Kind: "json", Name: prefix, Value: v})
		}
	case float64:
		if prefix != "" {
			*out = append(*out, InsertionPoint{Kind: "json", Name: prefix, Value: fmt.Sprintf("%g", v)})
		}
	}
}

func setJSONPath(node interface{}, path []string, value string) bool {
	if len(path) == 0 {
		return false
	}
	m, ok := node.(map[string]interface{})
	if !ok {
		return false
	}
	if len(path) == 1 {
		if _, exists := m[path[0]]; !exists {
			return false
		}
		m[path[0]] = value
		return true
	}
	return setJSONPath(m[path[0]], path[1:], value)
}

// MutateInsertionPoint builds an executable *http.Request and its exact
// wire-format rawRequest string with ip replaced by payload.
func MutateInsertionPoint(ctx context.Context, base *ParsedRequest, ip InsertionPoint, payload string) (*http.Request, string, error) {
	path := base.Path
	query := url.Values{}
	for k, vs := range base.Query {
		query[k] = append([]string(nil), vs...)
	}
	headers := base.Headers.Clone()
	body := base.Body

	switch ip.Kind {
	case "query":
		query.Set(ip.Name, payload)
	case "path":
		segs := strings.Split(strings.Trim(path, "/"), "/")
		if ip.Index >= 0 && ip.Index < len(segs) {
			segs[ip.Index] = url.PathEscape(payload)
			path = "/" + strings.Join(segs, "/")
		}
	case "form":
		vals, _ := url.ParseQuery(body)
		vals.Set(ip.Name, payload)
		body = vals.Encode()
	case "json":
		var obj interface{}
		if err := json.Unmarshal([]byte(body), &obj); err != nil {
			return nil, "", err
		}
		setJSONPath(obj, strings.Split(ip.Name, "."), payload)
		enc, err := json.Marshal(obj)
		if err != nil {
			return nil, "", err
		}
		body = string(enc)
	case "cookie":
		var rebuilt []string
		for _, pair := range strings.Split(headers.Get("Cookie"), ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			if eq := strings.IndexByte(pair, '='); eq > 0 && strings.TrimSpace(pair[:eq]) == ip.Name {
				rebuilt = append(rebuilt, ip.Name+"="+payload)
			} else {
				rebuilt = append(rebuilt, pair)
			}
		}
		headers.Set("Cookie", strings.Join(rebuilt, "; "))
	case "header":
		headers.Set(ip.Name, payload)
	}

	reqURI := path
	if reqURI == "" {
		reqURI = "/"
	}
	if encoded := query.Encode(); encoded != "" {
		reqURI += "?" + encoded
	}

	fullURL := base.Scheme + "://" + base.Host + reqURI
	httpReq, err := http.NewRequestWithContext(ctx, base.Method, fullURL, bytes.NewBufferString(body))
	if err != nil {
		return nil, "", err
	}
	for k, vals := range headers {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	httpReq.Host = base.Host

	var wire strings.Builder
	fmt.Fprintf(&wire, "%s %s HTTP/1.1\r\n", base.Method, reqURI)
	fmt.Fprintf(&wire, "Host: %s\r\n", base.Host)
	for k, vals := range httpReq.Header {
		for _, v := range vals {
			fmt.Fprintf(&wire, "%s: %s\r\n", k, v)
		}
	}
	if len(body) > 0 {
		fmt.Fprintf(&wire, "Content-Length: %d\r\n", len(body))
	}
	wire.WriteString("\r\n")
	wire.WriteString(body)

	return httpReq, wire.String(), nil
}

var sqlErrorIndicators = []string{
	"you have an error in your sql syntax",
	"unclosed quotation mark after the character string",
	"quoted string not properly terminated",
	"pg_query()",
	"sqlite3::",
	"syntax error at or near",
	"ora-01756",
	"sqlstate[42000]",
}

// ScanRawRequest performs insertion-point-aware active scanning on a captured
// raw HTTP request (preserving method, content-type, cookies, and auth headers).
// Every finding includes the exact triggering RawRequest, RawResponse, Parameter,
// Payload, and Evidence so it can be re-verified in 1 click.
func (s *Scanner) ScanRawRequest(ctx context.Context, rawReq string, scheme string) ([]Finding, error) {
	parsed, err := ParseRawRequest(rawReq, scheme)
	if err != nil {
		return nil, err
	}
	points := ExtractInsertionPoints(parsed)
	if len(points) == 0 {
		return nil, nil
	}

	client := s.client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	// Capture clean baseline response to suppress pre-existing error strings.
	baseReq, _, err := MutateInsertionPoint(ctx, parsed, InsertionPoint{Kind: "none"}, "")
	if err != nil {
		return nil, err
	}
	baseResp, err := client.Do(baseReq)
	var baseBodyLower string
	if err == nil && baseResp != nil {
		b, _ := io.ReadAll(io.LimitReader(baseResp.Body, 256<<10))
		_ = baseResp.Body.Close()
		baseBodyLower = strings.ToLower(string(b))
	}

	targetURL := parsed.Scheme + "://" + parsed.Host + parsed.Path
	var findings []Finding
	seen := make(map[string]bool)

	addFinding := func(f Finding) {
		key := f.CheckName + "|" + f.Parameter
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, f)
	}

	doProbe := func(ip InsertionPoint, payload string) (string, string, int, error) {
		req, wireReq, merr := MutateInsertionPoint(ctx, parsed, ip, payload)
		if merr != nil {
			return "", "", 0, merr
		}
		resp, rerr := client.Do(req)
		if rerr != nil {
			return "", "", 0, rerr
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		_ = resp.Body.Close()
		return wireReq, formatRawResponse(resp, b), resp.StatusCode, nil
	}

	for _, ip := range points {
		if ctx.Err() != nil {
			break
		}
		paramLabel := ip.Kind + ":" + ip.Name

		// 1. SQL syntax-error differential probe (single quote vs benign baseline).
		sqPayload := ip.Value + "'"
		if wireReq, rawResp, status, perr := doProbe(ip, sqPayload); perr == nil {
			respLower := strings.ToLower(rawResp)
			for _, sig := range sqlErrorIndicators {
				if strings.Contains(respLower, sig) && !strings.Contains(baseBodyLower, sig) {
					addFinding(Finding{
						CheckName:   "insertion-sqli-error",
						Severity:    SeverityHigh,
						Confidence:  ConfidenceHigh,
						URL:         targetURL,
						Host:        parsed.Host,
						Path:        parsed.Path,
						Parameter:   paramLabel,
						Payload:     sqPayload,
						Evidence:    sig,
						RawRequest:  wireReq,
						RawResponse: rawResp,
						Description: fmt.Sprintf("Database syntax error triggered via %s insertion point (HTTP %d).", paramLabel, status),
						Remediation: "Use parameterized queries / prepared statements for all untrusted input.",
					})
					break
				}
			}
		}

		// 2. Server-Side Template Injection (SSTI) arithmetic canary probe (191*193 = 36863).
		sstiPayload := "{{191*193}}"
		if wireReq, rawResp, _, perr := doProbe(ip, sstiPayload); perr == nil {
			if strings.Contains(rawResp, "36863") && !strings.Contains(baseBodyLower, "36863") {
				addFinding(Finding{
					CheckName:   "insertion-ssti",
					Severity:    SeverityCritical,
					Confidence:  ConfidenceHigh,
					URL:         targetURL,
					Host:        parsed.Host,
					Path:        parsed.Path,
					Parameter:   paramLabel,
					Payload:     sstiPayload,
					Evidence:    "36863",
					RawRequest:  wireReq,
					RawResponse: rawResp,
					Description: fmt.Sprintf("Server-side template expression evaluated via %s insertion point.", paramLabel),
					Remediation: "Never pass untrusted input into template compilation; use sandboxed logic-less templates.",
				})
			}
		}

		// 3. Unescaped HTML reflection canary probe (checks if angle brackets + quotes reflect raw in HTML).
		canary := "pry7x<'canary>"
		if wireReq, rawResp, _, perr := doProbe(ip, canary); perr == nil {
			if strings.Contains(strings.ToLower(rawResp), "content-type: text/html") &&
				strings.Contains(rawResp, canary) &&
				!strings.Contains(baseBodyLower, "pry7x") {
				addFinding(Finding{
					CheckName:   "insertion-html-reflection",
					Severity:    SeverityHigh,
					Confidence:  ConfidenceHigh,
					URL:         targetURL,
					Host:        parsed.Host,
					Path:        parsed.Path,
					Parameter:   paramLabel,
					Payload:     canary,
					Evidence:    canary,
					RawRequest:  wireReq,
					RawResponse: rawResp,
					Description: fmt.Sprintf("Unencoded HTML metacharacters reflected in text/html response via %s insertion point.", paramLabel),
					Remediation: "Apply context-aware HTML output encoding and enforce a strict Content-Security-Policy.",
				})
			}
		}
	}

	return findings, nil
}
