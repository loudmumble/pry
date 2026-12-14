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
	"strconv"
	"strings"
	"time"
)

// JSONPathStep identifies one step in a JSON traversal (either an object key
// or an array element index), keeping literal keys containing "." distinct from
// nested traversal syntax.
type JSONPathStep struct {
	Key     string `json:"key,omitempty"`
	Index   int    `json:"index,omitempty"`
	IsIndex bool   `json:"is_index,omitempty"`
}

// InsertionPoint identifies one injectable input location inside a captured
// HTTP request (query param, path segment, form field, JSON leaf, cookie, or header).
type InsertionPoint struct {
	Kind     string         `json:"kind"`                // query | path | form | json | cookie | header
	Name     string         `json:"name"`                // display name or JSON path label
	Value    string         `json:"value"`               // original value
	Index    int            `json:"index"`               // segment index (for path)
	JSONPath []JSONPathStep `json:"json_path,omitempty"` // structured path for JSON mutation
}

// ParsedRequest holds a structured representation of a raw HTTP/1.x request
// suitable for targeted insertion-point mutation and wire re-serialization.
type ParsedRequest struct {
	Method      string
	Scheme      string
	Host        string
	Path        string
	EscapedPath string
	Query       url.Values
	Headers     http.Header
	HeaderOrder []string
	Body        string
	ContentType string
}

// ParseRawRequest parses a wire-format HTTP/1.x request string into a mutable
// ParsedRequest without trimming trailing body whitespace and decoding chunked
// transfer-encoded bodies into plain entity bytes.
func ParseRawRequest(rawReq, scheme string) (*ParsedRequest, error) {
	if strings.TrimSpace(rawReq) == "" {
		return nil, fmt.Errorf("empty raw request")
	}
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

	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	if err != nil {
		return nil, fmt.Errorf("read raw request: %w", err)
	}

	// Decode chunked transfer-encoded bodies via req.Body so chunk framing is
	// never treated as application data; otherwise preserve exact raw body bytes.
	entityBody := body
	if isChunkedTransfer(req.TransferEncoding) {
		decoded, derr := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if derr != nil {
			return nil, fmt.Errorf("decode chunked request body: %w", derr)
		}
		entityBody = string(decoded)
	} else {
		_ = req.Body.Close()
	}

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

	headers := req.Header.Clone()
	headers.Del("Transfer-Encoding")
	var order []string
	for k := range headers {
		order = append(order, k)
	}

	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}

	return &ParsedRequest{
		Method:      req.Method,
		Scheme:      scheme,
		Host:        req.Host,
		Path:        u.Path,
		EscapedPath: escapedPath,
		Query:       u.Query(),
		Headers:     headers,
		HeaderOrder: order,
		Body:        entityBody,
		ContentType: strings.ToLower(headers.Get("Content-Type")),
	}, nil
}

func decodeJSONWithNumbers(raw string) (interface{}, error) {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj interface{}
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	return obj, nil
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

	// 2. Non-empty escaped path segments (skip common static prefixes like "api", "v1")
	ep := req.EscapedPath
	if ep == "" {
		ep = req.Path
	}
	segs := strings.Split(strings.Trim(ep, "/"), "/")
	for i, seg := range segs {
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			decoded = seg
		}
		if decoded == "" || decoded == "api" || (strings.HasPrefix(decoded, "v") && len(decoded) <= 3) {
			continue
		}
		pts = append(pts, InsertionPoint{Kind: "path", Name: fmt.Sprintf("path[%d]", i), Value: decoded, Index: i})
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

	// 4. JSON body leaf values (recursive objects AND arrays, preserving json.Number)
	trimmedBody := strings.TrimSpace(req.Body)
	if (strings.Contains(req.ContentType, "application/json") || strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[")) && trimmedBody != "" {
		if obj, err := decodeJSONWithNumbers(req.Body); err == nil {
			collectJSONInsertionPoints(nil, obj, &pts)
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

func formatJSONPathLabel(steps []JSONPathStep) string {
	var b strings.Builder
	for i, s := range steps {
		if s.IsIndex {
			b.WriteString("[")
			b.WriteString(strconv.Itoa(s.Index))
			b.WriteString("]")
		} else {
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.Key)
		}
	}
	return b.String()
}

func collectJSONInsertionPoints(path []JSONPathStep, node interface{}, out *[]InsertionPoint) {
	switch v := node.(type) {
	case map[string]interface{}:
		for k, child := range v {
			next := make([]JSONPathStep, len(path)+1)
			copy(next, path)
			next[len(path)] = JSONPathStep{Key: k}
			collectJSONInsertionPoints(next, child, out)
		}
	case []interface{}:
		for i, child := range v {
			next := make([]JSONPathStep, len(path)+1)
			copy(next, path)
			next[len(path)] = JSONPathStep{Index: i, IsIndex: true}
			collectJSONInsertionPoints(next, child, out)
		}
	case string:
		if len(path) > 0 {
			*out = append(*out, InsertionPoint{
				Kind:     "json",
				Name:     formatJSONPathLabel(path),
				Value:    v,
				JSONPath: path,
			})
		}
	case json.Number:
		if len(path) > 0 {
			*out = append(*out, InsertionPoint{
				Kind:     "json",
				Name:     formatJSONPathLabel(path),
				Value:    v.String(),
				JSONPath: path,
			})
		}
	}
}

func setJSONPathSteps(node interface{}, steps []JSONPathStep, value string) bool {
	if len(steps) == 0 {
		return false
	}
	step := steps[0]
	if step.IsIndex {
		arr, ok := node.([]interface{})
		if !ok || step.Index < 0 || step.Index >= len(arr) {
			return false
		}
		if len(steps) == 1 {
			arr[step.Index] = value
			return true
		}
		return setJSONPathSteps(arr[step.Index], steps[1:], value)
	}
	m, ok := node.(map[string]interface{})
	if !ok {
		return false
	}
	if len(steps) == 1 {
		if _, exists := m[step.Key]; !exists {
			return false
		}
		m[step.Key] = value
		return true
	}
	return setJSONPathSteps(m[step.Key], steps[1:], value)
}

// MutateInsertionPoint builds an executable *http.Request and its exact
// wire-format rawRequest string with ip replaced by payload.
func MutateInsertionPoint(ctx context.Context, base *ParsedRequest, ip InsertionPoint, payload string) (*http.Request, string, error) {
	escapedPath := base.EscapedPath
	if escapedPath == "" {
		escapedPath = base.Path
	}
	if escapedPath == "" {
		escapedPath = "/"
	}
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
		segs := strings.Split(strings.Trim(escapedPath, "/"), "/")
		if ip.Index >= 0 && ip.Index < len(segs) {
			segs[ip.Index] = url.PathEscape(payload)
			escapedPath = "/" + strings.Join(segs, "/")
		}
	case "form":
		vals, _ := url.ParseQuery(body)
		vals.Set(ip.Name, payload)
		body = vals.Encode()
	case "json":
		obj, err := decodeJSONWithNumbers(body)
		if err != nil {
			return nil, "", err
		}
		steps := ip.JSONPath
		if len(steps) == 0 && ip.Name != "" {
			for _, part := range strings.Split(ip.Name, ".") {
				steps = append(steps, JSONPathStep{Key: part})
			}
		}
		if !setJSONPathSteps(obj, steps, payload) {
			return nil, "", fmt.Errorf("json insertion point %q not found", ip.Name)
		}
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

	reqURI := escapedPath
	if !strings.HasPrefix(reqURI, "/") {
		reqURI = "/" + reqURI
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
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Transfer-Encoding") {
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

type probeResponse struct {
	wireReq     string
	rawResp     string
	body        string
	contentType string
	statusCode  int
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
	if err != nil {
		return nil, fmt.Errorf("baseline request failed: %w", err)
	}
	var baseBodyLower string
	if baseResp != nil {
		b, _ := io.ReadAll(io.LimitReader(baseResp.Body, 256<<10))
		_ = baseResp.Body.Close()
		baseBodyLower = strings.ToLower(string(b))
	}

	targetURL := parsed.Scheme + "://" + parsed.Host + parsed.EscapedPath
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

	succeededProbes := 0
	var lastProbeErr error

	doProbe := func(ip InsertionPoint, payload string) (probeResponse, error) {
		req, wireReq, merr := MutateInsertionPoint(ctx, parsed, ip, payload)
		if merr != nil {
			lastProbeErr = merr
			return probeResponse{}, merr
		}
		resp, rerr := client.Do(req)
		if rerr != nil {
			lastProbeErr = rerr
			return probeResponse{}, rerr
		}
		succeededProbes++
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		_ = resp.Body.Close()
		return probeResponse{
			wireReq:     wireReq,
			rawResp:     formatRawResponse(resp, b),
			body:        string(b),
			contentType: strings.ToLower(resp.Header.Get("Content-Type")),
			statusCode:  resp.StatusCode,
		}, nil
	}

	for _, ip := range points {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		paramLabel := ip.Kind + ":" + ip.Name

		// 1. SQL syntax-error differential probe (single quote vs benign baseline).
		sqPayload := ip.Value + "'"
		if pr, perr := doProbe(ip, sqPayload); perr == nil {
			bodyLower := strings.ToLower(pr.body)
			for _, sig := range sqlErrorIndicators {
				if strings.Contains(bodyLower, sig) && !strings.Contains(baseBodyLower, sig) {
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
						RawRequest:  pr.wireReq,
						RawResponse: pr.rawResp,
						Description: fmt.Sprintf("Database syntax error triggered via %s insertion point (HTTP %d).", paramLabel, pr.statusCode),
						Remediation: "Use parameterized queries / prepared statements for all untrusted input.",
					})
					break
				}
			}
		}

		// 2. Server-Side Template Injection (SSTI) arithmetic canary probe (191*193 = 36863).
		sstiPayload := "{{191*193}}"
		if pr, perr := doProbe(ip, sstiPayload); perr == nil {
			if strings.Contains(pr.body, "36863") && !strings.Contains(baseBodyLower, "36863") {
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
					RawRequest:  pr.wireReq,
					RawResponse: pr.rawResp,
					Description: fmt.Sprintf("Server-side template expression evaluated via %s insertion point.", paramLabel),
					Remediation: "Never pass untrusted input into template compilation; use sandboxed logic-less templates.",
				})
			}
		}

		// 3. Unescaped HTML reflection canary probe (checks response body only, not headers).
		canary := "pry7x<'canary>"
		if pr, perr := doProbe(ip, canary); perr == nil {
			if strings.Contains(pr.contentType, "text/html") &&
				strings.Contains(pr.body, canary) &&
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
					RawRequest:  pr.wireReq,
					RawResponse: pr.rawResp,
					Description: fmt.Sprintf("Unencoded HTML metacharacters reflected in text/html response body via %s insertion point.", paramLabel),
					Remediation: "Apply context-aware HTML output encoding and enforce a strict Content-Security-Policy.",
				})
			}
		}
	}

	if succeededProbes == 0 && lastProbeErr != nil {
		return findings, fmt.Errorf("all insertion-point probes failed: %w", lastProbeErr)
	}

	return findings, nil
}
