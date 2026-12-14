package bountyagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/scanner"
)

// CritiqueResult holds the outcome of an independent reproduction attempt.
type CritiqueResult struct {
	Reproduced bool   `json:"reproduced"`
	Evidence   string `json:"evidence"`
	Notes      string `json:"notes"`
	// AIReviewed is true only when a model actually answered the review.
	AIReviewed bool `json:"ai_reviewed"`
	// AISkipped says why no model reviewed the finding.
	AISkipped string `json:"ai_skipped,omitempty"`
}

func (a *BountyAgent) critiqueFinding(ctx context.Context, f scanner.Finding, inScope ...func(string) bool) CritiqueResult {
	if f.URL == "" {
		return CritiqueResult{Notes: "no URL to reproduce"}
	}
	var scopeFn func(string) bool
	if len(inScope) > 0 {
		scopeFn = inScope[0]
	}

	// HTTP reproduction: rebuild the original request faithfully
	httpReproduced, httpEvidence := a.critiqueHTTP(ctx, f, scopeFn)

	// AI critique: independent analysis using a different model family
	aiReproduced, aiEvidence, aiReviewed := a.critiqueAI(ctx, f)

	// Both must confirm when AI is available (Carlini: independent reproduction)
	reproduced := httpReproduced
	if a.config.CritiqueEnabled && a.aiRegistry != nil {
		reproduced = httpReproduced && aiReproduced
	}

	result := CritiqueResult{
		Reproduced: reproduced,
		Evidence:   httpEvidence + " | " + aiEvidence,
		Notes:      fmt.Sprintf("HTTP: %v, AI: %v", httpReproduced, aiReproduced),
		AIReviewed: aiReviewed,
	}
	if !aiReviewed {
		result.AISkipped = aiEvidence
		result.Notes = fmt.Sprintf("HTTP: %v, AI: not reviewed", httpReproduced)
	}
	return result
}

func (a *BountyAgent) critiqueHTTP(ctx context.Context, f scanner.Finding, inScope func(string) bool) (bool, string) {
	if inScope != nil && !inScope(f.URL) {
		return false, fmt.Sprintf("URL %s is out of scope", f.URL)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Jar:     nil,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			if inScope != nil && !inScope(req.URL.String()) {
				return fmt.Errorf("redirect to %s blocked (out of scope)", req.URL.String())
			}
			return nil
		},
	}

	method := "GET"
	var bodyReader io.Reader

	if f.RawRequest != "" {
		parsedMethod, _, bodyStr := parseRawRequestFull(f.RawRequest)
		if parsedMethod != "" {
			method = parsedMethod
		}
		if bodyStr != "" {
			bodyReader = strings.NewReader(bodyStr)
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, f.URL, bodyReader)
	if err != nil {
		return false, fmt.Sprintf("failed to build request: %v", err)
	}

	// Reconstruct headers from RawRequest
	if f.RawRequest != "" {
		_, headers, _ := parseRawRequestFull(f.RawRequest)
		for k, v := range headers {
			if k != "Host" {
				req.Header.Set(k, v)
			}
		}
	}

	// Apply the payload if it's not already in the URL
	if f.Payload != "" && !strings.Contains(f.URL, f.Payload) {
		if f.Parameter != "" {
			q := req.URL.Query()
			q.Set(f.Parameter, f.Payload)
			req.URL.RawQuery = q.Encode()
		}
	}

	// Set content-type for body requests
	if bodyReader != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Sprintf("request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	bodyStr := string(body)

	// Multi-strategy evidence detection
	reproduced := false
	var matches []string

	// Strategy 1: Payload reflection (XSS, SSTI, injection)
	if f.Payload != "" {
		// Check raw payload
		if strings.Contains(bodyStr, f.Payload) {
			matches = append(matches, "payload_reflected")
			reproduced = true
		}
		// Check HTML-encoded variants
		encoded := htmlEncode(f.Payload)
		if encoded != f.Payload && strings.Contains(bodyStr, encoded) {
			matches = append(matches, "payload_html_encoded")
			reproduced = true
		}
		// Check URL-encoded variants
		urlEncoded := urlEncode(f.Payload)
		if urlEncoded != f.Payload && strings.Contains(bodyStr, urlEncoded) {
			matches = append(matches, "payload_url_encoded")
			reproduced = true
		}
	}

	// Strategy 2: Evidence markers in response
	if f.Evidence != "" && strings.Contains(bodyStr, f.Evidence) {
		matches = append(matches, "evidence_marker_found")
		reproduced = true
	}

	// Strategy 3: Error-based detection (SQLi error messages, stack traces)
	if isErrorBasedFinding(f.CheckName) {
		if hasErrorIndicators(bodyStr) {
			matches = append(matches, "error_based_confirmation")
			reproduced = true
		}
	}

	// Strategy 4: Status code change (auth bypass, 403→200)
	if isStatusBasedFinding(f.CheckName) {
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			matches = append(matches, "status_code_indicates_access")
			reproduced = true
		}
	}

	// Strategy 5: Response length anomaly (information disclosure, IDOR)
	if isLengthBasedFinding(f.CheckName) {
		if len(bodyStr) > 200 {
			matches = append(matches, "response_body_present")
			reproduced = true
		}
	}

	if reproduced {
		return true, fmt.Sprintf("HTTP reproduced (HTTP %d, %d bytes). Checks: %s",
			resp.StatusCode, len(body), strings.Join(matches, ", "))
	}
	return false, fmt.Sprintf("HTTP not reproduced (HTTP %d, %d bytes). No evidence markers.",
		resp.StatusCode, len(body))
}

// critiqueAI asks the critique model for a verdict. reviewed is false when no
// model answered; the finding then passes on the HTTP reproduction alone.
func (a *BountyAgent) critiqueAI(ctx context.Context, f scanner.Finding) (passed bool, evidence string, reviewed bool) {
	if a.aiRegistry == nil {
		return true, "AI critique not available", false
	}

	critiqueProvider := a.config.RoleProvider("critique")
	critiqueModel := a.config.RoleModel("critique")

	provider := a.aiRegistry.Get(critiqueProvider)
	if provider == nil {
		return true, "AI critique provider not available", false
	}

	findingJSON, _ := json.Marshal(map[string]interface{}{
		"check_name":  f.CheckName,
		"severity":    f.Severity,
		"url":         f.URL,
		"parameter":   f.Parameter,
		"payload":     f.Payload,
		"evidence":    f.Evidence,
		"description": f.Description,
	})

	prompt := fmt.Sprintf(`You are an independent security researcher reviewing a vulnerability finding.
Your task is to determine if this finding is a TRUE POSITIVE or FALSE POSITIVE.

Finding details:
%s

Consider:
1. Is the vulnerability class consistent with the evidence?
2. Could this be a false positive (e.g., reflected payload in error message, not actual execution)?
3. Is the severity appropriate?
4. What would you need to see to confirm this is real?

Respond with your analysis. Start with "TRUE POSITIVE" or "FALSE POSITIVE" followed by your reasoning.`, string(findingJSON))

	var responseText strings.Builder
	err := provider.Chat(ctx, []ai.Message{
		{Role: "system", Content: "You are an independent security researcher. Analyze vulnerability findings and determine if they are true or false positives. Be critical and skeptical."},
		{Role: "user", Content: prompt},
	}, critiqueModel, func(chunk ai.StreamChunk) {
		if chunk.Content != "" {
			responseText.WriteString(chunk.Content)
		}
	})

	if err != nil {
		return true, fmt.Sprintf("AI critique error: %v", err), false
	}

	summary := responseText.String()
	if summary == "" {
		return true, "AI critique returned empty response", false
	}

	if !critiqueVerdict(summary) {
		return false, "AI critique (model: " + critiqueModel + "): " + truncate(stripThinking(summary), 300), true
	}

	return true, "AI critique confirmed (model: " + critiqueModel + "): " + truncate(stripThinking(summary), 300), true
}

var thinkBlockRe = regexp.MustCompile(`(?is)<think(?:ing)?>.*?</think(?:ing)?>`)

// stripThinking removes reasoning blocks that some local models emit before
// their answer.
func stripThinking(s string) string {
	return strings.TrimSpace(thinkBlockRe.ReplaceAllString(s, ""))
}

// critiqueVerdict reads the reviewer's verdict. The model is told to open with
// "TRUE POSITIVE" or "FALSE POSITIVE", so the verdict is whichever of the two
// comes first — a true-positive answer that goes on to explain why the finding
// is "not a false positive" must not be read as a rejection. Answers that give
// neither phrase are rejected only when they clearly say the finding does not
// hold up.
func critiqueVerdict(response string) bool {
	lower := strings.ToLower(stripThinking(response))
	truePos := strings.Index(lower, "true positive")
	falsePos := strings.Index(lower, "false positive")
	switch {
	case truePos >= 0 && (falsePos < 0 || truePos < falsePos):
		return true
	case falsePos >= 0:
		return false
	}
	for _, phrase := range []string{"not reproducible", "cannot confirm", "insufficient evidence", "likely false"} {
		if strings.Contains(lower, phrase) {
			return false
		}
	}
	return true
}

func parseRawRequestFull(raw string) (method string, headers map[string]string, body string) {
	headers = make(map[string]string)
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 {
		return "GET", headers, ""
	}

	parts := strings.Fields(lines[0])
	if len(parts) >= 1 {
		method = parts[0]
	}

	bodyIdx := -1
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			bodyIdx = i + 1
			break
		}
		if idx := strings.Index(line, ":"); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			val := strings.TrimSpace(line[idx+1:])
			headers[key] = val
		}
	}

	if bodyIdx > 0 && bodyIdx < len(lines) {
		body = strings.Join(lines[bodyIdx:], "\n")
	}

	return method, headers, body
}

func isErrorBasedFinding(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "sqli") || strings.Contains(name, "sql") ||
		strings.Contains(name, "error") || strings.Contains(name, "stack")
}

func hasErrorIndicators(body string) bool {
	lower := strings.ToLower(body)
	errorPatterns := []string{
		"syntax error", "sql syntax", "mysql", "postgresql", "oracle error",
		"stack trace", "traceback", "exception", "fatal error",
		"undefined variable", "unterminated", "parse error",
	}
	for _, p := range errorPatterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func isStatusBasedFinding(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "auth") || strings.Contains(name, "bypass") ||
		strings.Contains(name, "forbidden") || strings.Contains(name, "403") ||
		strings.Contains(name, "access")
}

func isLengthBasedFinding(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "idor") || strings.Contains(name, "info") ||
		strings.Contains(name, "disclosure") || strings.Contains(name, "leak")
}

func htmlEncode(s string) string {
	replacements := map[string]string{
		"<":  "&lt;",
		">":  "&gt;",
		"&":  "&amp;",
		"'":  "&#x27;",
		"\"": "&quot;",
	}
	result := s
	for old, new := range replacements {
		result = strings.ReplaceAll(result, old, new)
	}
	return result
}

func urlEncode(s string) string {
	var buf bytes.Buffer
	for _, r := range s {
		if r > 127 || r == ' ' || r == '<' || r == '>' || r == '#' || r == '%' {
			buf.WriteString(fmt.Sprintf("%%%02X", r))
		} else {
			buf.WriteRune(r)
		}
	}
	return buf.String()
}
