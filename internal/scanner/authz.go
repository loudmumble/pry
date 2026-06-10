package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AuthzTester performs BOLA/Broken Object Level Authorization testing by
// replaying captured requests with different authentication contexts and
// comparing responses.
type AuthzTester struct {
	UserAAuth AuthConfig // High-privilege user
	UserBAuth AuthConfig // Low-privilege user
	Scope     []string   // URL patterns to test (if empty, test all)

	// Threshold is the body similarity ratio (0.0-1.0) above which a
	// response is considered equivalent. Default: 0.80
	Threshold float64

	// Timeout per request. Default: 30s.
	Timeout time.Duration

	// Concurrency controls how many requests are tested in parallel.
	// Default: 5.
	Concurrency int
}

// AuthzResult records the outcome of replaying a single request with
// different auth contexts.
type AuthzResult struct {
	URL          string  `json:"url"`
	Method       string  `json:"method"`
	UserAStatus  int     `json:"user_a_status"`
	UserBStatus  int     `json:"user_b_status"`
	NoAuthStatus int     `json:"no_auth_status"`
	BodyMatch    float64 `json:"body_match"` // 0.0-1.0 similarity between UserA and UserB bodies
	IsVulnerable bool    `json:"is_vulnerable"`
	Reason       string  `json:"reason,omitempty"`
}

// Test replays each request with User A auth, User B auth, and no auth,
// then compares the results to detect BOLA and missing-auth vulnerabilities.
func (t *AuthzTester) Test(ctx context.Context, requests []*http.Request) ([]AuthzResult, error) {
	if len(requests) == 0 {
		return nil, nil
	}

	threshold := t.Threshold
	if threshold <= 0 {
		threshold = 0.80
	}

	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	concurrency := t.Concurrency
	if concurrency <= 0 {
		concurrency = 5
	}

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	}

	// Build three clients: UserA, UserB, NoAuth
	clientA := &http.Client{
		Timeout:   timeout,
		Transport: &authTransport{base: transport, headers: t.UserAAuth.Headers},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	clientB := &http.Client{
		Timeout:   timeout,
		Transport: &authTransport{base: transport, headers: t.UserBAuth.Headers},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	clientNoAuth := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Filter by scope if patterns are set.
	filtered := requests
	if len(t.Scope) > 0 {
		filtered = make([]*http.Request, 0, len(requests))
		for _, req := range requests {
			u := req.URL.String()
			for _, pattern := range t.Scope {
				if strings.Contains(u, pattern) {
					filtered = append(filtered, req)
					break
				}
			}
		}
	}

	results := make([]AuthzResult, len(filtered))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, req := range filtered {
		select {
		case <-ctx.Done():
			return results[:i], ctx.Err()
		default:
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, origReq *http.Request) {
			defer wg.Done()
			defer func() { <-sem }()

			result := AuthzResult{
				URL:    origReq.URL.String(),
				Method: origReq.Method,
			}

			// 1. Replay with User A auth
			statusA, bodyA, errA := t.replay(ctx, clientA, origReq)
			if errA != nil {
				result.Reason = fmt.Sprintf("user_a error: %v", errA)
				results[idx] = result
				return
			}
			result.UserAStatus = statusA

			// 2. Replay with User B auth
			statusB, bodyB, errB := t.replay(ctx, clientB, origReq)
			if errB != nil {
				result.Reason = fmt.Sprintf("user_b error: %v", errB)
				results[idx] = result
				return
			}
			result.UserBStatus = statusB

			// 3. Replay with no auth
			statusNoAuth, bodyNoAuth, errNoAuth := t.replay(ctx, clientNoAuth, origReq)
			if errNoAuth != nil {
				result.Reason = fmt.Sprintf("no_auth error: %v", errNoAuth)
				results[idx] = result
				return
			}
			result.NoAuthStatus = statusNoAuth

			// 4. Compute body similarity between User A and User B
			result.BodyMatch = bodySimilarity(bodyA, bodyB)

			// 5. Determine vulnerability.
			// Skip paths that are expected to be public (health, static assets, etc.)
			rawPath := strings.ToLower(origReq.URL.Path)
			publicPaths := []string{
				"/health", "/ping", "/status", "/metrics", "/ready", "/live",
				"/favicon", "/robots.txt", "/sitemap", "/static/", "/assets/",
				"/public/", "/.well-known/",
			}
			isPublicPath := false
			for _, p := range publicPaths {
				if strings.Contains(rawPath, p) {
					isPublicPath = true
					break
				}
			}

			if !isPublicPath && statusNoAuth == statusA && statusA >= 200 && statusA < 300 &&
				bodySimilarity(bodyA, bodyNoAuth) > threshold {
				// No-auth body is functionally equivalent to authenticated body — real auth bypass.
				result.IsVulnerable = true
				result.Reason = "missing auth: no-auth response is functionally identical to privileged user response"
			} else if statusB == statusA && statusA >= 200 && statusA < 300 && result.BodyMatch > threshold {
				result.IsVulnerable = true
				result.Reason = fmt.Sprintf("potential BOLA: user_b gets same status (%d) with %.0f%% body similarity", statusA, result.BodyMatch*100)
			}

			results[idx] = result
		}(i, req)
	}

	wg.Wait()
	return results, nil
}

// replay clones the request and sends it with the given client. Returns
// status code and body string.
func (t *AuthzTester) replay(ctx context.Context, client *http.Client, orig *http.Request) (int, string, error) {
	// Clone the request with the provided context.
	cloned := orig.Clone(ctx)

	// Strip all auth-related headers so the client transport can inject its own.
	cloned.Header.Del("Authorization")
	cloned.Header.Del("Cookie")

	resp, err := client.Do(cloned)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024)) // 1 MB max
	if err != nil {
		return resp.StatusCode, "", err
	}

	return resp.StatusCode, string(body), nil
}

// bodySimilarity computes a simple similarity ratio between two strings.
// Returns a value between 0.0 (completely different) and 1.0 (identical).
// Uses a bigram overlap approach for speed.
func bodySimilarity(a, b string) float64 {
	if a == b {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}

	// Build bigram sets.
	bigramsA := bigrams(a)
	bigramsB := bigrams(b)

	// Dice coefficient: 2 * |intersection| / (|A| + |B|)
	var intersection int
	for bg, countA := range bigramsA {
		if countB, ok := bigramsB[bg]; ok {
			if countA < countB {
				intersection += countA
			} else {
				intersection += countB
			}
		}
	}

	totalA := 0
	for _, c := range bigramsA {
		totalA += c
	}
	totalB := 0
	for _, c := range bigramsB {
		totalB += c
	}

	if totalA+totalB == 0 {
		return 0.0
	}

	return float64(2*intersection) / float64(totalA+totalB)
}

// bigrams returns a map of character bigrams to their counts.
func bigrams(s string) map[string]int {
	m := make(map[string]int, len(s))
	for i := 0; i < len(s)-1; i++ {
		bg := s[i : i+2]
		m[bg]++
	}
	return m
}
