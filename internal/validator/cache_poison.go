package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// CachePoisonValidator confirms cache poisoning by sending the poisoning
// request, then fetching the same URL from a clean session (no cookies, no
// auth) and checking if the injected content persists in the cached response.
type CachePoisonValidator struct{}

func (v *CachePoisonValidator) Type() ValidatorType { return ValidatorCachePoison }

func (v *CachePoisonValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "cache") && strings.Contains(name, "poison")
}

func (v *CachePoisonValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" || f.Payload == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL or payload"}, nil
	}

	client := &http.Client{Timeout: 10 * time.Second}

	// Step 1: Send the poisoning request (re-send the original finding request)
	poisonReq, err := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if err != nil {
		return nil, err
	}
	// Add the poisoning headers from the finding's evidence
	if f.Payload != "" {
		// The payload might be a header value — try common cache poison headers
		poisonHeaders := []string{
			"X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto",
			"X-Host", "X-Original-URL", "X-Forwarded-Port",
		}
		for _, h := range poisonHeaders {
			if strings.Contains(f.Evidence, h) || strings.Contains(f.RawRequest, h) {
				poisonReq.Header.Set(h, f.Payload)
			}
		}
	}

	poisonResp, err := client.Do(poisonReq)
	if err != nil {
		return nil, fmt.Errorf("poison request: %w", err)
	}
	io.Copy(io.Discard, poisonResp.Body)
	poisonResp.Body.Close()

	// Brief delay for cache propagation
	time.Sleep(500 * time.Millisecond)

	// Step 2: Fetch the same URL from a completely clean session
	// Use a separate client with no cookie jar, no auth headers
	cleanClient := &http.Client{
		Timeout: 10 * time.Second,
		Jar:     nil, // no cookies
	}
	cleanReq, err := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if err != nil {
		return nil, err
	}
	// Add a cache-buster User-Agent to avoid client-side caching
	cleanReq.Header.Set("User-Agent", "Mozilla/5.0 PryCachePoisonValidator/1.0")

	cleanResp, err := cleanClient.Do(cleanReq)
	if err != nil {
		return nil, fmt.Errorf("clean request: %w", err)
	}
	defer cleanResp.Body.Close()
	cleanBody, _ := io.ReadAll(io.LimitReader(cleanResp.Body, 1<<20))

	// Step 3: Check if the poison payload appears in the clean response
	if strings.Contains(string(cleanBody), f.Payload) {
		// Check cache headers for evidence
		cacheHit := ""
		for _, h := range []string{"X-Cache", "CF-Cache-Status", "X-Varnish", "Age"} {
			if v := cleanResp.Header.Get(h); v != "" {
				cacheHit += fmt.Sprintf("%s: %s; ", h, v)
			}
		}

		return &ValidationResult{
			Validated:   true,
			ValidatorID: v.Type(),
			Confidence:  1.0,
			Evidence: fmt.Sprintf(
				"Cache poisoning confirmed: clean session received poisoned content. Payload %q found in response. Cache headers: %s URL: %s",
				f.Payload, cacheHit, f.URL,
			),
			Metadata: map[string]string{
				"payload":       f.Payload,
				"cache_headers": cacheHit,
				"clean_status":  fmt.Sprintf("%d", cleanResp.StatusCode),
			},
		}, nil
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence: fmt.Sprintf(
			"clean session response does not contain poisoned content (HTTP %d, %d bytes)",
			cleanResp.StatusCode, len(cleanBody),
		),
	}, nil
}
