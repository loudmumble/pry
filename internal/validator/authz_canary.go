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

// AuthzCanaryValidator confirms authorization bypass by testing cross-user
// access. Requires two sets of auth headers (high-priv and low-priv).
// Re-sends the finding's request with the low-priv credentials — if the
// response still contains evidence from the high-priv context, authz is broken.
type AuthzCanaryValidator struct {
	// HighPrivHeaders are the auth headers for the privileged user (who owns the resource).
	HighPrivHeaders map[string]string
	// LowPrivHeaders are the auth headers for the unprivileged user.
	LowPrivHeaders map[string]string
	// CanaryValue is a unique value planted in the high-priv resource.
	// If empty, comparison is done by response body similarity.
	CanaryValue string
}

func (v *AuthzCanaryValidator) Type() ValidatorType { return ValidatorAuthzBypass }

func (v *AuthzCanaryValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "authz") || strings.Contains(name, "authorization") ||
		strings.Contains(name, "access control") || strings.Contains(name, "privilege") ||
		strings.Contains(name, "bola") || strings.Contains(name, "bfla")
}

func (v *AuthzCanaryValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}
	if len(v.LowPrivHeaders) == 0 {
		return nil, fmt.Errorf("low-privilege auth headers not configured")
	}

	client := &http.Client{Timeout: 15 * time.Second}

	// Step 1: Fetch with high-priv headers (baseline)
	highResp, highBody, err := v.doRequest(ctx, client, f.URL, v.HighPrivHeaders)
	if err != nil {
		return nil, fmt.Errorf("high-priv request: %w", err)
	}

	// Step 2: Fetch with low-priv headers
	lowResp, lowBody, err := v.doRequest(ctx, client, f.URL, v.LowPrivHeaders)
	if err != nil {
		return nil, fmt.Errorf("low-priv request: %w", err)
	}

	// Step 3: Fetch with NO auth (unauthenticated)
	noAuthResp, noAuthBody, err := v.doRequest(ctx, client, f.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("no-auth request: %w", err)
	}

	// Check canary-based validation first
	if v.CanaryValue != "" {
		if strings.Contains(lowBody, v.CanaryValue) {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  1.0,
				Evidence: fmt.Sprintf(
					"AuthZ bypass confirmed: low-priv user retrieved canary %q from high-priv resource. URL: %s",
					v.CanaryValue, f.URL,
				),
				Metadata: map[string]string{
					"canary":           v.CanaryValue,
					"high_priv_status": fmt.Sprintf("%d", highResp),
					"low_priv_status":  fmt.Sprintf("%d", lowResp),
					"method":           "canary",
				},
			}, nil
		}
		if strings.Contains(noAuthBody, v.CanaryValue) {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  1.0,
				Evidence: fmt.Sprintf(
					"AuthZ bypass confirmed: unauthenticated request retrieved canary %q. URL: %s",
					v.CanaryValue, f.URL,
				),
				Metadata: map[string]string{
					"canary": v.CanaryValue,
					"method": "canary_unauth",
				},
			}, nil
		}
	}

	// Fallback: compare response similarity
	if highResp >= 200 && highResp < 400 && lowResp >= 200 && lowResp < 400 {
		highLen := len(highBody)
		lowLen := len(lowBody)
		lenDiff := abs(highLen - lowLen)
		threshold := max(50, highLen/20) // within 5% or 50 bytes

		if lenDiff < threshold && highLen > 100 {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  0.85,
				Evidence: fmt.Sprintf(
					"AuthZ bypass likely: low-priv user got same response as high-priv (both HTTP 2xx, size diff: %d bytes). High: %d bytes, Low: %d bytes. URL: %s",
					lenDiff, highLen, lowLen, f.URL,
				),
				Metadata: map[string]string{
					"high_priv_status": fmt.Sprintf("%d", highResp),
					"low_priv_status":  fmt.Sprintf("%d", lowResp),
					"size_diff":        fmt.Sprintf("%d", lenDiff),
					"method":           "response_comparison",
				},
			}, nil
		}
	}

	// Check unauthenticated access
	if highResp >= 200 && highResp < 400 && noAuthResp >= 200 && noAuthResp < 400 {
		if abs(len(highBody)-len(noAuthBody)) < max(50, len(highBody)/20) {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  0.8,
				Evidence: fmt.Sprintf(
					"AuthZ bypass: unauthenticated access returns same content as authenticated (HTTP %d). URL: %s",
					noAuthResp, f.URL,
				),
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence: fmt.Sprintf(
			"no authz bypass detected. High-priv: HTTP %d (%d bytes), Low-priv: HTTP %d (%d bytes), No-auth: HTTP %d (%d bytes)",
			highResp, len(highBody), lowResp, len(lowBody), noAuthResp, len(noAuthBody),
		),
	}, nil
}

func (v *AuthzCanaryValidator) doRequest(ctx context.Context, client *http.Client, url string, headers map[string]string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	for k, val := range headers {
		req.Header.Set(k, val)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(body), nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
