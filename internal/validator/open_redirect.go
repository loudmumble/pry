package validator

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// OpenRedirectValidator confirms open redirect by following the redirect chain
// and checking if the final destination matches an attacker-controlled domain.
type OpenRedirectValidator struct{}

func (v *OpenRedirectValidator) Type() ValidatorType { return ValidatorOpenRedirect }

func (v *OpenRedirectValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "redirect") || strings.Contains(name, "open redirect")
}

func (v *OpenRedirectValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}

	// Use a known "attacker" domain for validation
	attackerDomain := "evil.example.com"

	// Rebuild the URL with the attacker domain as the redirect target
	targetURL := f.URL
	if f.Parameter != "" && f.Payload != "" {
		// Replace the original redirect payload with our domain
		targetURL = strings.Replace(targetURL, f.Payload, "https://"+attackerDomain+"/pwned", 1)
	}

	// Follow redirect chain, recording each hop
	var chain []string
	maxRedirects := 10

	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			chain = append(chain, req.URL.String())
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil && !strings.Contains(err.Error(), "stopped after") {
		// DNS resolution failures for the attacker domain are expected —
		// the redirect chain still captured the URL before the error.
		if !strings.Contains(err.Error(), "no such host") && !strings.Contains(err.Error(), "dial tcp") {
			return nil, fmt.Errorf("follow redirects: %w", err)
		}
	}
	if resp != nil {
		resp.Body.Close()
	}

	// Check if any hop in the chain points to the attacker domain
	for _, hop := range chain {
		parsed, parseErr := url.Parse(hop)
		if parseErr != nil {
			continue
		}
		if strings.Contains(strings.ToLower(parsed.Host), attackerDomain) {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  1.0,
				Evidence: fmt.Sprintf(
					"Open redirect confirmed: redirect chain reached %s. Chain: %s",
					attackerDomain, strings.Join(chain, " → "),
				),
				Metadata: map[string]string{
					"final_url":      hop,
					"chain_length":   fmt.Sprintf("%d", len(chain)),
					"redirect_chain": strings.Join(chain, " → "),
				},
			}, nil
		}
	}

	// Also check the Location header of the final response
	if resp != nil {
		location := resp.Header.Get("Location")
		if location != "" {
			parsed, _ := url.Parse(location)
			if parsed != nil && strings.Contains(strings.ToLower(parsed.Host), attackerDomain) {
				return &ValidationResult{
					Validated:   true,
					ValidatorID: v.Type(),
					Confidence:  1.0,
					Evidence: fmt.Sprintf(
						"Open redirect confirmed: Location header points to %s",
						location,
					),
				}, nil
			}
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    fmt.Sprintf("redirect chain did not reach attacker domain (%d hops followed)", len(chain)),
	}, nil
}
