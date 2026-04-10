package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/interactsh"
	"github.com/loudmumble/pry/internal/scanner"
)

// SSRFCallbackValidator confirms SSRF via Interactsh OOB callbacks.
// Generates a unique Interactsh subdomain, injects it as the SSRF target URL,
// then polls for callbacks. Confirmed if Interactsh records an interaction
// from the target server.
type SSRFCallbackValidator struct {
	Client *interactsh.Client
}

func (v *SSRFCallbackValidator) Type() ValidatorType { return ValidatorSSRF }

func (v *SSRFCallbackValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "ssrf") || strings.Contains(name, "server-side request")
}

func (v *SSRFCallbackValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if v.Client == nil || !v.Client.Registered() {
		return nil, fmt.Errorf("interactsh client not registered")
	}
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}

	// Generate a unique OOB payload for this validation
	session, err := v.Client.CreateSession()
	if err != nil {
		return nil, fmt.Errorf("create interactsh session: %w", err)
	}
	defer v.Client.DeleteSession(session.ID)

	oobPayload := v.Client.GeneratePayloadForSession("http", session.ID)
	if oobPayload == "" {
		return nil, fmt.Errorf("failed to generate interactsh payload")
	}

	// Rebuild the request with the OOB URL injected
	targetURL := f.URL
	if f.Parameter != "" && f.Payload != "" {
		// Replace the original payload with our OOB URL
		targetURL = strings.Replace(targetURL, f.Payload, oobPayload, 1)
	} else {
		// Append as a parameter
		sep := "?"
		if strings.Contains(targetURL, "?") {
			sep = "&"
		}
		targetURL = targetURL + sep + "url=" + oobPayload
	}

	// Send the SSRF-triggering request
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	// Poll for OOB interactions at 3s, 7s, 15s
	pollDelays := []time.Duration{3 * time.Second, 4 * time.Second, 8 * time.Second}
	for _, delay := range pollDelays {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}

		interactions, pollErr := v.Client.Poll()
		if pollErr != nil {
			continue
		}

		// Check if any interaction matches our session
		sess := v.Client.GetSession(session.ID)
		if sess != nil && len(sess.Interactions) > 0 {
			ix := sess.Interactions[0]
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  1.0,
				Evidence: fmt.Sprintf(
					"SSRF confirmed: %s callback received from %s at %s. Protocol: %s",
					ix.Protocol, ix.RemoteAddress, ix.Timestamp.Format(time.RFC3339), ix.Protocol,
				),
				Metadata: map[string]string{
					"protocol":       ix.Protocol,
					"remote_address": ix.RemoteAddress,
					"full_id":        ix.FullID,
					"oob_payload":    oobPayload,
				},
			}, nil
		}

		// Also check unindexed interactions
		for _, ix := range interactions {
			if strings.Contains(ix.FullID, oobPayload) || strings.Contains(ix.UniqueID, oobPayload) {
				return &ValidationResult{
					Validated:   true,
					ValidatorID: v.Type(),
					Confidence:  1.0,
					Evidence:    fmt.Sprintf("SSRF confirmed: %s interaction from %s", ix.Protocol, ix.RemoteAddress),
					Metadata: map[string]string{
						"protocol":       ix.Protocol,
						"remote_address": ix.RemoteAddress,
					},
				}, nil
			}
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no OOB callback received within 15 seconds",
	}, nil
}
