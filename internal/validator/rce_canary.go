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

// RCECanaryValidator confirms Remote Code Execution via DNS callback.
// Generates a unique Interactsh DNS subdomain, injects a command like
// `nslookup {token}.{domain}` into the RCE payload, then polls for DNS
// interactions. Confirmed if Interactsh records a DNS lookup from the target.
type RCECanaryValidator struct {
	Client *interactsh.Client
}

func (v *RCECanaryValidator) Type() ValidatorType { return ValidatorRCE }

func (v *RCECanaryValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "rce") || strings.Contains(name, "remote code") ||
		strings.Contains(name, "command injection") || strings.Contains(name, "cmdi") ||
		strings.Contains(name, "code execution")
}

func (v *RCECanaryValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if v.Client == nil || !v.Client.Registered() {
		return nil, fmt.Errorf("interactsh client not registered")
	}
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}

	session, err := v.Client.CreateSession()
	if err != nil {
		return nil, fmt.Errorf("create interactsh session: %w", err)
	}
	defer v.Client.DeleteSession(session.ID)

	dnsPayload := v.Client.GeneratePayloadForSession("dns", session.ID)
	if dnsPayload == "" {
		return nil, fmt.Errorf("failed to generate DNS payload")
	}

	// Build RCE verification commands for different OS/shell environments
	rceCommands := []struct {
		Name    string
		Payload string
	}{
		{"nslookup (Unix)", fmt.Sprintf("nslookup %s", dnsPayload)},
		{"curl (Unix)", fmt.Sprintf("curl http://%s", dnsPayload)},
		{"wget (Unix)", fmt.Sprintf("wget -q http://%s -O /dev/null", dnsPayload)},
		{"ping (Unix)", fmt.Sprintf("ping -c 1 %s", dnsPayload)},
		{"nslookup (Windows)", fmt.Sprintf("nslookup %s", dnsPayload)},
	}

	client := &http.Client{Timeout: 15 * time.Second}

	for _, cmd := range rceCommands {
		// Replace the original RCE payload with the DNS verification command
		targetURL := f.URL
		if f.Parameter != "" && f.Payload != "" {
			targetURL = strings.Replace(targetURL, f.Payload, cmd.Payload, 1)
		}

		req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}

	// Poll for DNS interactions
	pollDelays := []time.Duration{3 * time.Second, 5 * time.Second, 10 * time.Second}
	for _, delay := range pollDelays {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}

		v.Client.Poll()

		sess := v.Client.GetSession(session.ID)
		if sess != nil && len(sess.Interactions) > 0 {
			ix := sess.Interactions[0]
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  1.0,
				Evidence: fmt.Sprintf(
					"RCE confirmed: DNS callback received from %s at %s. The target resolved our DNS domain, proving code execution.",
					ix.RemoteAddress, ix.Timestamp.Format(time.RFC3339),
				),
				Metadata: map[string]string{
					"protocol":       ix.Protocol,
					"remote_address": ix.RemoteAddress,
					"dns_domain":     dnsPayload,
				},
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no DNS callback received within 18 seconds",
	}, nil
}
