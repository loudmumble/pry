package validator

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// SQLiTimingValidator confirms SQL injection via response time differential.
// Sends the same request twice: once with SLEEP(1), once with SLEEP(5).
// A >= 3 second delta confirms time-based blind SQLi.
type SQLiTimingValidator struct {
	Timeout int // HTTP timeout in seconds (0 = 30s default)
}

func (v *SQLiTimingValidator) Type() ValidatorType { return ValidatorSQLi }

func (v *SQLiTimingValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "sqli") || strings.Contains(name, "sql")
}

// sleepPayloads returns DBMS-specific sleep expressions for short and long delays.
func sleepPayloads() []struct {
	DBMS  string
	Short string // ~1 second
	Long  string // ~5 seconds
} {
	return []struct {
		DBMS  string
		Short string
		Long  string
	}{
		{"MySQL", "SLEEP(1)", "SLEEP(5)"},
		{"PostgreSQL", "pg_sleep(1)", "pg_sleep(5)"},
		{"MSSQL", "WAITFOR DELAY '00:00:01'", "WAITFOR DELAY '00:00:05'"},
		{"Oracle", "DBMS_LOCK.SLEEP(1)", "DBMS_LOCK.SLEEP(5)"},
		{"SQLite", "randomblob(100000000)", "randomblob(500000000)"},
	}
}

func (v *SQLiTimingValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" || f.Payload == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL or payload"}, nil
	}

	timeout := time.Duration(v.Timeout) * time.Second
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	client := &http.Client{Timeout: timeout}

	// Try each DBMS-specific sleep pair
	for _, sp := range sleepPayloads() {
		shortURL := replacePayload(f.URL, f.Parameter, f.Payload, sp.Short)
		longURL := replacePayload(f.URL, f.Parameter, f.Payload, sp.Long)

		if shortURL == "" || longURL == "" {
			continue
		}

		// Send short sleep request
		shortTime, shortErr := measureRequest(ctx, client, f.RawRequest, shortURL)
		if shortErr != nil {
			continue
		}

		// Send long sleep request
		longTime, longErr := measureRequest(ctx, client, f.RawRequest, longURL)
		if longErr != nil {
			continue
		}

		delta := longTime - shortTime
		if delta >= 3*time.Second {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  1.0,
				Evidence: fmt.Sprintf(
					"Time-based SQLi confirmed (%s). Short sleep (%s): %v, Long sleep (%s): %v, Delta: %v",
					sp.DBMS, sp.Short, shortTime.Round(time.Millisecond),
					sp.Long, longTime.Round(time.Millisecond),
					delta.Round(time.Millisecond),
				),
				Metadata: map[string]string{
					"dbms":       sp.DBMS,
					"short_ms":   fmt.Sprintf("%.0f", float64(shortTime.Milliseconds())),
					"long_ms":    fmt.Sprintf("%.0f", float64(longTime.Milliseconds())),
					"delta_ms":   fmt.Sprintf("%.0f", float64(delta.Milliseconds())),
					"short_expr": sp.Short,
					"long_expr":  sp.Long,
				},
			}, nil
		}

		// If delta is between 2-3s, mark as probabilistic
		if delta >= 2*time.Second {
			return &ValidationResult{
				Validated:   false,
				ValidatorID: v.Type(),
				Confidence:  0.7,
				Evidence: fmt.Sprintf(
					"Possible time-based SQLi (%s). Delta: %v (below 3s threshold). Retry recommended.",
					sp.DBMS, delta.Round(time.Millisecond),
				),
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no significant timing differential detected across all DBMS types",
	}, nil
}

// measureRequest sends the request and returns the elapsed time.
func measureRequest(ctx context.Context, client *http.Client, rawRequest, targetURL string) (time.Duration, error) {
	method := "GET"
	var body io.Reader
	if rawRequest != "" {
		parts := strings.SplitN(rawRequest, " ", 3)
		if len(parts) >= 1 {
			method = parts[0]
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return 0, err
	}

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return elapsed, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return elapsed, nil
}

// replacePayload substitutes a sleep expression into the finding's payload location.
func replacePayload(targetURL, parameter, originalPayload, sleepExpr string) string {
	if targetURL == "" {
		return ""
	}

	// If the original payload contains a recognizable sleep/delay pattern, replace it
	replacements := []string{
		"SLEEP(", "pg_sleep(", "WAITFOR DELAY", "DBMS_LOCK.SLEEP(", "randomblob(",
	}

	for _, r := range replacements {
		idx := strings.Index(strings.ToUpper(originalPayload), strings.ToUpper(r))
		if idx >= 0 {
			// Found a sleep pattern in original payload — replace the whole thing
			modifiedPayload := originalPayload[:idx] + sleepExpr
			// Find the closing paren/end of the original sleep expression
			rest := originalPayload[idx:]
			closeParen := strings.Index(rest, ")")
			if closeParen >= 0 && !strings.HasSuffix(sleepExpr, "'") {
				modifiedPayload += rest[closeParen+1:]
			}
			return strings.Replace(targetURL, originalPayload, modifiedPayload, 1)
		}
	}

	// Fallback: if no sleep pattern found, try appending the sleep expression
	// after the payload with an AND clause
	if parameter != "" && strings.Contains(targetURL, parameter+"=") {
		return strings.Replace(targetURL, originalPayload, originalPayload+" AND "+sleepExpr+"-- ", 1)
	}

	// Cannot determine where to inject
	return ""
}

// round helper for display
func roundMs(d time.Duration) float64 {
	return math.Round(float64(d.Milliseconds()))
}
