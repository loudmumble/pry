package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

type RaceConditionValidator struct {
	Concurrency int
	Timeout     int
}

func (v *RaceConditionValidator) Type() ValidatorType { return ValidatorRaceCondition }

func (v *RaceConditionValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "race") ||
		strings.Contains(name, "limit bypass") ||
		strings.Contains(name, "double spend") ||
		strings.Contains(name, "coupon reuse") ||
		strings.Contains(name, "rate limit")
}

func (v *RaceConditionValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return nil, fmt.Errorf("finding URL is required for race condition validation")
	}

	concurrency := 10
	if v.Concurrency > 0 {
		concurrency = v.Concurrency
	}

	timeout := 15 * time.Second
	if v.Timeout > 0 {
		timeout = time.Duration(v.Timeout) * time.Second
	}

	results := v.executeParallelRequests(ctx, f.URL, concurrency, timeout)
	return v.analyzeResults(results, f)
}

type raceResult struct {
	StatusCode int
	Body       string
	Duration   time.Duration
	Error      error
}

func (v *RaceConditionValidator) executeParallelRequests(ctx context.Context, url string, concurrency int, timeout time.Duration) []raceResult {
	results := make([]raceResult, concurrency)
	var wg sync.WaitGroup

	transport := &http.Transport{
		MaxIdleConns:        concurrency,
		MaxIdleConnsPerHost: concurrency,
		DisableKeepAlives:   false,
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}

	var startWg sync.WaitGroup
	startWg.Add(1)

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			startWg.Wait()

			start := time.Now()
			req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
			if err != nil {
				results[idx] = raceResult{Error: err}
				return
			}

			resp, err := client.Do(req)
			duration := time.Since(start)

			if err != nil {
				results[idx] = raceResult{Error: err, Duration: duration}
				return
			}
			defer resp.Body.Close()

			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			results[idx] = raceResult{
				StatusCode: resp.StatusCode,
				Body:       string(body),
				Duration:   duration,
			}
		}(i)
	}

	startWg.Done()
	wg.Wait()
	transport.CloseIdleConnections()

	return results
}

func (v *RaceConditionValidator) analyzeResults(results []raceResult, f scanner.Finding) (*ValidationResult, error) {
	successCount := 0
	errorCount := 0
	statusCodes := make(map[int]int)
	bodies := make(map[string]int)

	for _, r := range results {
		if r.Error != nil {
			errorCount++
			continue
		}
		if r.StatusCode >= 200 && r.StatusCode < 300 {
			successCount++
		}
		statusCodes[r.StatusCode]++
		bodyHash := truncateString(r.Body, 100)
		bodies[bodyHash]++
	}

	if successCount <= 1 {
		return &ValidationResult{
			Validated:   false,
			ValidatorID: v.Type(),
			Evidence:    fmt.Sprintf("No race condition: only %d/%d requests succeeded.", successCount, len(results)),
			Confidence:  0.0,
		}, nil
	}

	if len(statusCodes) == 1 && successCount == len(results) {
		return &ValidationResult{
			Validated:   true,
			ValidatorID: v.Type(),
			Evidence: fmt.Sprintf(
				"Race condition confirmed: %d/%d concurrent requests all succeeded with status %d. "+
					"If only 1 should succeed, this indicates a race condition in resource allocation.",
				successCount, len(results), results[0].StatusCode),
			Confidence: 0.9,
			Metadata: map[string]string{
				"success_count": fmt.Sprintf("%d", successCount),
				"total_count":   fmt.Sprintf("%d", len(results)),
				"method":        "parallel_success",
			},
		}, nil
	}

	if len(statusCodes) > 1 {
		var codeSummary strings.Builder
		for code, count := range statusCodes {
			codeSummary.WriteString(fmt.Sprintf("%d:%d ", code, count))
		}

		return &ValidationResult{
			Validated:   true,
			ValidatorID: v.Type(),
			Evidence: fmt.Sprintf(
				"Race condition detected: %d/%d concurrent requests succeeded. Response distribution: %s",
				successCount, len(results), codeSummary.String()),
			Confidence: 0.85,
			Metadata: map[string]string{
				"success_count": fmt.Sprintf("%d", successCount),
				"total_count":   fmt.Sprintf("%d", len(results)),
				"status_codes":  codeSummary.String(),
				"method":        "mixed_responses",
			},
		}, nil
	}

	if len(bodies) > 1 {
		return &ValidationResult{
			Validated:   true,
			ValidatorID: v.Type(),
			Evidence: fmt.Sprintf(
				"Race condition detected: %d/%d concurrent requests succeeded but returned different response bodies. "+
					"This indicates inconsistent state handling under concurrent load.",
				successCount, len(results)),
			Confidence: 0.8,
			Metadata: map[string]string{
				"success_count":  fmt.Sprintf("%d", successCount),
				"total_count":    fmt.Sprintf("%d", len(results)),
				"unique_bodies":  fmt.Sprintf("%d", len(bodies)),
				"method":         "body_divergence",
			},
		}, nil
	}

	return &ValidationResult{
		Validated:   false,
		ValidatorID: v.Type(),
		Evidence:    fmt.Sprintf("Inconclusive: %d/%d requests succeeded with consistent responses.", successCount, len(results)),
		Confidence:  0.3,
	}, nil
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

var _ atomic.Int64
