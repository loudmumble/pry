package validator

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

// IDORCanaryValidator confirms Insecure Direct Object Reference by modifying
// numeric IDs or UUIDs in the URL/parameters and checking if different data
// is returned. If changing an ID returns a different user's data with the same
// auth context, IDOR is confirmed.
type IDORCanaryValidator struct{}

func (v *IDORCanaryValidator) Type() ValidatorType { return ValidatorIDOR }

func (v *IDORCanaryValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "idor") || strings.Contains(name, "direct object") ||
		strings.Contains(name, "insecure direct")
}

var numericIDPattern = regexp.MustCompile(`(\d{1,10})`)

func (v *IDORCanaryValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}

	client := &http.Client{Timeout: 10 * time.Second}

	// Step 1: Fetch the original URL (baseline)
	baselineStatus, baselineBody, err := doGet(ctx, client, f.URL)
	if err != nil {
		return nil, fmt.Errorf("baseline request: %w", err)
	}

	if baselineStatus < 200 || baselineStatus >= 400 {
		return &ValidationResult{
			ValidatorID: v.Type(),
			Evidence:    fmt.Sprintf("baseline request returned HTTP %d", baselineStatus),
		}, nil
	}

	// Step 2: Find numeric IDs in the URL and try adjacent values
	param := f.Parameter
	if param == "" {
		// Try to find IDs in URL path segments
		return v.validatePathIDs(ctx, client, f.URL, baselineBody)
	}

	// Find the parameter value in the URL
	paramIdx := strings.Index(f.URL, param+"=")
	if paramIdx < 0 {
		return &ValidationResult{
			ValidatorID: v.Type(),
			Evidence:    "could not locate parameter in URL",
		}, nil
	}

	// Extract the current value
	valueStart := paramIdx + len(param) + 1
	valueEnd := strings.IndexAny(f.URL[valueStart:], "&# ")
	var currentValue string
	if valueEnd < 0 {
		currentValue = f.URL[valueStart:]
	} else {
		currentValue = f.URL[valueStart : valueStart+valueEnd]
	}

	// Try incrementing/decrementing if numeric
	numVal, err := strconv.Atoi(currentValue)
	if err != nil {
		return &ValidationResult{
			ValidatorID: v.Type(),
			Evidence:    fmt.Sprintf("parameter %q value %q is not numeric", param, currentValue),
		}, nil
	}

	testValues := []int{numVal + 1, numVal - 1, numVal + 100, 1}
	for _, tv := range testValues {
		if tv < 0 || tv == numVal {
			continue
		}
		modifiedURL := strings.Replace(f.URL, param+"="+currentValue, param+"="+strconv.Itoa(tv), 1)
		status, body, reqErr := doGet(ctx, client, modifiedURL)
		if reqErr != nil {
			continue
		}
		if status >= 200 && status < 400 && len(body) > 50 && body != baselineBody {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  0.9,
				Evidence: fmt.Sprintf(
					"IDOR confirmed: changing %s from %d to %d returned different data (HTTP %d, %d bytes vs %d bytes). URL: %s",
					param, numVal, tv, status, len(body), len(baselineBody), modifiedURL,
				),
				Metadata: map[string]string{
					"parameter":     param,
					"original_id":   currentValue,
					"modified_id":   strconv.Itoa(tv),
					"baseline_size": strconv.Itoa(len(baselineBody)),
					"modified_size": strconv.Itoa(len(body)),
				},
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no IDOR detected — adjacent IDs returned same or error responses",
	}, nil
}

func (v *IDORCanaryValidator) validatePathIDs(ctx context.Context, client *http.Client, targetURL, baselineBody string) (*ValidationResult, error) {
	// Find numeric segments in the path
	parts := strings.Split(targetURL, "/")
	for i, part := range parts {
		num, err := strconv.Atoi(part)
		if err != nil || num < 0 {
			continue
		}
		// Try num+1
		modified := make([]string, len(parts))
		copy(modified, parts)
		modified[i] = strconv.Itoa(num + 1)
		modifiedURL := strings.Join(modified, "/")

		status, body, reqErr := doGet(ctx, client, modifiedURL)
		if reqErr != nil {
			continue
		}
		if status >= 200 && status < 400 && len(body) > 50 && body != baselineBody {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  0.9,
				Evidence: fmt.Sprintf(
					"IDOR confirmed: changing path ID from %d to %d returned different data (HTTP %d). URL: %s",
					num, num+1, status, modifiedURL,
				),
				Metadata: map[string]string{
					"original_id": strconv.Itoa(num),
					"modified_id": strconv.Itoa(num + 1),
					"method":      "path_id",
				},
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no numeric path IDs found or no IDOR detected",
	}, nil
}

func doGet(ctx context.Context, client *http.Client, url string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(body), nil
}
