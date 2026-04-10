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

// LFICanaryValidator confirms Local File Inclusion by checking if the response
// contains known file content. For Docker targets with planted canaries, it
// checks for the canary UUID. For live targets, it checks for /etc/passwd
// content (root: prefix) or Windows win.ini markers.
type LFICanaryValidator struct {
	// CanaryUUID is set when a canary file has been planted in a Docker target.
	// If empty, falls back to known-good file content checks.
	CanaryUUID string
}

func (v *LFICanaryValidator) Type() ValidatorType { return ValidatorLFI }

func (v *LFICanaryValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "lfi") || strings.Contains(name, "file inclusion") ||
		strings.Contains(name, "file read") || strings.Contains(name, "path traversal") ||
		strings.Contains(name, "traversal") || strings.Contains(name, "directory traversal")
}

// knownFileMarkers are content patterns that confirm successful file read.
var knownFileMarkers = []struct {
	File   string
	Marker string
	OS     string
}{
	{"/etc/passwd", "root:", "Linux"},
	{"/etc/passwd", "root:x:0:0:", "Linux"},
	{"/etc/shadow", "root:", "Linux"},
	{"C:\\Windows\\win.ini", "[fonts]", "Windows"},
	{"C:\\Windows\\system.ini", "[drivers]", "Windows"},
	{"/proc/self/environ", "PATH=", "Linux"},
	{"/etc/hostname", "", "Linux"}, // any non-empty response from this path
}

func (v *LFICanaryValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}

	// If we have a canary UUID, check for it in the response
	if v.CanaryUUID != "" {
		return v.validateCanary(ctx, f)
	}

	// Otherwise, re-send the request and check for known file content
	return v.validateKnownContent(ctx, f)
}

func (v *LFICanaryValidator) validateCanary(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if strings.Contains(string(body), v.CanaryUUID) {
		return &ValidationResult{
			Validated:   true,
			ValidatorID: v.Type(),
			Confidence:  1.0,
			Evidence: fmt.Sprintf(
				"LFI confirmed: canary UUID %q found in response body. URL: %s",
				v.CanaryUUID, f.URL,
			),
			Metadata: map[string]string{
				"canary_uuid": v.CanaryUUID,
				"method":      "canary",
			},
		}, nil
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "canary UUID not found in response",
	}, nil
}

func (v *LFICanaryValidator) validateKnownContent(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "GET", f.URL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	bodyStr := string(body)

	for _, km := range knownFileMarkers {
		if km.Marker == "" {
			continue // skip entries without a specific marker
		}
		if strings.Contains(bodyStr, km.Marker) {
			return &ValidationResult{
				Validated:   true,
				ValidatorID: v.Type(),
				Confidence:  0.95,
				Evidence: fmt.Sprintf(
					"LFI confirmed: response contains %q (marker for %s on %s). URL: %s",
					km.Marker, km.File, km.OS, f.URL,
				),
				Metadata: map[string]string{
					"marker":    km.Marker,
					"file":      km.File,
					"os":        km.OS,
					"method":    "known_content",
					"body_size": fmt.Sprintf("%d", len(body)),
				},
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no known file content markers found in response",
	}, nil
}
