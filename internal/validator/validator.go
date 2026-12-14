// Package validator implements deterministic, non-AI verification of security
// findings. This is the core innovation from XBOW: every finding from AI
// exploration or scanning MUST be verified by a deterministic validator before
// being reported, achieving zero false positives.
package validator

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/loudmumble/pry/internal/interactsh"
	"github.com/loudmumble/pry/internal/scanner"
)

// ValidatorType identifies the kind of deterministic proof a validator performs.
type ValidatorType string

const (
	ValidatorSQLi          ValidatorType = "sqli_timing"
	ValidatorXSS           ValidatorType = "xss_headless"
	ValidatorSSRF          ValidatorType = "ssrf_callback"
	ValidatorLFI           ValidatorType = "lfi_canary"
	ValidatorAuthzBypass   ValidatorType = "authz_canary"
	ValidatorPrivEsc       ValidatorType = "privesc_canary"
	ValidatorOpenRedirect  ValidatorType = "open_redirect"
	ValidatorCachePoison   ValidatorType = "cache_poison"
	ValidatorRCE           ValidatorType = "rce_canary"
	ValidatorIDOR          ValidatorType = "idor_canary"
	ValidatorSSTI          ValidatorType = "ssti_arithmetic"
	ValidatorRaceCondition ValidatorType = "race_condition"
)

// ValidationResult holds the outcome of a deterministic validation.
type ValidationResult struct {
	Validated        bool              `json:"validated"`
	ValidatorID      ValidatorType     `json:"validator_id"`
	Evidence         string            `json:"evidence"`
	Confidence       float64           `json:"confidence"`
	RawProof         []byte            `json:"raw_proof,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
	EvidenceChecksum string            `json:"evidence_checksum,omitempty"`
}

func ComputeEvidenceChecksum(evidence string) string {
	h := sha256.Sum256([]byte(evidence))
	return fmt.Sprintf("%x", h)
}

// Validator is a deterministic proof engine for a specific vulnerability class.
type Validator interface {
	// Type returns the validator identifier.
	Type() ValidatorType
	// CanValidate reports whether this validator applies to the given finding.
	CanValidate(finding scanner.Finding) bool
	// Validate runs the deterministic proof. Returns the result and any error.
	// A nil error with Validated=false means the proof ran but did not confirm.
	Validate(ctx context.Context, finding scanner.Finding) (*ValidationResult, error)
}

// Registry manages a set of validators and dispatches findings to applicable ones.
type Registry struct {
	mu         sync.RWMutex
	validators []Validator
}

// NewRegistry creates a registry pre-loaded with all built-in validators.
// Pass nil for deps that aren't available (e.g., no Interactsh client).
func NewRegistry(opts ...RegistryOption) *Registry {
	r := &Registry{}
	cfg := registryConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	// Register built-in validators based on available dependencies.
	r.Register(&SQLiTimingValidator{Timeout: cfg.HTTPTimeout})
	r.Register(&OpenRedirectValidator{})
	r.Register(&LFICanaryValidator{})
	r.Register(&IDORCanaryValidator{})
	r.Register(&CachePoisonValidator{})
	r.Register(&XSSHeadlessValidator{})
	r.Register(&SSTIValidator{Timeout: cfg.HTTPTimeout})
	r.Register(&RaceConditionValidator{Timeout: cfg.HTTPTimeout})
	if len(cfg.HighPrivHeaders) > 0 && len(cfg.LowPrivHeaders) > 0 {
		r.Register(&AuthzCanaryValidator{
			HighPrivHeaders: cfg.HighPrivHeaders,
			LowPrivHeaders:  cfg.LowPrivHeaders,
		})
	}
	if cfg.InteractshClient != nil {
		r.Register(&SSRFCallbackValidator{Client: cfg.InteractshClient})
		r.Register(&RCECanaryValidator{Client: cfg.InteractshClient})
	}
	return r
}

// Register adds a validator to the registry.
func (r *Registry) Register(v Validator) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.validators = append(r.validators, v)
}

// ValidateAll runs all applicable validators against a finding and returns
// all results (both confirmed and unconfirmed).
func (r *Registry) ValidateAll(ctx context.Context, finding scanner.Finding) []ValidationResult {
	r.mu.RLock()
	applicable := make([]Validator, 0)
	for _, v := range r.validators {
		if v.CanValidate(finding) {
			applicable = append(applicable, v)
		}
	}
	r.mu.RUnlock()

	var results []ValidationResult
	for _, v := range applicable {
		result, err := v.Validate(ctx, finding)
		if err != nil {
			results = append(results, ValidationResult{
				ValidatorID: v.Type(),
				Evidence:    "validator error: " + err.Error(),
			})
			continue
		}
		if result != nil {
			results = append(results, *result)
		}
	}
	return results
}

// ValidateFirst runs applicable validators until one confirms the finding.
// Returns the first successful result, or nil if none confirm.
func (r *Registry) ValidateFirst(ctx context.Context, finding scanner.Finding) *ValidationResult {
	r.mu.RLock()
	applicable := make([]Validator, 0)
	for _, v := range r.validators {
		if v.CanValidate(finding) {
			applicable = append(applicable, v)
		}
	}
	r.mu.RUnlock()

	for _, v := range applicable {
		result, err := v.Validate(ctx, finding)
		if err != nil {
			continue
		}
		if result != nil && result.Validated {
			return result
		}
	}
	return nil
}

// CanValidate reports whether any registered validator handles the finding.
func (r *Registry) CanValidate(finding scanner.Finding) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, v := range r.validators {
		if v.CanValidate(finding) {
			return true
		}
	}
	return false
}

// registryConfig holds optional dependencies for built-in validators.
type registryConfig struct {
	InteractshClient *interactsh.Client
	HTTPTimeout      int // seconds, 0 = default
	HighPrivHeaders  map[string]string
	LowPrivHeaders   map[string]string
}

// RegistryOption configures the validator registry.
type RegistryOption func(*registryConfig)

// WithInteractsh provides an Interactsh client for OOB-based validators.
func WithInteractsh(client *interactsh.Client) RegistryOption {
	return func(c *registryConfig) { c.InteractshClient = client }
}

// WithHTTPTimeout sets the HTTP timeout for validators that make requests.
func WithHTTPTimeout(seconds int) RegistryOption {
	return func(c *registryConfig) { c.HTTPTimeout = seconds }
}

// WithAuthProfiles provides auth headers for cross-user validation.
func WithAuthProfiles(highPriv, lowPriv map[string]string) RegistryOption {
	return func(c *registryConfig) {
		c.HighPrivHeaders = highPriv
		c.LowPrivHeaders = lowPriv
	}
}

// ParseRawRequest parses a simplified raw HTTP request string into method, headers, and body.
func ParseRawRequest(raw string) (method string, headers http.Header, body string) {
	headers = make(http.Header)
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 {
		return "GET", headers, ""
	}

	// First line: METHOD URL PROTOCOL
	parts := strings.Fields(lines[0])
	if len(parts) >= 1 {
		method = parts[0]
	} else {
		method = "GET"
	}

	bodyIdx := -1
	for i := 1; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			bodyIdx = i + 1
			break
		}
		if idx := strings.Index(line, ":"); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			val := strings.TrimSpace(line[idx+1:])
			headers.Add(key, val)
		}
	}

	if bodyIdx > 0 && bodyIdx < len(lines) {
		body = strings.Join(lines[bodyIdx:], "\n")
	}

	return method, headers, body
}

// doRequest performs a request using the data from a Finding, with an optional URL override.
func doRequest(ctx context.Context, client *http.Client, f scanner.Finding, targetURL string) (int, string, error) {
	if targetURL == "" {
		targetURL = f.URL
	}

	method, headers, body := ParseRawRequest(f.RawRequest)

	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, "", err
	}

	// Copy headers
	for k, vv := range headers {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(respBody), nil
}
