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

type SSTIValidator struct {
	Timeout int
}

type sstiEngine struct {
	name     string
	payload1 string
	expect1  string
	payload2 string
	expect2  string
}

func (v *SSTIValidator) engines() []sstiEngine {
	return []sstiEngine{
		{
			name:     "jinja2",
			payload1: "{{7*191}}",
			expect1:  "1337",
			payload2: "{{13*103}}",
			expect2:  "1339",
		},
		{
			name:     "twig",
			payload1: "{{7*191}}",
			expect1:  "1337",
			payload2: "{{13*103}}",
			expect2:  "1339",
		},
		{
			name:     "freemarker",
			payload1: "${7*191}",
			expect1:  "1337",
			payload2: "${13*103}",
			expect2:  "1339",
		},
		{
			name:     "velocity",
			payload1: "#set($x=7*191)${x}",
			expect1:  "1337",
			payload2: "#set($y=13*103)${y}",
			expect2:  "1339",
		},
		{
			name:     "handlebars",
			payload1: "{{#with \"s\" as |string|}}{{#with \"e\"}}{{#with split as |cons|}}{{cons.pop}}{{/with}}{{/with}}{{/with}}",
			expect1:  "function () { [native code] }",
			payload2: "{{constructor.constructor(\"return 7*191\")()}}",
			expect2:  "1337",
		},
	}
}

func (v *SSTIValidator) Type() ValidatorType { return ValidatorSSTI }

func (v *SSTIValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "ssti") || strings.Contains(name, "template injection")
}

func (v *SSTIValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return nil, fmt.Errorf("finding URL is required for SSTI validation")
	}

	timeout := 15 * time.Second
	if v.Timeout > 0 {
		timeout = time.Duration(v.Timeout) * time.Second
	}
	client := &http.Client{Timeout: timeout}

	for _, engine := range v.engines() {
		result := v.testEngine(ctx, client, f, engine)
		if result != nil && result.Validated {
			return result, nil
		}
	}

	return &ValidationResult{
		Validated:   false,
		ValidatorID: v.Type(),
		Evidence:    "No SSTI confirmed: neither arithmetic expression evaluated for any template engine.",
		Confidence:  0.0,
	}, nil
}

func (v *SSTIValidator) testEngine(ctx context.Context, client *http.Client, f scanner.Finding, engine sstiEngine) *ValidationResult {
	testURL1 := injectParam(f.URL, f.Parameter, engine.payload1)
	body1, _, err := v.doGet(ctx, client, testURL1)
	if err != nil {
		return nil
	}

	if !strings.Contains(body1, engine.expect1) {
		return nil
	}

	testURL2 := injectParam(f.URL, f.Parameter, engine.payload2)
	body2, _, err := v.doGet(ctx, client, testURL2)
	if err != nil {
		return nil
	}

	if !strings.Contains(body2, engine.expect2) {
		return &ValidationResult{
			Validated:   false,
			ValidatorID: v.Type(),
			Evidence: fmt.Sprintf(
				"SSTI partial confirmation (%s): first expression %q → %q confirmed, but second %q → %q did not.",
				engine.name, engine.payload1, engine.expect1, engine.payload2, engine.expect2),
			Confidence: 0.5,
			Metadata: map[string]string{
				"engine":      engine.name,
				"payload1":    engine.payload1,
				"expected1":   engine.expect1,
				"payload2":    engine.payload2,
				"expected2":   engine.expect2,
				"stage1_pass": "true",
				"stage2_pass": "false",
			},
		}
	}

	return &ValidationResult{
		Validated:   true,
		ValidatorID: v.Type(),
		Evidence: fmt.Sprintf(
			"SSTI confirmed (%s): two independent expressions evaluated. %q → %q AND %q → %q. "+
				"Two independent arithmetic results cannot appear naturally — deterministic proof.",
			engine.name, engine.payload1, engine.expect1, engine.payload2, engine.expect2),
		Confidence: 1.0,
		Metadata: map[string]string{
			"engine":    engine.name,
			"payload1":  engine.payload1,
			"expected1": engine.expect1,
			"payload2":  engine.payload2,
			"expected2": engine.expect2,
			"method":    "two_expression_arithmetic",
		},
	}
}

func (v *SSTIValidator) doGet(ctx context.Context, client *http.Client, url string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", 0, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(body), resp.StatusCode, nil
}

func injectParam(rawURL, param, value string) string {
	if param == "" {
		if strings.Contains(rawURL, "?") {
			return rawURL + "&q=" + value
		}
		return rawURL + "?q=" + value
	}

	parts := strings.SplitN(rawURL, "?", 2)
	if len(parts) == 1 {
		return rawURL + "?" + param + "=" + value
	}

	base := parts[0]
	query := parts[1]

	newQuery := ""
	found := false
	for _, kv := range strings.Split(query, "&") {
		if strings.HasPrefix(kv, param+"=") {
			newQuery += param + "=" + value
			found = true
		} else {
			newQuery += kv
		}
		newQuery += "&"
	}
	newQuery = strings.TrimSuffix(newQuery, "&")

	if !found {
		newQuery += "&" + param + "=" + value
	}

	return base + "?" + newQuery
}
