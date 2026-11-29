package validator

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/loudmumble/pry/internal/scanner"
)

// XSSHeadlessValidator confirms XSS by loading the target URL with the payload
// in a real headless browser and listening for alert() dialogs or DOM mutations.
// Requires Chrome/Chromium installed on the system.
type XSSHeadlessValidator struct {
	// ChromePath overrides the default Chrome detection. Empty = auto-detect.
	ChromePath string
	// Timeout per page load. Default 10s.
	Timeout time.Duration
}

func (v *XSSHeadlessValidator) Type() ValidatorType { return ValidatorXSS }

func (v *XSSHeadlessValidator) CanValidate(f scanner.Finding) bool {
	name := strings.ToLower(f.CheckName)
	return strings.Contains(name, "xss") || strings.Contains(name, "cross-site scripting") ||
		strings.Contains(name, "script injection") || strings.Contains(name, "html injection")
}

func (v *XSSHeadlessValidator) Validate(ctx context.Context, f scanner.Finding) (*ValidationResult, error) {
	if f.URL == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "missing URL"}, nil
	}
	parsedURL, uerr := url.Parse(strings.TrimSpace(f.URL))
	if uerr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return &ValidationResult{ValidatorID: v.Type(), Evidence: "invalid or non-HTTP(S) URL"}, nil
	}

	timeout := v.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	// Find Chrome binary
	path, err := findChrome(v.ChromePath)
	if err != nil {
		return nil, fmt.Errorf("chrome not found: %w (install chromium for headless XSS validation)", err)
	}

	l := launcher.New().Bin(path).Headless(true)
	if os.Getenv("PRY_CHROMIUM_NO_SANDBOX") == "1" {
		l = l.NoSandbox(true)
	}
	controlURL, err := l.Launch()
	if err != nil {
		return nil, fmt.Errorf("launch chrome: %w", err)
	}
	defer l.Cleanup()

	browser := rod.New().ControlURL(controlURL)
	if err := browser.Connect(); err != nil {
		return nil, fmt.Errorf("connect to chrome: %w", err)
	}
	defer browser.Close()

	page, err := browser.Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, fmt.Errorf("create page: %w", err)
	}

	// Set up dialog listener (catches alert/confirm/prompt)
	alertFired := make(chan string, 1)
	go page.EachEvent(func(e *proto.PageJavascriptDialogOpening) {
		select {
		case alertFired <- e.Message:
		default:
		}
		// Dismiss the dialog so the page can continue
		_ = proto.PageHandleJavaScriptDialog{Accept: true}.Call(page)
	})()

	// Navigate to the target URL (which should contain the XSS payload)
	pageCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err = page.Context(pageCtx).Navigate(f.URL)
	if err != nil && !strings.Contains(err.Error(), "context") {
		return nil, fmt.Errorf("navigate: %w", err)
	}

	// Wait for page load + a bit extra for JS execution
	_ = page.Context(pageCtx).WaitStable(time.Second)

	// Check if alert fired
	select {
	case msg := <-alertFired:
		return &ValidationResult{
			Validated:   true,
			ValidatorID: v.Type(),
			Confidence:  1.0,
			Evidence: fmt.Sprintf(
				"XSS confirmed: JavaScript alert() fired in headless browser. Message: %q. URL: %s",
				msg, f.URL,
			),
			Metadata: map[string]string{
				"alert_message": msg,
				"url":           f.URL,
				"method":        "headless_alert",
			},
		}, nil
	default:
	}

	// Also check for injected DOM elements (e.g., <img onerror>, <svg onload>)
	if f.Payload != "" {
		// Check if the payload rendered in the DOM
		html, htmlErr := page.HTML()
		if htmlErr == nil && strings.Contains(html, f.Payload) {
			// Payload is in DOM, but alert didn't fire — might be stored XSS or filtered
			return &ValidationResult{
				Validated:   false,
				ValidatorID: v.Type(),
				Confidence:  0.6,
				Evidence: fmt.Sprintf(
					"XSS payload found in DOM but no alert() fired. Payload may be partially filtered. URL: %s",
					f.URL,
				),
				Metadata: map[string]string{
					"payload_in_dom": "true",
					"alert_fired":    "false",
				},
			}, nil
		}
	}

	return &ValidationResult{
		ValidatorID: v.Type(),
		Evidence:    "no XSS execution detected in headless browser",
	}, nil
}

// findChrome locates a Chrome/Chromium binary.
func findChrome(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	path, found := launcher.LookPath()
	if found {
		return path, nil
	}
	return "", fmt.Errorf("no Chrome/Chromium binary found in PATH")
}
