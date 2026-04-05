package scanner

import (
	"context"
	"fmt"
)

// VerifyDOMXSS attempts headless browser verification of a DOM-based XSS
// payload. Returns (true, nil) if the payload fires, (false, nil) if it does
// not, or (false, err) if verification could not be performed.
//
// The CLI module does not include go-rod/rod (which requires CGO-incompatible
// dependencies), so this is a stub that always returns false with an
// informational error. The GUI module (which has rod as a dependency) provides
// a real implementation via App.VerifyDOMXSS in gui/app.go.
func (s *Scanner) VerifyDOMXSS(ctx context.Context, targetURL, payload string) (bool, error) {
	if targetURL == "" {
		return false, fmt.Errorf("target URL is required")
	}
	if payload == "" {
		return false, fmt.Errorf("payload is required")
	}
	return false, fmt.Errorf("headless DOM XSS verification not available in CLI mode; use the GUI for browser-based verification")
}
