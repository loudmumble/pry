package scanner

import (
	"context"
	"testing"
)

func TestVerifyDOMXSS_Stub(t *testing.T) {
	sc := New(1, 0)

	// Should return false with an informational error in CLI mode
	verified, err := sc.VerifyDOMXSS(context.Background(), "https://example.com", "<script>alert(1)</script>")
	if verified {
		t.Error("expected false in CLI stub")
	}
	if err == nil {
		t.Error("expected informational error from CLI stub")
	}
}

func TestVerifyDOMXSS_EmptyURL(t *testing.T) {
	sc := New(1, 0)
	_, err := sc.VerifyDOMXSS(context.Background(), "", "payload")
	if err == nil {
		t.Error("expected error for empty URL")
	}
}

func TestVerifyDOMXSS_EmptyPayload(t *testing.T) {
	sc := New(1, 0)
	_, err := sc.VerifyDOMXSS(context.Background(), "https://example.com", "")
	if err == nil {
		t.Error("expected error for empty payload")
	}
}
