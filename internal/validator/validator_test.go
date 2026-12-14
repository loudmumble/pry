package validator

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/scanner"
)

func TestRegistryCanValidateDispatch(t *testing.T) {
	r := &Registry{}
	r.Register(&SQLiTimingValidator{})
	r.Register(&OpenRedirectValidator{})

	sqli := scanner.Finding{CheckName: "sqli-time-based", URL: "http://example.com", Payload: "1 AND SLEEP(5)"}
	redirect := scanner.Finding{CheckName: "open-redirect", URL: "http://example.com?next=http://evil.com"}
	xss := scanner.Finding{CheckName: "xss-reflected", URL: "http://example.com"}

	// SQLi finding should match SQLi validator
	results := r.ValidateAll(context.Background(), sqli)
	if len(results) == 0 {
		t.Error("expected SQLi validator to produce a result")
	}

	// Redirect finding should match redirect validator
	results = r.ValidateAll(context.Background(), redirect)
	found := false
	for _, res := range results {
		if res.ValidatorID == ValidatorOpenRedirect {
			found = true
		}
	}
	if !found {
		t.Error("expected open redirect validator to match redirect finding")
	}

	// XSS finding should not match any (no headless validator registered)
	results = r.ValidateAll(context.Background(), xss)
	if len(results) != 0 {
		t.Errorf("expected no validators for XSS (headless not registered), got %d", len(results))
	}
}

func TestSQLiTimingValidator_CanValidate(t *testing.T) {
	v := &SQLiTimingValidator{}

	tests := []struct {
		checkName string
		want      bool
	}{
		{"sqli-time-based", true},
		{"sqli-boolean", true},
		{"sql-injection", true},
		{"blind-sql-injection", true}, // contains "sql"
		{"xss-reflected", false},
		{"cors-misconfiguration", false},
	}

	for _, tt := range tests {
		got := v.CanValidate(scanner.Finding{CheckName: tt.checkName})
		if got != tt.want {
			t.Errorf("CanValidate(%q) = %v, want %v", tt.checkName, got, tt.want)
		}
	}
}

func TestSQLiTimingValidator_TimingDelta(t *testing.T) {
	// Create a test server that sleeps based on a query parameter
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sleepParam := r.URL.Query().Get("sleep")
		switch sleepParam {
		case "short":
			time.Sleep(100 * time.Millisecond)
		case "long":
			time.Sleep(4 * time.Second)
		}
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	v := &SQLiTimingValidator{Timeout: 10}

	// Test with a finding where we can control the timing
	f := scanner.Finding{
		CheckName: "sqli-time-based",
		URL:       fmt.Sprintf("%s/?q=1 AND SLEEP(5)--", srv.URL),
		Parameter: "q",
		Payload:   "1 AND SLEEP(5)--",
	}

	// This won't actually detect SQLi because our mock server doesn't parse SQL,
	// but it should run without error
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	result, err := v.Validate(ctx, f)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected a result")
	}
	// Not validated because mock server doesn't have real SQL timing
	t.Logf("result: validated=%v, evidence=%s", result.Validated, result.Evidence)
}

func TestOpenRedirectValidator_Confirmed(t *testing.T) {
	// Create a server that redirects to wherever the "next" param says
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next != "" {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	v := &OpenRedirectValidator{}
	f := scanner.Finding{
		CheckName: "open-redirect",
		URL:       fmt.Sprintf("%s/login?next=http://attacker.com", srv.URL),
		Parameter: "next",
		Payload:   "http://attacker.com",
	}

	result, err := v.Validate(context.Background(), f)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected a result")
	}
	if !result.Validated {
		t.Errorf("expected open redirect to be confirmed, got: %s", result.Evidence)
	}
}

func TestOpenRedirectValidator_LocationHeader(t *testing.T) {
	// Server that sets Location header but returns 302 without actually redirecting
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next != "" {
			w.Header().Set("Location", next)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	v := &OpenRedirectValidator{}
	f := scanner.Finding{
		CheckName: "open-redirect-param",
		URL:       fmt.Sprintf("%s/?next=https://evil.example.com/pwned", srv.URL),
		Parameter: "next",
		Payload:   "https://evil.example.com/pwned",
	}

	// Use a client that doesn't follow redirects
	result, err := v.Validate(context.Background(), f)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("expected a result")
	}
	if !result.Validated {
		t.Errorf("expected open redirect to be confirmed, got: %s", result.Evidence)
	}
}

func TestOpenRedirectValidator_SameHostRedirectNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			http.Redirect(w, r, "/home", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	v := &OpenRedirectValidator{}
	result, err := v.Validate(context.Background(), scanner.Finding{
		CheckName: "redirect-param",
		URL:       srv.URL + "/login?next=/home",
		Parameter: "next",
		Payload:   "/home",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Validated {
		t.Errorf("a redirect that stays on the target must not be confirmed: %s", result.Evidence)
	}
}

func TestSleepPayloads(t *testing.T) {
	payloads := sleepPayloads()
	if len(payloads) != 5 {
		t.Errorf("expected 5 DBMS sleep payload pairs, got %d", len(payloads))
	}
	for _, p := range payloads {
		if p.DBMS == "" || p.Short == "" || p.Long == "" {
			t.Errorf("incomplete sleep payload: %+v", p)
		}
	}
}

func TestReplacePayload(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		param   string
		payload string
		sleep   string
		wantNon bool // should return non-empty
	}{
		{
			name:    "replace SLEEP in URL",
			url:     "http://example.com/?id=1 AND SLEEP(5)--",
			param:   "id",
			payload: "1 AND SLEEP(5)--",
			sleep:   "SLEEP(1)",
			wantNon: true,
		},
		{
			name:    "empty URL",
			url:     "",
			param:   "id",
			payload: "test",
			sleep:   "SLEEP(1)",
			wantNon: false,
		},
	}

	for _, tt := range tests {
		result := replacePayload(tt.url, tt.param, tt.payload, tt.sleep)
		if tt.wantNon && result == "" {
			t.Errorf("%s: expected non-empty result", tt.name)
		}
		if !tt.wantNon && result != "" {
			t.Errorf("%s: expected empty result, got %q", tt.name, result)
		}
		if result != "" {
			if strings.Contains(result, "SLEEP(5)") {
				t.Errorf("%s: original sleep expression not replaced in %q", tt.name, result)
			}
		}
	}
}
