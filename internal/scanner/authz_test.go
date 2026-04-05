package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBodySimilarity_Identical(t *testing.T) {
	sim := bodySimilarity("hello world", "hello world")
	if sim != 1.0 {
		t.Errorf("expected 1.0 for identical strings, got %f", sim)
	}
}

func TestBodySimilarity_Empty(t *testing.T) {
	sim := bodySimilarity("", "hello")
	if sim != 0.0 {
		t.Errorf("expected 0.0 when one string is empty, got %f", sim)
	}
	sim = bodySimilarity("hello", "")
	if sim != 0.0 {
		t.Errorf("expected 0.0 when one string is empty, got %f", sim)
	}
}

func TestBodySimilarity_BothEmpty(t *testing.T) {
	sim := bodySimilarity("", "")
	if sim != 1.0 {
		t.Errorf("expected 1.0 for both empty, got %f", sim)
	}
}

func TestBodySimilarity_CompletelyDifferent(t *testing.T) {
	sim := bodySimilarity("aaaa", "zzzz")
	if sim > 0.1 {
		t.Errorf("expected low similarity for completely different strings, got %f", sim)
	}
}

func TestBodySimilarity_Similar(t *testing.T) {
	a := "user profile data with sensitive info"
	b := "user profile data with sensitive info and extra"
	sim := bodySimilarity(a, b)
	if sim < 0.7 {
		t.Errorf("expected high similarity for similar strings, got %f", sim)
	}
}

func TestBigrams(t *testing.T) {
	bg := bigrams("abc")
	if bg["ab"] != 1 || bg["bc"] != 1 {
		t.Errorf("unexpected bigrams: %v", bg)
	}
	if len(bg) != 2 {
		t.Errorf("expected 2 bigrams, got %d", len(bg))
	}
}

func TestBigrams_Short(t *testing.T) {
	bg := bigrams("a")
	if len(bg) != 0 {
		t.Errorf("expected 0 bigrams for single char, got %d", len(bg))
	}
}

func TestAuthzTester_BOLA(t *testing.T) {
	// Server returns 200 with same body regardless of auth -- missing auth entirely.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `{"id": 1, "name": "admin", "email": "admin@example.com"}`)
	}))
	defer server.Close()

	tester := &AuthzTester{
		UserAAuth: AuthConfig{Headers: map[string]string{"Authorization": "Bearer admin-token"}},
		UserBAuth: AuthConfig{Headers: map[string]string{"Authorization": "Bearer user-token"}},
		Threshold: 0.80,
	}

	req, _ := http.NewRequest("GET", server.URL+"/api/users/1", nil)
	results, err := tester.Test(context.Background(), []*http.Request{req})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if !r.IsVulnerable {
		t.Errorf("expected vulnerable=true (missing auth), got false. reason=%s", r.Reason)
	}
	if r.UserAStatus != 200 || r.UserBStatus != 200 || r.NoAuthStatus != 200 {
		t.Errorf("expected all 200, got A=%d B=%d NoAuth=%d", r.UserAStatus, r.UserBStatus, r.NoAuthStatus)
	}
}

func TestAuthzTester_ProperAuth(t *testing.T) {
	// Server checks Authorization header properly.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch auth {
		case "Bearer admin-token":
			w.WriteHeader(200)
			fmt.Fprint(w, `{"id": 1, "name": "admin"}`)
		case "Bearer user-token":
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error": "forbidden"}`)
		default:
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error": "unauthorized"}`)
		}
	}))
	defer server.Close()

	tester := &AuthzTester{
		UserAAuth: AuthConfig{Headers: map[string]string{"Authorization": "Bearer admin-token"}},
		UserBAuth: AuthConfig{Headers: map[string]string{"Authorization": "Bearer user-token"}},
		Threshold: 0.80,
	}

	req, _ := http.NewRequest("GET", server.URL+"/api/admin/settings", nil)
	results, err := tester.Test(context.Background(), []*http.Request{req})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if r.IsVulnerable {
		t.Errorf("expected not vulnerable (proper auth), got vulnerable. reason=%s", r.Reason)
	}
	if r.UserAStatus != 200 {
		t.Errorf("expected UserA=200, got %d", r.UserAStatus)
	}
	if r.UserBStatus != 403 {
		t.Errorf("expected UserB=403, got %d", r.UserBStatus)
	}
	if r.NoAuthStatus != 401 {
		t.Errorf("expected NoAuth=401, got %d", r.NoAuthStatus)
	}
}

func TestAuthzTester_Scope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()

	tester := &AuthzTester{
		UserAAuth: AuthConfig{Headers: map[string]string{"Authorization": "Bearer a"}},
		UserBAuth: AuthConfig{Headers: map[string]string{"Authorization": "Bearer b"}},
		Scope:     []string{"/api/admin"},
	}

	reqIn, _ := http.NewRequest("GET", server.URL+"/api/admin/users", nil)
	reqOut, _ := http.NewRequest("GET", server.URL+"/api/public/health", nil)

	results, err := tester.Test(context.Background(), []*http.Request{reqIn, reqOut})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result (scope filter), got %d", len(results))
	}
	if results[0].URL != reqIn.URL.String() {
		t.Errorf("expected tested URL to match /api/admin, got %s", results[0].URL)
	}
}

func TestAuthzTester_Empty(t *testing.T) {
	tester := &AuthzTester{}
	results, err := tester.Test(context.Background(), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if results != nil {
		t.Errorf("expected nil results for empty input, got %v", results)
	}
}
