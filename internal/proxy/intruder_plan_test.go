package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The planned count is exact: combinations a processor skips are neither sent
// nor counted, and the number of results equals the plan.
func TestRunIntruderPlanMatchesSent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	planned := -2
	cfg := IntruderConfig{
		Template:    "GET /?q=§x§ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		Payloads:    []string{"a", "skip-me", "b", "skip-too"},
		AttackType:  AttackSniper,
		Concurrency: 2,
		Processor:   &PayloadProcessor{Rules: []ProcessingRule{{Type: "skip_if_matches", Value: "skip"}}},
		OnPlan:      func(n int) { planned = n },
	}
	ch := make(chan IntruderResult, 16)
	go func() { _ = RunIntruder(context.Background(), cfg, ch) }()
	got := 0
	for range ch {
		got++
	}
	if planned != 2 || got != 2 {
		t.Fatalf("planned %d, sent %d; want 2 and 2", planned, got)
	}
}

func TestRunIntruderPlanUnknownForRecursiveGrep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("no match")) }))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	planned := -2
	cfg := IntruderConfig{
		Template:      "GET /?q=§x§ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		AttackType:    AttackSniper,
		RecursiveGrep: &RecursiveGrepConfig{Pattern: `token=(\w+)`, InitialValue: "a", MaxRequests: 3, Group: 1},
		OnPlan:        func(n int) { planned = n },
	}
	ch := make(chan IntruderResult, 16)
	go func() { _ = RunIntruder(context.Background(), cfg, ch) }()
	for range ch {
	}
	if planned != -1 {
		t.Fatalf("planned = %d, want -1", planned)
	}
}
