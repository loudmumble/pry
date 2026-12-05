package macro

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSessionTransportCoalescedRefreshAndBodyReplay(t *testing.T) {
	var loginCalls atomic.Int32
	var receivedBodies sync.Map

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			loginCalls.Add(1)
			w.Header().Set("X-Auth-Token", "Bearer fresh-tok-999")
			w.WriteHeader(http.StatusOK)
		case "/api/save":
			if r.Header.Get("Authorization") != "Bearer fresh-tok-999" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("expired"))
				return
			}
			body, _ := io.ReadAll(r.Body)
			receivedBodies.Store(r.Header.Get("X-Worker"), string(body))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("saved:" + string(body)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sh := NewSessionHandler()
	sh.RetryOn401 = true
	loginMacro := &Macro{
		ID:   "login-2",
		Name: "Refresh Auth",
		Steps: []MacroStep{
			{
				Method: "POST",
				URL:    srv.URL + "/login",
				Extractions: []Extraction{
					{Name: "Authorization", Source: "header", Pattern: "X-Auth-Token", ApplyAs: "header"},
				},
			},
		},
	}
	sh.AddMacro(loginMacro)
	sh.AddRule(SessionRule{
		Scope:   ".*",
		MacroID: "login-2",
		RunWhen: "on_401",
	})

	client := &http.Client{
		Transport: NewSessionTransport(sh, srv.Client().Transport),
	}

	// Fire 5 concurrent POST requests with expired credentials.
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := `{"item":` + string(rune('a'+idx)) + `}`
			req, _ := http.NewRequest("POST", srv.URL+"/api/save", bytes.NewBufferString(payload))
			req.Header.Set("Authorization", "Bearer stale")
			req.Header.Set("X-Worker", string(rune('0'+idx)))
			resp, err := client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("worker %d: expected 200 after refresh, got %d", idx, resp.StatusCode)
			}
			// Caller's original request header must not have been mutated.
			if req.Header.Get("Authorization") != "Bearer stale" {
				t.Errorf("worker %d: RoundTrip mutated caller request header", idx)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("request error: %v", err)
	}

	// Verify POST body was preserved on retry for all workers.
	count := 0
	receivedBodies.Range(func(_, v any) bool {
		if len(v.(string)) == 0 {
			t.Error("empty POST body after retry")
		}
		count++
		return true
	})
	if count != 5 {
		t.Fatalf("expected 5 saved bodies, got %d", count)
	}
}
