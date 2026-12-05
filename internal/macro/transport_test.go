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

func TestSessionTransportOversizedBodyErrors(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sh := NewSessionHandler()
	client := &http.Client{Transport: NewSessionTransport(sh, srv.Client().Transport)}

	oversized := bytes.Repeat([]byte("a"), maxSessionRetryBodyBytes+64)
	req, _ := http.NewRequest("POST", srv.URL+"/upload", bytes.NewReader(oversized))
	_, err := client.Do(req)
	if err == nil {
		t.Fatal("expected error for oversized request body, got nil")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected oversized request not to be forwarded, got %d hits", hits.Load())
	}
}

func TestSessionTransportOriginScopedCache(t *testing.T) {
	var originBAuth atomic.Value
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("X-Token", "Bearer secret-a")
			w.WriteHeader(http.StatusOK)
		default:
			if r.Header.Get("Authorization") != "Bearer secret-a" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srvA.Close()

	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originBAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer srvB.Close()

	sh := NewSessionHandler()
	sh.RetryOn401 = true
	sh.AddMacro(&Macro{
		ID: "login-a",
		Steps: []MacroStep{{
			Method: "POST",
			URL:    srvA.URL + "/login",
			Extractions: []Extraction{{
				Name: "Authorization", Source: "header", Pattern: "X-Token", ApplyAs: "header",
			}},
		}},
	})
	sh.AddRule(SessionRule{Scope: srvA.URL, MacroID: "login-a", RunWhen: "on_401"})

	client := &http.Client{Transport: NewSessionTransport(sh, http.DefaultTransport)}

	// Trigger refresh on origin A.
	respA, err := client.Get(srvA.URL + "/protected")
	if err != nil {
		t.Fatalf("origin A request failed: %v", err)
	}
	_ = respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on origin A after refresh, got %d", respA.StatusCode)
	}

	// Request to origin B must NOT receive origin A's cached Authorization header.
	respB, err := client.Get(srvB.URL + "/public")
	if err != nil {
		t.Fatalf("origin B request failed: %v", err)
	}
	_ = respB.Body.Close()
	if got, _ := originBAuth.Load().(string); got != "" {
		t.Fatalf("cached Authorization leaked to origin B: %q", got)
	}
}

func TestSessionTransportPreservesBodyTokenRefresh(t *testing.T) {
	var seenBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"csrf":"fresh-csrf-777"}`))
		case "/submit":
			b, _ := io.ReadAll(r.Body)
			if !bytes.Contains(b, []byte("fresh-csrf-777")) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			seenBody.Store(string(b))
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	sh := NewSessionHandler()
	sh.RetryOn401 = true
	sh.AddMacro(&Macro{
		ID: "csrf-refresh",
		Steps: []MacroStep{{
			Method: "GET",
			URL:    srv.URL + "/csrf",
			Extractions: []Extraction{{
				Name: "csrf", Source: "json", Pattern: "$.csrf", ApplyAs: "body_replace",
			}},
		}},
	})
	sh.AddRule(SessionRule{Scope: ".*", MacroID: "csrf-refresh", RunWhen: "on_403"})

	client := &http.Client{Transport: NewSessionTransport(sh, srv.Client().Transport)}
	req, _ := http.NewRequest("POST", srv.URL+"/submit", bytes.NewBufferString("csrf={{csrf}}&msg=hi"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("submit failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after body_replace CSRF refresh, got %d", resp.StatusCode)
	}
	if got, _ := seenBody.Load().(string); got != "csrf=fresh-csrf-777&msg=hi" {
		t.Fatalf("expected refreshed body on retry, got %q", got)
	}
}
