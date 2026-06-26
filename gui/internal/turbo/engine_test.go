package turbo

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// collect runs an attack and returns the emitted results once the engine signals
// done. Engine reuse is one-shot per attack, matching production usage.
func collect(t *testing.T, eng *Engine, req AttackRequest) []Result {
	t.Helper()
	var mu sync.Mutex
	var out []Result
	done := make(chan struct{})
	e2 := NewEngine(
		func(r Result) { mu.Lock(); out = append(out, r); mu.Unlock() },
		func(Stats) { close(done) },
	)
	if err := e2.Run(context.Background(), req); err != nil {
		t.Fatalf("Run: %v", err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("attack did not finish")
	}
	return out
}

func rawGET(host string) string {
	return "GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
}

// TestThreadedEngine — the throughput engine sends every queued request and
// reports correct statuses through a real keep-alive connection.
func TestThreadedEngine(t *testing.T) {
	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
		io.WriteString(w, "ok")
	}))
	defer ts.Close()

	results := collect(t, nil, AttackRequest{
		Script:      `function attack(t,w,e){ for(var i=0;i<8;i++){ e.queue(t.request, "p"+i); } }`,
		RawRequest:  rawGET(strings.TrimPrefix(ts.URL, "http://")),
		TargetURL:   ts.URL,
		Engine:      "http1_threaded",
		Concurrency: 3,
	})

	if len(results) != 8 {
		t.Fatalf("expected 8 results, got %d", len(results))
	}
	for _, r := range results {
		if r.Error != "" || r.Status != 200 {
			t.Fatalf("bad result: status=%d err=%q", r.Status, r.Error)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 8 {
		t.Fatalf("server saw %d requests, expected 8", got)
	}
}

// TestLastByteSyncEngine — proves the last-byte engine completes only after the
// final byte is released. The raw server signals the instant a request becomes
// complete; with the head withheld, no request may complete before the engine's
// synchronized release, and then all of them complete in a tight cluster.
func TestLastByteSyncEngine(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var completions []time.Time
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				// Read the request: headers terminate at a blank line (GET, no body).
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break // request complete — the final byte has arrived
					}
				}
				mu.Lock()
				completions = append(completions, time.Now())
				mu.Unlock()
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(conn)
		}
	}()

	const n = 15
	results := collect(t, nil, AttackRequest{
		Script:     fmt.Sprintf(`function attack(t,w,e){ for(var i=0;i<%d;i++){ e.queue(t.request, "p"+i, "race"); } e.openGate("race"); }`, n),
		RawRequest: rawGET(ln.Addr().String()),
		TargetURL:  "http://" + ln.Addr().String(),
		Engine:     "http1_last_byte",
	})

	if len(results) != n {
		t.Fatalf("expected %d results, got %d", n, len(results))
	}
	for _, r := range results {
		if r.Error != "" || r.Status != 200 {
			t.Fatalf("bad result: status=%d err=%q", r.Status, r.Error)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(completions) != n {
		t.Fatalf("server completed %d requests, expected %d", len(completions), n)
	}
	// Synchronization: all final bytes land in a tight window. (Generous bound to
	// stay stable in CI while still proving they were released together rather
	// than trickling in as whole requests were dialed.)
	var min, max time.Time
	for i, ts := range completions {
		if i == 0 || ts.Before(min) {
			min = ts
		}
		if i == 0 || ts.After(max) {
			max = ts
		}
	}
	if spread := max.Sub(min); spread > 250*time.Millisecond {
		t.Fatalf("last-byte release not synchronized: %v spread across %d requests", spread, n)
	}
}

// TestH2SinglePacketEngine — the HTTP/2 single-packet attack must speak real h2
// against an h2 server: every queued request becomes a multiplexed stream and
// gets its response mapped back to the right payload.
func TestH2SinglePacketEngine(t *testing.T) {
	var hits int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("server saw %s, expected HTTP/2", r.Proto)
		}
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
		io.WriteString(w, "ok")
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()

	const n = 12
	results := collect(t, nil, AttackRequest{
		Script:     fmt.Sprintf(`function attack(t,w,e){ for(var i=0;i<%d;i++){ e.queue(t.request, "p"+i, "race"); } e.openGate("race"); }`, n),
		RawRequest: rawGET(strings.TrimPrefix(ts.URL, "https://")),
		TargetURL:  ts.URL,
		Engine:     "http2_single_packet",
	})

	if len(results) != n {
		t.Fatalf("expected %d results, got %d", n, len(results))
	}
	seen := map[string]bool{}
	for _, r := range results {
		if r.Error != "" || r.Status != 200 {
			t.Fatalf("bad result: payload=%q status=%d err=%q", r.Payload, r.Status, r.Error)
		}
		seen[r.Payload] = true
	}
	if len(seen) != n {
		t.Fatalf("expected %d distinct payloads mapped, got %d", n, len(seen))
	}
	if got := atomic.LoadInt32(&hits); got != n {
		t.Fatalf("server saw %d h2 requests, expected %d", got, n)
	}
}

// TestH2RequiresTLS — single-packet over a plain http target must fail loudly,
// not silently degrade.
func TestH2RequiresTLS(t *testing.T) {
	results := collect(t, nil, AttackRequest{
		Script:     `function attack(t,w,e){ e.queue(t.request, "x", "g"); e.openGate("g"); }`,
		RawRequest: rawGET("127.0.0.1:1"),
		TargetURL:  "http://127.0.0.1:1",
		Engine:     "http2_single_packet",
	})
	if len(results) != 1 || results[0].Error == "" {
		t.Fatalf("expected a single error result, got %+v", results)
	}
	if !strings.Contains(results[0].Error, "https") {
		t.Fatalf("error should explain the https requirement, got %q", results[0].Error)
	}
}
