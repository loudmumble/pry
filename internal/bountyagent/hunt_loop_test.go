package bountyagent

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/ai"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/targets"
)

// These tests run the whole hunt loop — crawl, scan, validate, report, stop,
// approval, budget and checkpoint — against a local target, with no AI
// provider configured (the model-driven phases are skipped) and no network.

// huntTarget is a small site with one reflected-XSS bug on /search?q=.
type huntTarget struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string // path?query of every request received
	delay    time.Duration
}

func newHuntTarget(t *testing.T) *huntTarget {
	ht := &huntTarget{}
	ht.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ht.mu.Lock()
		ht.requests = append(ht.requests, r.URL.RequestURI())
		delay := ht.delay
		ht.mu.Unlock()
		if delay > 0 && r.URL.Path == "/search" {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/search?q=hello">search</a> <a href="/about">about</a> <a href="http://outside.invalid/x">elsewhere</a></body></html>`)
		case "/search":
			// The bug: the query is written into the page unescaped.
			fmt.Fprintf(w, "<html><body><p>Results for %s</p></body></html>", r.URL.Query().Get("q"))
		case "/about":
			fmt.Fprintf(w, "<html><body><p>%s</p></body></html>", html.EscapeString("About us"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ht.Close)
	return ht
}

func (ht *huntTarget) seen() []string {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	return append([]string(nil), ht.requests...)
}

// attackRequests counts requests that carried something other than the
// site's own link values — i.e. scanner payloads.
func (ht *huntTarget) attackRequests() int {
	n := 0
	for _, r := range ht.seen() {
		u, err := url.Parse(r)
		if err != nil {
			continue
		}
		for _, vals := range u.Query() {
			for _, v := range vals {
				if v != "hello" {
					n++
				}
			}
		}
	}
	return n
}

func loopConfig() Config {
	cfg := DefaultConfig()
	cfg.ScanProfile = "quick"
	cfg.CrawlDepth = 2
	cfg.MaxCrawlPages = 20
	cfg.RateLimit = 200
	cfg.SubdomainEnum = false
	cfg.NucleiEnabled = false
	cfg.JSDiscoveryEnabled = false
	cfg.ParamDiscovery = false
	cfg.CheckpointEnabled = false
	cfg.CritiqueEnabled = false // critique needs a model
	cfg.ValidationRequired = false
	cfg.DuplicateCheck = false
	cfg.HuntTimeoutMinutes = 2
	return cfg
}

func newLoopAgent(t *testing.T, cfg Config) *BountyAgent {
	t.Helper()
	// The knowledge base, ledger and checkpoints live under the home directory.
	t.Setenv("HOME", t.TempDir())
	return New(nil, scanner.New(4, 5*time.Second), nil, nil, nil, nil, ai.ToolDeps{}, cfg)
}

func loopTarget(ht *huntTarget) targets.Target {
	return targets.Target{ID: "loop-test", Name: "loop test", URLs: []string{ht.URL + "/"}}
}

func stepMessages(r *HuntResult) string {
	var b strings.Builder
	for _, s := range r.Steps {
		b.WriteString(string(s.Phase) + ": " + s.Message + "\n")
	}
	return b.String()
}

func TestHuntLoop_FindsReflectedXSS(t *testing.T) {
	ht := newHuntTarget(t)
	agent := newLoopAgent(t, loopConfig())

	result, err := agent.Hunt(context.Background(), loopTarget(ht), nil)
	if err != nil {
		t.Fatalf("hunt: %v\n%s", err, stepMessages(result))
	}
	if result.Status != StatusDone {
		t.Fatalf("status %s, want done\n%s", result.Status, stepMessages(result))
	}

	crawledSearch := false
	for _, u := range result.CrawledURLs {
		if strings.Contains(u, "outside.invalid") {
			t.Errorf("out-of-scope URL kept after crawl: %s", u)
		}
		if strings.Contains(u, "/search?q=") {
			crawledSearch = true
		}
	}
	if !crawledSearch {
		t.Fatalf("crawl did not find /search: %v", result.CrawledURLs)
	}

	found := false
	for _, f := range result.RawFindings {
		if f.CheckName == "xss-reflected" && strings.Contains(f.URL, "/search") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reflected XSS on /search not found; findings: %+v\n%s", result.RawFindings, stepMessages(result))
	}

	reported := false
	for _, r := range result.Reports {
		if r.VulnType == "xss-reflected" {
			reported = true
		}
	}
	if !reported {
		t.Errorf("no report written for the XSS finding; %d reports", len(result.Reports))
	}
	if agent.Status() != StatusDone {
		t.Errorf("agent status after the hunt is %s", agent.Status())
	}
}

func TestHuntLoop_RejectedPlanSendsNoAttackTraffic(t *testing.T) {
	ht := newHuntTarget(t)
	cfg := loopConfig()
	cfg.RequireApproval = true
	agent := newLoopAgent(t, cfg)

	var sawPlan bool
	result, err := agent.Hunt(context.Background(), loopTarget(ht), func(s HuntStep) {
		if s.Phase == StatusAwaitingApproval {
			sawPlan = true
			if !strings.Contains(s.Data, "/search") {
				t.Errorf("plan does not list the crawled endpoints: %s", s.Data)
			}
			go agent.Reject()
		}
	})
	if !sawPlan {
		t.Fatalf("hunt never asked for approval\n%s", stepMessages(result))
	}
	if err == nil || result.Status != StatusStopped {
		t.Fatalf("rejected hunt: status %s, err %v", result.Status, err)
	}
	if n := ht.attackRequests(); n != 0 {
		t.Errorf("%d attack requests were sent after the plan was rejected: %v", n, ht.seen())
	}
	if len(result.RawFindings) != 0 {
		t.Errorf("findings after rejection: %+v", result.RawFindings)
	}
}

func TestHuntLoop_ApprovedPlanContinues(t *testing.T) {
	ht := newHuntTarget(t)
	cfg := loopConfig()
	cfg.RequireApproval = true
	agent := newLoopAgent(t, cfg)

	result, err := agent.Hunt(context.Background(), loopTarget(ht), func(s HuntStep) {
		if s.Phase == StatusAwaitingApproval {
			go agent.Approve()
		}
	})
	if err != nil || result.Status != StatusDone {
		t.Fatalf("approved hunt: status %s, err %v\n%s", result.Status, err, stepMessages(result))
	}
	if ht.attackRequests() == 0 {
		t.Error("approved hunt sent no scan traffic")
	}
}

func TestHuntLoop_StopInterruptsScan(t *testing.T) {
	ht := newHuntTarget(t)
	ht.delay = 2 * time.Second // every probe of /search is slow
	cfg := loopConfig()
	cfg.CheckpointEnabled = true
	agent := newLoopAgent(t, cfg)

	var once sync.Once
	var stoppedAt time.Time
	result, err := agent.Hunt(context.Background(), loopTarget(ht), func(s HuntStep) {
		if s.Phase == StatusScan && strings.Contains(s.Message, "Scanning http") {
			once.Do(func() {
				stoppedAt = time.Now()
				go agent.Stop()
			})
		}
	})
	if stoppedAt.IsZero() {
		t.Fatalf("scan phase never started\n%s", stepMessages(result))
	}
	if result.Status != StatusStopped || err == nil {
		t.Fatalf("status %s, err %v; want stopped", result.Status, err)
	}
	if wait := time.Since(stoppedAt); wait > 15*time.Second {
		t.Errorf("Hunt returned %s after Stop; the scan in flight was not interrupted", wait.Round(time.Second))
	}
	if agent.Status() != StatusStopped {
		t.Errorf("agent status %s after stop", agent.Status())
	}
	if !strings.Contains(stepMessages(result), "progress saved") {
		t.Errorf("stop did not report a saved checkpoint\n%s", stepMessages(result))
	}

	// Starting again resumes from the checkpoint instead of crawling afresh.
	ht.mu.Lock()
	ht.delay = 0
	ht.mu.Unlock()
	again, err := agent.Hunt(context.Background(), loopTarget(ht), nil)
	if err != nil || again.Status != StatusDone {
		t.Fatalf("resumed hunt: status %s, err %v\n%s", again.Status, err, stepMessages(again))
	}
	if !strings.Contains(stepMessages(again), "Resuming from checkpoint") {
		t.Errorf("second hunt did not resume\n%s", stepMessages(again))
	}
}

func TestHuntLoop_RequestBudget(t *testing.T) {
	ht := newHuntTarget(t)
	cfg := loopConfig()
	cfg.MaxRequests = 1
	agent := newLoopAgent(t, cfg)

	result, err := agent.Hunt(context.Background(), loopTarget(ht), nil)
	if err != nil {
		t.Fatalf("hunt: %v", err)
	}
	if !strings.Contains(stepMessages(result), "Request budget of 1 reached") {
		t.Errorf("budget not enforced\n%s", stepMessages(result))
	}
	if result.Ledger.Budget != 1 || !result.Ledger.Exhausted {
		t.Errorf("ledger summary %+v", result.Ledger)
	}
	if got := result.Ledger.BySource[string(LedgerScan)]; got > 1 {
		t.Errorf("%d URLs scanned with a budget of 1", got)
	}
}

func TestHuntLoop_OneHuntAtATime(t *testing.T) {
	ht := newHuntTarget(t)
	ht.delay = time.Second
	agent := newLoopAgent(t, loopConfig())

	started := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		agent.Hunt(context.Background(), loopTarget(ht), func(s HuntStep) { once.Do(func() { close(started) }) })
	}()
	<-started
	second, err := agent.Hunt(context.Background(), loopTarget(ht), nil)
	if err == nil || second.Status != StatusError {
		t.Errorf("second concurrent hunt: status %s, err %v; want an error", second.Status, err)
	}
	agent.Stop()
	<-done
}
