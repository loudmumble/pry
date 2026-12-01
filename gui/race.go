package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"pry-gui/internal/turbo"
)

// QuickRaceRequest configures a 1-click concurrent race-condition probe
// (single-packet HTTP/2 or last-byte-sync HTTP/1.1) from any captured request.
type QuickRaceRequest struct {
	RawRequest string `json:"raw_request"`
	TargetURL  string `json:"target_url"`
	Count      int    `json:"count"`  // 2..50 (default 20)
	Engine     string `json:"engine"` // http2_single_packet | http1_last_byte | http1_threaded
}

// QuickRaceSummary aggregates the concurrent responses so anomalies (e.g.,
// multiple 200 OKs on a single-use coupon or balance transfer) stand out.
type QuickRaceSummary struct {
	TotalSent       int            `json:"total_sent"`
	Engine          string         `json:"engine"`
	StatusCounts    map[int]int    `json:"status_counts"`
	UniqueLengths   int            `json:"unique_lengths"`
	DurationMs      int64          `json:"duration_ms"`
	Results         []turbo.Result `json:"results"`
	PossibleRace    bool           `json:"possible_race"`
	PossibleRaceMsg string         `json:"possible_race_msg,omitempty"`
}

// RunQuickRaceTest fires Count identical copies of RawRequest simultaneously
// via single-packet HTTP/2 (default) or last-byte sync HTTP/1.1 and summarizes
// the resulting status/length distribution.
func (a *App) RunQuickRaceTest(req QuickRaceRequest) (QuickRaceSummary, error) {
	if strings.TrimSpace(req.RawRequest) == "" {
		return QuickRaceSummary{}, fmt.Errorf("raw request is required")
	}
	count := req.Count
	if count <= 0 {
		count = 20
	}
	if count > 50 {
		count = 50
	}
	engineName := strings.TrimSpace(req.Engine)
	if engineName == "" {
		engineName = "http2_single_packet"
	}

	script := fmt.Sprintf(`
function attack(target, wordlists, engine) {
  for (var i = 0; i < %d; i++) {
    engine.queue(target.request, "clone-" + i, "race");
  }
  engine.openGate("race");
}
`, count)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var mu sync.Mutex
	var results []turbo.Result
	eng := turbo.NewEngine(func(r turbo.Result) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}, func(turbo.Stats) {})

	start := time.Now()
	err := eng.Run(ctx, turbo.AttackRequest{
		Script:      script,
		RawRequest:  req.RawRequest,
		TargetURL:   req.TargetURL,
		Engine:      engineName,
		Concurrency: count,
	})
	if err != nil {
		return QuickRaceSummary{}, err
	}

	summary := QuickRaceSummary{
		TotalSent:    count,
		Engine:       engineName,
		StatusCounts: make(map[int]int),
		DurationMs:   time.Since(start).Milliseconds(),
		Results:      results,
	}
	lengths := make(map[int]bool)
	success2xx := 0
	for _, r := range results {
		if r.Status > 0 {
			summary.StatusCounts[r.Status]++
			lengths[r.Length] = true
			if r.Status >= 200 && r.Status < 300 {
				success2xx++
			}
		}
	}
	summary.UniqueLengths = len(lengths)
	if success2xx > 1 {
		summary.PossibleRace = true
		summary.PossibleRaceMsg = fmt.Sprintf("%d/%d concurrent requests returned 2xx — verify idempotency/locking if this endpoint is single-use", success2xx, count)
	}
	return summary, nil
}
