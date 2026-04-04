package scanner

import (
	"context"
	"net/http"
	"sync"
)

// ExternalBridge is satisfied by toolbridge.Bridge, declared here to avoid
// an import cycle (toolbridge imports scanner for Finding).
type ExternalBridge interface {
	Name() string
	Binary() string
	IsInstalled() bool
	Run(ctx context.Context, target string, client *http.Client) []Finding
}

// RunExternalTools runs a set of external tool bridges against the target and
// returns the aggregated findings. Bridges run concurrently — each bridge
// already carries its own timeout. Pass toolbridge.All() as bridges to run
// every built-in bridge.
func (s *Scanner) RunExternalTools(ctx context.Context, target string, bridges []ExternalBridge) []Finding {
	if len(bridges) == 0 {
		return nil
	}

	var (
		mu       sync.Mutex
		findings []Finding
		wg       sync.WaitGroup
	)

	wg.Add(len(bridges))
	for _, b := range bridges {
		go func(bridge ExternalBridge) {
			defer wg.Done()
			results := bridge.Run(ctx, target, s.client)
			if len(results) > 0 {
				mu.Lock()
				findings = append(findings, results...)
				mu.Unlock()
			}
		}(b)
	}
	wg.Wait()

	return findings
}
