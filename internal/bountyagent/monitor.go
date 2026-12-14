package bountyagent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/pry/internal/crawler"
	"github.com/loudmumble/pry/internal/targets"
)

// MonitorConfig controls continuous monitoring behavior.
type MonitorConfig struct {
	Interval     time.Duration `json:"interval"`       // How often to check (default 1h)
	ScanProfile  string        `json:"scan_profile"`   // Profile for new-endpoint scans
	ScanOnChange bool          `json:"scan_on_change"` // Auto-scan when changes detected
}

// DefaultMonitorConfig returns sensible defaults.
func DefaultMonitorConfig() MonitorConfig {
	return MonitorConfig{
		Interval:     1 * time.Hour,
		ScanProfile:  "quick",
		ScanOnChange: true,
	}
}

// MonitorEvent represents a detected change during monitoring.
type MonitorEvent struct {
	Type      string    `json:"type"` // "new_endpoint", "changed_response", "new_subdomain", "endpoint_removed"
	URL       string    `json:"url"`
	Detail    string    `json:"detail"`
	Timestamp time.Time `json:"timestamp"`
}

// MonitorCallback is called when changes are detected.
type MonitorCallback func(event MonitorEvent)

// Monitor watches a target for changes and triggers re-scans.
type Monitor struct {
	target   targets.Target
	config   MonitorConfig
	callback MonitorCallback

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc

	// Baseline state for comparison
	knownURLs     map[string]bool
	contentHashes map[string]string // URL → SHA256 of response body
}

// NewMonitor creates a continuous monitor for a target.
func NewMonitor(target targets.Target, cfg MonitorConfig, cb MonitorCallback) *Monitor {
	return &Monitor{
		target:        target,
		config:        cfg,
		callback:      cb,
		knownURLs:     make(map[string]bool),
		contentHashes: make(map[string]string),
	}
}

// Start begins continuous monitoring. Blocks until context is cancelled.
func (m *Monitor) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if m.config.Interval <= 0 {
		// time.NewTicker panics on a non-positive interval.
		m.config.Interval = DefaultMonitorConfig().Interval
	}
	m.mu.Lock()
	m.running = true
	m.cancel = cancel
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()

	// Initial baseline
	m.emit(MonitorEvent{Type: "monitor_start", Detail: "Building initial baseline...", Timestamp: time.Now()})
	m.buildBaseline(ctx)
	m.emit(MonitorEvent{Type: "monitor_start", Detail: fmt.Sprintf("Baseline: %d URLs tracked", len(m.knownURLs)), Timestamp: time.Now()})

	// Poll loop
	ticker := time.NewTicker(m.config.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			m.emit(MonitorEvent{Type: "monitor_stop", Detail: "Monitoring stopped", Timestamp: time.Now()})
			return
		case <-ticker.C:
			m.checkForChanges(ctx)
		}
	}
}

// Stop cancels monitoring.
func (m *Monitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
	}
}

// Running returns whether the monitor is active.
func (m *Monitor) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

func (m *Monitor) emit(event MonitorEvent) {
	if m.callback != nil {
		m.callback(event)
	}
}

func (m *Monitor) buildBaseline(ctx context.Context) {
	// Crawl to discover current URLs
	urls := m.crawlTarget(ctx)
	for _, u := range urls {
		m.knownURLs[u] = true
	}

	// Hash responses for change detection
	client := &http.Client{Timeout: 10 * time.Second}
	for _, u := range urls {
		hash := m.hashResponse(ctx, client, u)
		if hash != "" {
			m.contentHashes[u] = hash
		}
	}
}

func (m *Monitor) checkForChanges(ctx context.Context) {
	m.emit(MonitorEvent{Type: "check_start", Detail: "Checking for changes...", Timestamp: time.Now()})

	// Re-crawl
	currentURLs := m.crawlTarget(ctx)
	currentSet := make(map[string]bool)
	for _, u := range currentURLs {
		currentSet[u] = true
	}

	// Detect new endpoints
	var newURLs []string
	for _, u := range currentURLs {
		if !m.knownURLs[u] {
			newURLs = append(newURLs, u)
			m.knownURLs[u] = true
			m.emit(MonitorEvent{
				Type:      "new_endpoint",
				URL:       u,
				Detail:    "New endpoint discovered",
				Timestamp: time.Now(),
			})
		}
	}

	// Detect removed endpoints
	for u := range m.knownURLs {
		if !currentSet[u] {
			m.emit(MonitorEvent{
				Type:      "endpoint_removed",
				URL:       u,
				Detail:    "Endpoint no longer accessible",
				Timestamp: time.Now(),
			})
		}
	}

	// Check for content changes on existing URLs (sample up to 20)
	client := &http.Client{Timeout: 10 * time.Second}
	checked := 0
	for _, u := range currentURLs {
		if checked >= 20 {
			break
		}
		oldHash, exists := m.contentHashes[u]
		if !exists {
			continue
		}
		newHash := m.hashResponse(ctx, client, u)
		if newHash != "" && newHash != oldHash {
			m.contentHashes[u] = newHash
			m.emit(MonitorEvent{
				Type:      "changed_response",
				URL:       u,
				Detail:    fmt.Sprintf("Content changed (hash: %s → %s)", oldHash[:8], newHash[:8]),
				Timestamp: time.Now(),
			})
		}
		checked++
	}

	if len(newURLs) > 0 {
		m.emit(MonitorEvent{
			Type:      "changes_detected",
			Detail:    fmt.Sprintf("%d new endpoints found", len(newURLs)),
			Timestamp: time.Now(),
		})
	} else {
		m.emit(MonitorEvent{
			Type:      "no_changes",
			Detail:    fmt.Sprintf("No changes detected (%d URLs checked)", len(currentURLs)),
			Timestamp: time.Now(),
		})
	}
}

func (m *Monitor) crawlTarget(ctx context.Context) []string {
	var seeds []string
	for _, u := range m.target.URLs {
		if m.target.Scope.IsInScope(u) {
			seeds = append(seeds, u)
		}
	}
	if len(seeds) == 0 {
		return nil
	}

	cfg := crawler.CrawlConfig{
		Seeds:       seeds,
		MaxDepth:    2,
		MaxPages:    100,
		Concurrency: 3,
		Timeout:     10 * time.Second,
	}
	c := crawler.New(cfg)
	graph, err := c.Start(ctx)
	if err != nil || graph == nil {
		return nil
	}

	var urls []string
	for u := range graph.Nodes {
		if m.target.Scope.IsInScope(u) {
			urls = append(urls, u)
		}
	}
	return urls
}

func (m *Monitor) hashResponse(ctx context.Context, client *http.Client, url string) string {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	h := sha256.New()
	// Hash status + key headers + body
	fmt.Fprintf(h, "%d:", resp.StatusCode)
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		fmt.Fprintf(h, "ct:%s:", ct)
	}
	io.Copy(h, io.LimitReader(resp.Body, 1<<20)) // 1MB max

	return fmt.Sprintf("%x", h.Sum(nil))
}

// ExtractBaseDomain extracts the base domain from a URL for subdomain
// enumeration. It returns "" for IP addresses and single-label hosts such as
// localhost, which have no subdomains to enumerate.
func ExtractBaseDomain(rawURL string) string {
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}
