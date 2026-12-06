package scanner

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// ScanConfig holds configuration for a queued scan job.
type ScanConfig struct {
	ProfileName   string   // scan profile to use (quick, normal, deep, api, passive)
	CheckNames    []string // explicit check list; overrides ProfileName if non-empty
	Concurrency   int      // per-job concurrency; 0 = use scanner default
	Timeout       time.Duration
	Auth          *AuthConfig
	ScopePatterns []string
}

// ScanJob represents a single scan in the queue.
type ScanJob struct {
	ID       string       `json:"id"`
	URL      string       `json:"url"`
	Config   ScanConfig   `json:"config"`
	Status   string       `json:"status"` // "pending", "running", "paused", "completed", "stopped"
	Progress ScanProgress `json:"progress"`

	Cancel   context.CancelFunc `json:"-"`
	scanner  *Scanner
	findings []Finding
}

// ScanResult is emitted when a scan job completes.
type ScanResult struct {
	JobID    string    `json:"job_id"`
	Findings []Finding `json:"findings"`
	Error    string    `json:"error,omitempty"`
}

// ScanQueue manages concurrent scan jobs with configurable parallelism.
type ScanQueue struct {
	mu      sync.Mutex
	items   []*ScanJob
	maxConc int
	running int
	results chan *ScanResult
	nextID  int
	wg      sync.WaitGroup
}

// NewScanQueue creates a queue with the given max concurrent scans.
// If maxConc <= 0, defaults to 2.
func NewScanQueue(maxConc int) *ScanQueue {
	if maxConc <= 0 {
		maxConc = 2
	}
	return &ScanQueue{
		maxConc: maxConc,
		results: make(chan *ScanResult, 64),
	}
}

// Results returns the channel where completed scan results are sent.
func (q *ScanQueue) Results() <-chan *ScanResult {
	return q.results
}

// Add enqueues a new scan job and returns its ID.
func (q *ScanQueue) Add(targetURL string, config ScanConfig) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.nextID++
	job := &ScanJob{
		ID:     fmt.Sprintf("scan-%d", q.nextID),
		URL:    targetURL,
		Config: config,
		Status: "pending",
	}
	q.items = append(q.items, job)
	return job.ID
}

// Start begins processing the queue. It launches pending jobs up to maxConc.
// Non-blocking: returns immediately. Call repeatedly or after a job completes
// to keep the queue moving, or use the results channel to trigger next runs.
func (q *ScanQueue) Start() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.startLocked()
}

func (q *ScanQueue) startLocked() {
	for _, job := range q.items {
		if q.running >= q.maxConc {
			break
		}
		if job.Status != "pending" {
			continue
		}
		job.Status = "running"
		q.running++
		q.wg.Add(1)
		go q.runJob(job)
	}
}

func (q *ScanQueue) runJob(job *ScanJob) {
	defer q.wg.Done()

	conc := job.Config.Concurrency
	if conc <= 0 {
		conc = 4
	}
	timeout := job.Config.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	s := New(conc, timeout)
	// Bug 2 fix: rateTicker is never stopped after Scan() completes, leaking
	// the underlying goroutine. Close() stops it.
	defer s.Close()

	// Bug 1 fix: Stop() sets status to "stopped" but the scan runs to
	// completion because there is no cancellation mechanism. Create a per-job
	// context so Stop() can cancel the running scan's check loop.
	ctx, cancel := context.WithCancel(context.Background())
	s.SetContext(ctx)

	q.mu.Lock()
	job.Cancel = cancel
	q.mu.Unlock()

	// Apply auth if configured.
	if job.Config.Auth != nil {
		s.SetAuth(job.Config.Auth)
	}

	// Apply scope if configured.
	if len(job.Config.ScopePatterns) > 0 {
		s.SetScopePatterns(job.Config.ScopePatterns)
	}

	// Apply profile or explicit check filter.
	if len(job.Config.CheckNames) > 0 {
		s.FilterChecks(job.Config.CheckNames)
	} else if job.Config.ProfileName != "" {
		if p := GetProfile(job.Config.ProfileName); p != nil {
			if p.Checks != nil {
				s.FilterChecks(p.Checks)
			}
		}
	}

	// Wire progress back to the job.
	q.mu.Lock()
	job.scanner = s
	q.mu.Unlock()

	s.OnProgress = func(p ScanProgress) {
		q.mu.Lock()
		job.Progress = p
		q.mu.Unlock()
	}

	findings := s.Scan(job.URL)

	q.mu.Lock()
	job.findings = findings
	if job.Status != "stopped" {
		job.Status = "completed"
		job.Progress.ChecksCompleted = job.Progress.ChecksTotal
	}
	job.Progress.FindingsCount = len(findings)
	q.running--
	// Try to start next pending jobs.
	q.startLocked()
	q.mu.Unlock()

	select {
	case q.results <- &ScanResult{
		JobID:    job.ID,
		Findings: findings,
	}:
	default:
		// Drop result notification if caller is not draining Results() to prevent goroutine leaks.
	}
}

// Pause pauses a running scan job.
func (q *ScanQueue) Pause(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, job := range q.items {
		if job.ID == id && job.Status == "running" && job.scanner != nil {
			job.scanner.Pause()
			job.Status = "paused"
			return true
		}
	}
	return false
}

// Resume resumes a paused scan job.
func (q *ScanQueue) Resume(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, job := range q.items {
		if job.ID == id && job.Status == "paused" && job.scanner != nil {
			job.scanner.Resume()
			job.Status = "running"
			return true
		}
	}
	return false
}

// Stop stops a running or paused scan job. The job is marked "stopped",
// its context is cancelled so runChecks breaks out of the check loop,
// and its scanner is resumed so any blocked waitIfPaused unblocks.
func (q *ScanQueue) Stop(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, job := range q.items {
		if job.ID == id && (job.Status == "running" || job.Status == "paused") {
			if job.Cancel != nil {
				job.Cancel()
			}
			if job.scanner != nil {
				// Resume first so any blocked waitIfPaused unblocks.
				job.scanner.Resume()
			}
			job.Status = "stopped"
			return true
		}
	}
	return false
}

// Progress returns the current progress for a job, or false if not found.
func (q *ScanQueue) Progress(id string) (ScanProgress, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, job := range q.items {
		if job.ID == id {
			return job.Progress, true
		}
	}
	return ScanProgress{}, false
}

// Jobs returns a snapshot of all queued jobs.
func (q *ScanQueue) Jobs() []ScanJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]ScanJob, len(q.items))
	for i, j := range q.items {
		out[i] = *j
		out[i].scanner = nil // don't leak internal state
	}
	return out
}

// Prune removes completed and stopped jobs from the queue, preventing
// unbounded growth of the items slice.
func (q *ScanQueue) Prune() {
	q.mu.Lock()
	defer q.mu.Unlock()
	var active []*ScanJob
	for _, j := range q.items {
		if j.Status != "completed" && j.Status != "stopped" {
			active = append(active, j)
		}
	}
	q.items = active
}

// Wait blocks until all queued jobs have completed or been stopped.
func (q *ScanQueue) Wait() {
	q.wg.Wait()
}
