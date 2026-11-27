package bountyagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Ledger sources. Discovery sources count against the request budget;
// confirmation sources (validating and critiquing findings already made) are
// recorded but never blocked, so a hunt that runs out of budget still reports
// what it found.
const (
	LedgerAITool    = "ai-tool"   // one request sent by a model through a tool
	LedgerAuthDiff  = "auth-diff" // one request of the cross-user comparison
	LedgerScan      = "scan"      // active scan of one URL (many requests)
	LedgerNuclei    = "nuclei"    // nuclei run against one URL
	LedgerValidate  = "validate"  // deterministic validation of one finding
	LedgerCritique  = "critique"  // reproduction of one finding
	ledgerDirName   = "hunts"
	ledgerMaxMemory = 20000
)

// ErrBudgetExhausted is returned when a discovery action is refused because the
// hunt has used its request budget.
var ErrBudgetExhausted = errors.New("request budget exhausted")

// LedgerEntry is one action of the agent that sent traffic to the target.
type LedgerEntry struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
	Method string    `json:"method,omitempty"`
	URL    string    `json:"url"`
	Status int       `json:"status,omitempty"`
	Note   string    `json:"note,omitempty"`
}

// LedgerSummary is what a hunt result carries about its ledger.
type LedgerSummary struct {
	Total     int            `json:"total"`
	Discovery int            `json:"discovery"`
	BySource  map[string]int `json:"by_source"`
	Budget    int            `json:"budget"` // 0 = unlimited
	Exhausted bool           `json:"exhausted"`
	File      string         `json:"file,omitempty"`
}

// Ledger records what a hunt sent and enforces its request budget. It is safe
// for concurrent use. A nil *Ledger records nothing and allows everything.
type Ledger struct {
	mu        sync.Mutex
	budget    int
	discovery int
	total     int
	bySource  map[string]int
	entries   []LedgerEntry
	exhausted bool
	file      *os.File
	path      string
}

func isDiscovery(source string) bool {
	switch source {
	case LedgerAITool, LedgerAuthDiff, LedgerScan, LedgerNuclei:
		return true
	}
	return false
}

// NewLedger creates a ledger with the given discovery budget (0 = unlimited).
// When dir is not empty, entries are also appended to a JSON-lines file there;
// failing to open that file does not stop the hunt.
func NewLedger(budget int, dir, targetID string) *Ledger {
	l := &Ledger{budget: budget, bySource: make(map[string]int)}
	if dir == "" {
		return l
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return l
	}
	name := fmt.Sprintf("%s-%s.jsonl", sanitizeFileName(targetID), time.Now().Format("20060102-150405"))
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return l
	}
	l.file = f
	l.path = f.Name()
	return l
}

// DefaultLedgerDir is ~/.pry/hunts.
func DefaultLedgerDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".pry", ledgerDirName)
}

func sanitizeFileName(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			out = append(out, r)
		default:
			out = append(out, '_')
		}
	}
	if len(out) == 0 {
		return "target"
	}
	return string(out)
}

// Spend records an action that is about to send traffic. For discovery sources
// it first checks the budget and returns ErrBudgetExhausted — recording
// nothing — when the budget is used up.
func (l *Ledger) Spend(source, method, url, note string) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	discovery := isDiscovery(source)
	if discovery && l.budget > 0 && l.discovery >= l.budget {
		l.exhausted = true
		return ErrBudgetExhausted
	}
	entry := LedgerEntry{Time: time.Now(), Source: source, Method: method, URL: url, Note: note}
	l.total++
	l.bySource[source]++
	if discovery {
		l.discovery++
	}
	if len(l.entries) < ledgerMaxMemory {
		l.entries = append(l.entries, entry)
	}
	if l.file != nil {
		if line, err := json.Marshal(entry); err == nil {
			_, _ = l.file.Write(append(line, '\n'))
		}
	}
	return nil
}

// Remaining returns how many discovery actions are left, or -1 when unlimited.
func (l *Ledger) Remaining() int {
	if l == nil {
		return -1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.budget <= 0 {
		return -1
	}
	if l.discovery >= l.budget {
		return 0
	}
	return l.budget - l.discovery
}

// Entries returns a copy of the entries held in memory (the file has them all).
func (l *Ledger) Entries() []LedgerEntry {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]LedgerEntry(nil), l.entries...)
}

// Summary returns the ledger's totals.
func (l *Ledger) Summary() LedgerSummary {
	if l == nil {
		return LedgerSummary{BySource: map[string]int{}}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	by := make(map[string]int, len(l.bySource))
	for k, v := range l.bySource {
		by[k] = v
	}
	return LedgerSummary{
		Total: l.total, Discovery: l.discovery, BySource: by,
		Budget: l.budget, Exhausted: l.exhausted, File: l.path,
	}
}

// Close flushes and closes the ledger file.
func (l *Ledger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}
