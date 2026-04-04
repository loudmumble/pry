package proxy

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// ComparerItem stores an item added for comparison.
type ComparerItem struct {
	ID      string    `json:"id"`
	Label   string    `json:"label"`
	Content string    `json:"content"`
	Source  string    `json:"source"`
	Size    int       `json:"size"`
	AddedAt time.Time `json:"added_at"`
}

// DiffEntry represents one line in a diff.
type DiffEntry struct {
	Line     int    `json:"line"`
	Type     string `json:"type"` // equal, added, removed
	Content  string `json:"content,omitempty"`
	Content1 string `json:"content1,omitempty"`
	Content2 string `json:"content2,omitempty"`
}

// DiffStats holds summary statistics for a diff.
type DiffStats struct {
	Equal    int `json:"equal"`
	Modified int `json:"modified"`
	Added    int `json:"added"`
	Removed  int `json:"removed"`
}

// DiffResult holds the result of a comparison.
type DiffResult struct {
	Mode      string      `json:"mode"`
	Identical bool        `json:"identical"`
	Stats     DiffStats   `json:"stats"`
	Diffs     []DiffEntry `json:"diffs"`
}

// ByteDiff represents a single byte difference.
type ByteDiff struct {
	Offset int     `json:"offset"`
	Byte1  *string `json:"byte1"`
	Byte2  *string `json:"byte2"`
}

// ByteDiffResult holds the result of a byte-level comparison.
type ByteDiffResult struct {
	Mode            string     `json:"mode"`
	Size1           int        `json:"size1"`
	Size2           int        `json:"size2"`
	DifferenceCount int        `json:"difference_count"`
	Identical       bool       `json:"identical"`
	Differences     []ByteDiff `json:"differences"`
}

// ComparerStore manages items for comparison.
type ComparerStore struct {
	mu     sync.RWMutex
	items  []ComparerItem
	nextID int
}

// NewComparerStore creates a new comparer store.
func NewComparerStore() *ComparerStore {
	return &ComparerStore{}
}

// AddItem adds an item to the store.
func (s *ComparerStore) AddItem(label, content, source string) ComparerItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	item := ComparerItem{
		ID:      fmt.Sprintf("cmp-%d", s.nextID),
		Label:   label,
		Content: content,
		Source:  source,
		Size:    len(content),
		AddedAt: time.Now(),
	}
	if item.Label == "" {
		item.Label = fmt.Sprintf("Item %d", s.nextID)
	}
	if item.Source == "" {
		item.Source = "manual"
	}
	s.items = append(s.items, item)
	return item
}

// GetItems returns all items.
func (s *ComparerStore) GetItems() []ComparerItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.items
}

// Clear removes all items.
func (s *ComparerStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = nil
}

// DiffLines performs a line-by-line diff of two strings using an LCS-based algorithm.
func DiffLines(item1, item2 string) *DiffResult {
	lines1 := strings.Split(item1, "\n")
	lines2 := strings.Split(item2, "\n")
	n := len(lines1)
	m := len(lines2)

	// Build LCS table (O(n*m) DP).
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := 1; i <= n; i++ {
		for j := 1; j <= m; j++ {
			if lines1[i-1] == lines2[j-1] {
				dp[i][j] = dp[i-1][j-1] + 1
			} else if dp[i-1][j] >= dp[i][j-1] {
				dp[i][j] = dp[i-1][j]
			} else {
				dp[i][j] = dp[i][j-1]
			}
		}
	}

	// Walk the DP table backwards to produce diff entries.
	stats := DiffStats{}
	i, j := n, m
	// Collect entries in reverse, then flip.
	var rev []DiffEntry
	for i > 0 || j > 0 {
		if i > 0 && j > 0 && lines1[i-1] == lines2[j-1] {
			rev = append(rev, DiffEntry{Type: "equal", Content: lines1[i-1]})
			stats.Equal++
			i--
			j--
		} else if j > 0 && (i == 0 || dp[i][j-1] >= dp[i-1][j]) {
			rev = append(rev, DiffEntry{Type: "added", Content: lines2[j-1]})
			stats.Added++
			j--
		} else {
			rev = append(rev, DiffEntry{Type: "removed", Content: lines1[i-1]})
			stats.Removed++
			i--
		}
	}

	// Reverse to get forward order and assign line numbers.
	diffs := make([]DiffEntry, len(rev))
	for k := range rev {
		entry := rev[len(rev)-1-k]
		entry.Line = k + 1
		diffs[k] = entry
	}

	return &DiffResult{
		Mode:      "lines",
		Identical: stats.Added == 0 && stats.Removed == 0,
		Stats:     stats,
		Diffs:     diffs,
	}
}

// DiffBytes performs a byte-level diff.
func DiffBytes(item1, item2 string) *ByteDiffResult {
	b1 := []byte(item1)
	b2 := []byte(item2)
	maxLen := len(b1)
	if len(b2) > maxLen {
		maxLen = len(b2)
	}

	var diffs []ByteDiff
	for i := 0; i < maxLen; i++ {
		var v1, v2 *string
		if i < len(b1) {
			s := fmt.Sprintf("%02x", b1[i])
			v1 = &s
		}
		if i < len(b2) {
			s := fmt.Sprintf("%02x", b2[i])
			v2 = &s
		}
		if (v1 == nil && v2 != nil) || (v1 != nil && v2 == nil) || (v1 != nil && v2 != nil && *v1 != *v2) {
			diffs = append(diffs, ByteDiff{Offset: i, Byte1: v1, Byte2: v2})
		}
	}

	limit := 500
	if len(diffs) > limit {
		diffs = diffs[:limit]
	}

	return &ByteDiffResult{
		Mode:            "bytes",
		Size1:           len(b1),
		Size2:           len(b2),
		DifferenceCount: len(diffs),
		Identical:       len(diffs) == 0,
		Differences:     diffs,
	}
}
