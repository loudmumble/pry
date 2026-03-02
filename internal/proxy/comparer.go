package proxy

import (
	"fmt"
	"strings"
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
	Type     string `json:"type"` // equal, added, removed, modified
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
	items  []ComparerItem
	nextID int
}

// NewComparerStore creates a new comparer store.
func NewComparerStore() *ComparerStore {
	return &ComparerStore{}
}

// AddItem adds an item to the store.
func (s *ComparerStore) AddItem(label, content, source string) ComparerItem {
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
	return s.items
}

// Clear removes all items.
func (s *ComparerStore) Clear() {
	s.items = nil
}

// DiffLines performs a line-by-line diff of two strings.
func DiffLines(item1, item2 string) *DiffResult {
	lines1 := strings.Split(item1, "\n")
	lines2 := strings.Split(item2, "\n")

	maxLines := len(lines1)
	if len(lines2) > maxLines {
		maxLines = len(lines2)
	}

	var diffs []DiffEntry
	stats := DiffStats{}

	for i := 0; i < maxLines; i++ {
		var l1, l2 string
		hasL1 := i < len(lines1)
		hasL2 := i < len(lines2)
		if hasL1 {
			l1 = lines1[i]
		}
		if hasL2 {
			l2 = lines2[i]
		}

		entry := DiffEntry{Line: i + 1}
		switch {
		case hasL1 && hasL2 && l1 == l2:
			entry.Type = "equal"
			entry.Content = l1
			stats.Equal++
		case hasL1 && !hasL2:
			entry.Type = "removed"
			entry.Content = l1
			stats.Removed++
		case !hasL1 && hasL2:
			entry.Type = "added"
			entry.Content = l2
			stats.Added++
		default:
			entry.Type = "modified"
			entry.Content1 = l1
			entry.Content2 = l2
			stats.Modified++
		}
		diffs = append(diffs, entry)
	}

	return &DiffResult{
		Mode:      "lines",
		Identical: stats.Modified == 0 && stats.Added == 0 && stats.Removed == 0,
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
