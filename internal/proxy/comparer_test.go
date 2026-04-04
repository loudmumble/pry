package proxy

import (
	"testing"
)

func TestDiffLinesIdentical(t *testing.T) {
	result := DiffLines("hello\nworld", "hello\nworld")
	if !result.Identical {
		t.Error("expected identical")
	}
	if result.Stats.Equal != 2 {
		t.Errorf("expected 2 equal lines, got %d", result.Stats.Equal)
	}
}

func TestDiffLinesModified(t *testing.T) {
	result := DiffLines("hello\nworld", "hello\nearth")
	if result.Identical {
		t.Error("expected not identical")
	}
	// LCS-based diff: "hello" is equal, "world" is removed, "earth" is added.
	if result.Stats.Removed != 1 {
		t.Errorf("expected 1 removed, got %d", result.Stats.Removed)
	}
	if result.Stats.Added != 1 {
		t.Errorf("expected 1 added, got %d", result.Stats.Added)
	}
	if result.Stats.Equal != 1 {
		t.Errorf("expected 1 equal, got %d", result.Stats.Equal)
	}
}

func TestDiffLinesAdded(t *testing.T) {
	result := DiffLines("hello", "hello\nworld")
	if result.Stats.Added != 1 {
		t.Errorf("expected 1 added, got %d", result.Stats.Added)
	}
}

func TestDiffLinesRemoved(t *testing.T) {
	result := DiffLines("hello\nworld", "hello")
	if result.Stats.Removed != 1 {
		t.Errorf("expected 1 removed, got %d", result.Stats.Removed)
	}
}

func TestDiffBytesIdentical(t *testing.T) {
	result := DiffBytes("hello", "hello")
	if !result.Identical {
		t.Error("expected identical")
	}
	if result.DifferenceCount != 0 {
		t.Errorf("expected 0 differences, got %d", result.DifferenceCount)
	}
}

func TestDiffBytesDifferent(t *testing.T) {
	result := DiffBytes("hello", "hallo")
	if result.Identical {
		t.Error("expected not identical")
	}
	if result.DifferenceCount != 1 {
		t.Errorf("expected 1 difference, got %d", result.DifferenceCount)
	}
}

func TestDiffBytesDifferentLengths(t *testing.T) {
	result := DiffBytes("hello", "hi")
	if result.Size1 != 5 {
		t.Errorf("expected size1=5, got %d", result.Size1)
	}
	if result.Size2 != 2 {
		t.Errorf("expected size2=2, got %d", result.Size2)
	}
}

func TestComparerStore(t *testing.T) {
	store := NewComparerStore()
	item := store.AddItem("test", "content here", "manual")
	if item.ID == "" {
		t.Error("expected non-empty ID")
	}
	if item.Label != "test" {
		t.Errorf("expected label 'test', got %s", item.Label)
	}
	if item.Size != 12 {
		t.Errorf("expected size 12, got %d", item.Size)
	}

	items := store.GetItems()
	if len(items) != 1 {
		t.Errorf("expected 1 item, got %d", len(items))
	}
}

func TestComparerStoreDefaultLabel(t *testing.T) {
	store := NewComparerStore()
	item := store.AddItem("", "content", "")
	if item.Label != "Item 1" {
		t.Errorf("expected 'Item 1', got %s", item.Label)
	}
	if item.Source != "manual" {
		t.Errorf("expected 'manual', got %s", item.Source)
	}
}

func TestComparerStoreClear(t *testing.T) {
	store := NewComparerStore()
	store.AddItem("a", "1", "test")
	store.AddItem("b", "2", "test")
	store.Clear()
	if len(store.GetItems()) != 0 {
		t.Error("expected empty store after clear")
	}
}

func TestDiffLinesMode(t *testing.T) {
	result := DiffLines("a\nb\nc", "a\nx\nc")
	if result.Mode != "lines" {
		t.Errorf("expected mode 'lines', got %s", result.Mode)
	}
}

func TestDiffBytesMode(t *testing.T) {
	result := DiffBytes("a", "b")
	if result.Mode != "bytes" {
		t.Errorf("expected mode 'bytes', got %s", result.Mode)
	}
}

func TestDiffBytesLimit(t *testing.T) {
	// Create two strings with many differences
	s1 := make([]byte, 1000)
	s2 := make([]byte, 1000)
	for i := range s1 {
		s1[i] = 'a'
		s2[i] = 'b'
	}
	result := DiffBytes(string(s1), string(s2))
	if len(result.Differences) > 500 {
		t.Errorf("expected max 500 differences, got %d", len(result.Differences))
	}
}
