package proxy

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryPrune(t *testing.T) {
	db, err := OpenHistoryDBAt(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		entry := &RequestEntry{
			ID:        fmt.Sprintf("e%02d", i),
			Method:    "GET",
			URL:       fmt.Sprintf("http://a.test/%d", i),
			Host:      "a.test",
			Path:      fmt.Sprintf("/%d", i),
			Protocol:  "http",
			Timestamp: base.Add(time.Duration(i) * time.Minute),
		}
		if err := db.SaveEntry(entry); err != nil {
			t.Fatalf("save %d: %v", i, err)
		}
	}
	// The two oldest entries carry user annotations and must survive.
	if err := db.SetHighlight("e00", "red"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetComment("e01", "keep me"); err != nil {
		t.Fatal(err)
	}

	if removed, err := db.Prune(0); err != nil || removed != 0 {
		t.Fatalf("Prune(0) = %d, %v; want no-op", removed, err)
	}

	removed, err := db.Prune(3)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if removed != 5 {
		t.Errorf("removed %d entries, want 5", removed)
	}
	// Kept: the three newest (e07..e09) and the two annotated ones.
	for _, id := range []string{"e00", "e01", "e07", "e08", "e09"} {
		if e, err := db.GetEntryByID(id); err != nil || e == nil {
			t.Errorf("%s should have been kept (err %v)", id, err)
		}
	}
	if n, _ := db.Count(); n != 5 {
		t.Errorf("count = %d, want 5", n)
	}

	if removed, err := db.Prune(3); err != nil || removed != 0 {
		t.Errorf("second prune removed %d (err %v), want 0", removed, err)
	}
}
