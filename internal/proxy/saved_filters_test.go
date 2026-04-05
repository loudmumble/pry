package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveFilterRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenHistoryDBAt(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	sf := SavedFilter{
		Name: "errors-only",
		Filters: HistoryFilter{
			MinStatus: 500,
			MaxStatus: 599,
			Method:    "GET",
		},
	}

	if err := db.SaveFilter(sf); err != nil {
		t.Fatalf("SaveFilter: %v", err)
	}

	filters, err := db.LoadFilters()
	if err != nil {
		t.Fatalf("LoadFilters: %v", err)
	}
	if len(filters) != 1 {
		t.Fatalf("expected 1 filter, got %d", len(filters))
	}
	if filters[0].Name != "errors-only" {
		t.Errorf("name = %q, want %q", filters[0].Name, "errors-only")
	}
	if filters[0].Filters.MinStatus != 500 {
		t.Errorf("min_status = %d, want 500", filters[0].Filters.MinStatus)
	}
	if filters[0].Filters.Method != "GET" {
		t.Errorf("method = %q, want %q", filters[0].Filters.Method, "GET")
	}
}

func TestSaveFilterReplace(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenHistoryDBAt(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	sf := SavedFilter{Name: "test", Filters: HistoryFilter{Method: "GET"}}
	if err := db.SaveFilter(sf); err != nil {
		t.Fatalf("SaveFilter: %v", err)
	}

	// Replace with different filters
	sf2 := SavedFilter{Name: "test", Filters: HistoryFilter{Method: "POST"}}
	if err := db.SaveFilter(sf2); err != nil {
		t.Fatalf("SaveFilter replace: %v", err)
	}

	filters, err := db.LoadFilters()
	if err != nil {
		t.Fatalf("LoadFilters: %v", err)
	}
	if len(filters) != 1 {
		t.Fatalf("expected 1 filter after replace, got %d", len(filters))
	}
	if filters[0].Filters.Method != "POST" {
		t.Errorf("method = %q, want %q", filters[0].Filters.Method, "POST")
	}
}

func TestDeleteFilter(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenHistoryDBAt(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	sf := SavedFilter{Name: "del-me", Filters: HistoryFilter{Host: "example.com"}}
	if err := db.SaveFilter(sf); err != nil {
		t.Fatalf("SaveFilter: %v", err)
	}

	if err := db.DeleteFilter("del-me"); err != nil {
		t.Fatalf("DeleteFilter: %v", err)
	}

	filters, err := db.LoadFilters()
	if err != nil {
		t.Fatalf("LoadFilters: %v", err)
	}
	if len(filters) != 0 {
		t.Errorf("expected 0 filters after delete, got %d", len(filters))
	}
}

func TestDeleteFilterNotFound(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenHistoryDBAt(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	err = db.DeleteFilter("nonexistent")
	if err == nil {
		t.Error("expected error when deleting nonexistent filter")
	}
}

func TestLoadFiltersEmpty(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	// Ensure the DB file doesn't exist yet to test table creation
	os.Remove(dbPath)

	db, err := OpenHistoryDBAt(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()

	filters, err := db.LoadFilters()
	if err != nil {
		t.Fatalf("LoadFilters on empty: %v", err)
	}
	if filters != nil && len(filters) != 0 {
		t.Errorf("expected nil or empty slice, got %d", len(filters))
	}
}
