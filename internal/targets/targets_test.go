package targets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTargetStoreCRUD(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "targets.db")

	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	// Add a target
	target := Target{
		Name: "Acme Corp",
		Type: TargetWeb,
		URLs: []string{"https://acme.com", "https://api.acme.com"},
		Platform: PlatformInfo{
			Platform:  "hackerone",
			ProgramID: "acme-corp",
		},
		Notes: "test target",
	}
	if err := store.Add(target); err != nil {
		t.Fatalf("add target: %v", err)
	}

	// List targets
	targets, err := store.List()
	if err != nil {
		t.Fatalf("list targets: %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(targets))
	}
	if targets[0].Name != "Acme Corp" {
		t.Errorf("expected name 'Acme Corp', got %q", targets[0].Name)
	}
	if len(targets[0].URLs) != 2 {
		t.Errorf("expected 2 URLs, got %d", len(targets[0].URLs))
	}
	if targets[0].Platform.Platform != "hackerone" {
		t.Errorf("expected platform 'hackerone', got %q", targets[0].Platform.Platform)
	}

	// Get by ID
	got, err := store.Get(targets[0].ID)
	if err != nil {
		t.Fatalf("get target: %v", err)
	}
	if got.Name != "Acme Corp" {
		t.Errorf("get: expected 'Acme Corp', got %q", got.Name)
	}

	// Update
	got.Notes = "updated notes"
	if err := store.Update(*got); err != nil {
		t.Fatalf("update: %v", err)
	}
	got2, _ := store.Get(got.ID)
	if got2.Notes != "updated notes" {
		t.Errorf("expected updated notes, got %q", got2.Notes)
	}

	// Delete
	if err := store.Delete(got.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	targets2, _ := store.List()
	if len(targets2) != 0 {
		t.Errorf("expected 0 targets after delete, got %d", len(targets2))
	}
}

func TestScopeConfig(t *testing.T) {
	scope := ScopeConfig{
		InScope:    []string{`https?://acme\.com`, `https?://.*\.acme\.com`},
		OutOfScope: []string{`https?://blog\.acme\.com`},
	}

	tests := []struct {
		url  string
		want bool
	}{
		{"https://acme.com/login", true},
		{"https://api.acme.com/v1/users", true},
		{"https://blog.acme.com/post/1", false}, // out of scope
		{"https://evil.com/test", false},          // not in scope
	}

	for _, tt := range tests {
		got := scope.IsInScope(tt.url)
		if got != tt.want {
			t.Errorf("IsInScope(%q) = %v, want %v", tt.url, got, tt.want)
		}
	}
}

func TestScopeConfigEmpty(t *testing.T) {
	// Empty scope = everything in scope
	scope := ScopeConfig{}
	if !scope.IsInScope("https://anything.com") {
		t.Error("empty scope should allow everything")
	}
}

func TestExportImport(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenStore(filepath.Join(dir, "targets.db"))
	defer store.Close()

	store.Add(Target{Name: "Target A", Type: TargetWeb, URLs: []string{"https://a.com"}})
	store.Add(Target{Name: "Target B", Type: TargetAPI, URLs: []string{"https://b.com"}})

	// Export
	data, err := store.ExportAll()
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	// Import into new store
	store2, _ := OpenStore(filepath.Join(dir, "targets2.db"))
	defer store2.Close()

	count, err := store2.ImportJSON(data)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if count != 2 {
		t.Errorf("expected 2 imported, got %d", count)
	}

	targets, _ := store2.List()
	if len(targets) != 2 {
		t.Errorf("expected 2 targets in store2, got %d", len(targets))
	}
}

func TestFindByPlatform(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenStore(filepath.Join(dir, "targets.db"))
	defer store.Close()

	store.Add(Target{Name: "A", Type: TargetWeb, Platform: PlatformInfo{Platform: "hackerone", ProgramID: "prog-a"}})
	store.Add(Target{Name: "B", Type: TargetWeb, Platform: PlatformInfo{Platform: "bugcrowd", ProgramID: "prog-b"}})
	store.Add(Target{Name: "C", Type: TargetWeb, Platform: PlatformInfo{Platform: "hackerone", ProgramID: "prog-c"}})

	matches, _ := store.FindByPlatform("hackerone", "")
	if len(matches) != 2 {
		t.Errorf("expected 2 hackerone targets, got %d", len(matches))
	}

	matches2, _ := store.FindByPlatform("hackerone", "prog-a")
	if len(matches2) != 1 {
		t.Errorf("expected 1 match for prog-a, got %d", len(matches2))
	}

	_ = os.Remove(filepath.Join(dir, "targets.db"))
}
