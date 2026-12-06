package notebook

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNotebookCRUDAndExport(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "notes.db")
	nb, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer nb.Close()

	id, err := nb.Create(Note{
		Title:   "Auth Bypass Notes",
		Content: "Observed missing role check on /api/v2/admin",
		Tags:    []string{"authz", "high"},
	})
	if err != nil || id == "" {
		t.Fatalf("Create failed: id=%q err=%v", id, err)
	}

	got, err := nb.Get(id)
	if err != nil || got.Title != "Auth Bypass Notes" {
		t.Fatalf("Get failed: %+v err=%v", got, err)
	}

	if err := nb.Update(id, Note{
		Title:   "Auth Bypass Notes (Confirmed)",
		Content: "Verified on staging",
		Tags:    []string{"authz", "confirmed"},
	}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	list, err := nb.List("authz")
	if err != nil || len(list) != 1 || list[0].Title != "Auth Bypass Notes (Confirmed)" {
		t.Fatalf("List(authz) unexpected: %+v err=%v", list, err)
	}

	matches, err := nb.Search("staging")
	if err != nil || len(matches) != 1 {
		t.Fatalf("Search(staging) unexpected: %+v err=%v", matches, err)
	}

	md, err := nb.ExportMarkdown()
	if err != nil || !strings.Contains(md, "Auth Bypass Notes (Confirmed)") {
		t.Fatalf("ExportMarkdown unexpected: %q err=%v", md, err)
	}

	if err := nb.Delete(id); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	after, err := nb.List("")
	if err != nil || len(after) != 0 {
		t.Fatalf("expected 0 notes after Delete, got %d (err=%v)", len(after), err)
	}
}
