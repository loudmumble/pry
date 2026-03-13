package tracker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/loudmumble/proteus/internal/scanner"
)

func tempDB(t *testing.T) (*Tracker, func()) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test-tracker.db")

	tr, err := OpenTracker(dbPath)
	if err != nil {
		t.Fatalf("OpenTracker: %v", err)
	}

	return tr, func() {
		tr.Close()
		os.Remove(dbPath)
	}
}

func sampleFindings() []scanner.Finding {
	return []scanner.Finding{
		{
			CheckName:   "xss-reflected",
			Severity:    scanner.SeverityHigh,
			URL:         "https://example.com/search?q=test",
			Parameter:   "q",
			Payload:     "<script>alert(1)</script>",
			Evidence:    "reflected in response",
			Description: "Reflected XSS in search parameter",
		},
		{
			CheckName:   "sqli-error",
			Severity:    scanner.SeverityCritical,
			URL:         "https://example.com/users?id=1",
			Parameter:   "id",
			Payload:     "1' OR '1'='1",
			Evidence:    "SQL syntax error in response",
			Description: "Error-based SQL injection in user lookup",
		},
		{
			CheckName:   "cors-misconfiguration",
			Severity:    scanner.SeverityMedium,
			URL:         "https://example.com/api/data",
			Parameter:   "",
			Payload:     "",
			Evidence:    "Access-Control-Allow-Origin: *",
			Description: "CORS allows any origin",
		},
	}
}

func TestOpenTracker(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	if tr == nil {
		t.Fatal("expected non-nil tracker")
	}
}

func TestImportFromScanner(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	findings := sampleFindings()
	imported, err := tr.ImportFromScanner(findings)
	if err != nil {
		t.Fatalf("ImportFromScanner: %v", err)
	}
	if imported != 3 {
		t.Errorf("expected 3 imported, got %d", imported)
	}

	// Import again — should dedup
	imported2, err := tr.ImportFromScanner(findings)
	if err != nil {
		t.Fatalf("ImportFromScanner (dedup): %v", err)
	}
	if imported2 != 0 {
		t.Errorf("expected 0 imported on dedup, got %d", imported2)
	}
}

func TestCreateAndGetIssue(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	issue := Issue{
		ID:          "ISS-test001",
		CheckName:   "xss-reflected",
		Severity:    "high",
		Confidence:  "certain",
		URL:         "https://example.com/page",
		Parameter:   "q",
		Payload:     "<img onerror=alert(1)>",
		Evidence:    "payload reflected",
		Description: "Reflected XSS found",
		Status:      StatusNew,
		Tags:        []string{"web", "xss"},
	}

	if err := tr.CreateIssue(issue); err != nil {
		t.Fatalf("CreateIssue: %v", err)
	}

	got, err := tr.GetIssue("ISS-test001")
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if got.CheckName != "xss-reflected" {
		t.Errorf("expected check_name xss-reflected, got %s", got.CheckName)
	}
	if got.Severity != "high" {
		t.Errorf("expected severity high, got %s", got.Severity)
	}
	if got.Status != StatusNew {
		t.Errorf("expected status new, got %s", got.Status)
	}
	if len(got.Tags) != 2 {
		t.Errorf("expected 2 tags, got %d", len(got.Tags))
	}
}

func TestUpdateStatus(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck

	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	if len(issues) == 0 {
		t.Fatal("expected at least one issue")
	}

	id := issues[0].ID
	if err := tr.UpdateStatus(id, StatusConfirmed, "Verified manually"); err != nil {
		t.Fatalf("UpdateStatus: %v", err)
	}

	got, err := tr.GetIssue(id)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if got.Status != StatusConfirmed {
		t.Errorf("expected status confirmed, got %s", got.Status)
	}
	if got.Notes == "" {
		t.Error("expected notes to be set")
	}
}

func TestMarkFalsePositive(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck

	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	if err := tr.MarkFalsePositive(id, "WAF blocks this payload"); err != nil {
		t.Fatalf("MarkFalsePositive: %v", err)
	}

	got, err := tr.GetIssue(id)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if got.Status != StatusFalsePositive {
		t.Errorf("expected status false_positive, got %s", got.Status)
	}
	if got.Notes == "" {
		t.Error("expected notes with reason")
	}
}

func TestAddNote(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()[:1]) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	if err := tr.AddNote(id, "First observation"); err != nil {
		t.Fatalf("AddNote: %v", err)
	}
	if err := tr.AddNote(id, "Second observation"); err != nil {
		t.Fatalf("AddNote: %v", err)
	}

	got, err := tr.GetIssue(id)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if got.Notes == "" {
		t.Error("expected notes")
	}
}

func TestAddAndRemoveTags(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()[:1]) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	if err := tr.AddTags(id, []string{"critical-path", "needs-review"}); err != nil {
		t.Fatalf("AddTags: %v", err)
	}

	got, err := tr.GetIssue(id)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if len(got.Tags) != 2 {
		t.Errorf("expected 2 tags, got %d", len(got.Tags))
	}

	if err := tr.RemoveTags(id, []string{"needs-review"}); err != nil {
		t.Fatalf("RemoveTags: %v", err)
	}

	got, err = tr.GetIssue(id)
	if err != nil {
		t.Fatalf("GetIssue after removal: %v", err)
	}
	if len(got.Tags) != 1 {
		t.Errorf("expected 1 tag after removal, got %d", len(got.Tags))
	}
}

func TestListIssuesWithFilter(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck

	// Filter by severity
	issues, err := tr.ListIssues(IssueFilter{Severity: "critical"}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	if len(issues) != 1 {
		t.Errorf("expected 1 critical issue, got %d", len(issues))
	}

	// Filter by status
	issues, err = tr.ListIssues(IssueFilter{Status: StatusNew}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	if len(issues) != 3 {
		t.Errorf("expected 3 new issues, got %d", len(issues))
	}

	// Filter by URL pattern
	issues, err = tr.ListIssues(IssueFilter{URLPattern: "search"}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	if len(issues) != 1 {
		t.Errorf("expected 1 issue matching 'search', got %d", len(issues))
	}
}

func TestListIssuesWithTagFilter(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	tr.AddTags(issues[0].ID, []string{"priority"}) //nolint:errcheck

	filtered, err := tr.ListIssues(IssueFilter{Tag: "priority"}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues with tag: %v", err)
	}
	if len(filtered) != 1 {
		t.Errorf("expected 1 issue with tag, got %d", len(filtered))
	}
}

func TestCountByStatus(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck

	counts, err := tr.CountByStatus()
	if err != nil {
		t.Fatalf("CountByStatus: %v", err)
	}
	if counts[StatusNew] != 3 {
		t.Errorf("expected 3 new, got %d", counts[StatusNew])
	}
}

func TestCountBySeverity(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck

	counts, err := tr.CountBySeverity()
	if err != nil {
		t.Fatalf("CountBySeverity: %v", err)
	}
	if counts["critical"] != 1 {
		t.Errorf("expected 1 critical, got %d", counts["critical"])
	}
	if counts["high"] != 1 {
		t.Errorf("expected 1 high, got %d", counts["high"])
	}
	if counts["medium"] != 1 {
		t.Errorf("expected 1 medium, got %d", counts["medium"])
	}
}

func TestBulkUpdateStatus(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}

	ids := make([]string, len(issues))
	for i, iss := range issues {
		ids[i] = iss.ID
	}

	if err := tr.BulkUpdateStatus(ids, StatusConfirmed); err != nil {
		t.Fatalf("BulkUpdateStatus: %v", err)
	}

	counts, err := tr.CountByStatus()
	if err != nil {
		t.Fatalf("CountByStatus: %v", err)
	}
	if counts[StatusConfirmed] != 3 {
		t.Errorf("expected 3 confirmed, got %d", counts[StatusConfirmed])
	}
}

func TestDeleteIssue(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()[:1]) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	if err := tr.DeleteIssue(id); err != nil {
		t.Fatalf("DeleteIssue: %v", err)
	}

	_, getErr := tr.GetIssue(id)
	if getErr == nil {
		t.Error("expected error after delete")
	}
}

func TestSearch(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()) //nolint:errcheck

	results, err := tr.Search("SQL")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(results) != 1 {
		t.Errorf("expected 1 result for 'SQL', got %d", len(results))
	}

	results, err = tr.Search("example.com")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(results) != 3 {
		t.Errorf("expected 3 results for 'example.com', got %d", len(results))
	}
}

func TestGetIssueNotFound(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	_, err := tr.GetIssue("nonexistent")
	if err == nil {
		t.Error("expected error for nonexistent issue")
	}
}

func TestUpdateStatusNotFound(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	err := tr.UpdateStatus("nonexistent", StatusConfirmed, "")
	if err == nil {
		t.Error("expected error for nonexistent issue")
	}
}
