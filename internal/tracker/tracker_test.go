package tracker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/loudmumble/pry/internal/scanner"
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

func TestImportPreservesAllFields(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	findings := []scanner.Finding{
		{
			CheckName:   "sqli-blind",
			Severity:    scanner.SeverityCritical,
			Confidence:  scanner.ConfidenceHigh,
			CVSS:        9.8,
			URL:         "https://example.com/login",
			Parameter:   "username",
			Payload:     "' OR 1=1--",
			Evidence:    "time-based delay detected",
			Description: "Blind SQL injection",
			Remediation: "Use parameterized queries",
			PoC:         "curl -d 'username=...' https://example.com/login",
			ExploitSteps: []string{
				"Send payload in username field",
				"Observe 5-second delay",
			},
			CVEs: []scanner.CVERef{
				{ID: "CVE-2024-1234", Description: "Test CVE"},
			},
			References: []string{
				"https://owasp.org/sqli",
			},
		},
	}

	imported, err := tr.ImportFromScanner(findings)
	if err != nil {
		t.Fatalf("ImportFromScanner: %v", err)
	}
	if imported != 1 {
		t.Fatalf("expected 1 imported, got %d", imported)
	}

	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}

	got := issues[0]
	if got.CVSS != 9.8 {
		t.Errorf("expected CVSS 9.8, got %f", got.CVSS)
	}
	if got.Remediation != "Use parameterized queries" {
		t.Errorf("expected remediation, got %q", got.Remediation)
	}
	if got.PoC != "curl -d 'username=...' https://example.com/login" {
		t.Errorf("expected PoC, got %q", got.PoC)
	}
	if got.Confidence != "high" {
		t.Errorf("expected confidence 'high', got %q", got.Confidence)
	}
	if !strings.Contains(got.ExploitSteps, "Send payload") {
		t.Errorf("expected exploit steps JSON to contain 'Send payload', got %q", got.ExploitSteps)
	}
	if !strings.Contains(got.CVEs, "CVE-2024-1234") {
		t.Errorf("expected CVEs JSON to contain 'CVE-2024-1234', got %q", got.CVEs)
	}
	if !strings.Contains(got.References, "owasp.org") {
		t.Errorf("expected references JSON to contain 'owasp.org', got %q", got.References)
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

// Importing the same finding twice (scan auto-import + manual "Add to Tracker")
// must be idempotent — not a primary-key error — and must preserve user-managed
// status/notes on the second import.
func TestCreateIssueIdempotent(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	mk := func(severity string) Issue {
		return Issue{
			CheckName: "sqli-error", Severity: severity, URL: "https://example.com/x",
			Parameter: "id", Evidence: "sql error", Description: "SQLi",
		}
	}

	if err := tr.CreateIssue(mk("high")); err != nil {
		t.Fatalf("first CreateIssue: %v", err)
	}
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil || len(issues) != 1 {
		t.Fatalf("expected 1 issue after first import, got %d (err %v)", len(issues), err)
	}
	id := issues[0].ID

	// User triages it.
	if err := tr.UpdateStatus(id, StatusConfirmed, ""); err != nil {
		t.Fatalf("UpdateStatus: %v", err)
	}

	// Second import of the same finding must not error and must not duplicate.
	if err := tr.CreateIssue(mk("critical")); err != nil {
		t.Fatalf("second CreateIssue should be idempotent, got: %v", err)
	}
	issues, err = tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil || len(issues) != 1 {
		t.Fatalf("expected still 1 issue after re-import, got %d (err %v)", len(issues), err)
	}

	got, err := tr.GetIssue(id)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	// Scan-derived field refreshed, user status preserved.
	if got.Severity != "critical" {
		t.Errorf("expected severity refreshed to critical, got %s", got.Severity)
	}
	if got.Status != StatusConfirmed {
		t.Errorf("expected user status confirmed preserved, got %s", got.Status)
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

func TestStatusTransitionValidation(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()[:1]) //nolint:errcheck

	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	// Invalid: new -> fixed (must go through confirmed first)
	err = tr.UpdateStatus(id, StatusFixed, "")
	if err == nil {
		t.Error("expected error for invalid transition new -> fixed")
	}
	if err != nil && !strings.Contains(err.Error(), "invalid status transition") {
		t.Errorf("expected 'invalid status transition' error, got: %v", err)
	}

	// Invalid: new -> retest
	err = tr.UpdateStatus(id, StatusRetest, "")
	if err == nil {
		t.Error("expected error for invalid transition new -> retest")
	}

	// Valid: new -> confirmed
	if err := tr.UpdateStatus(id, StatusConfirmed, ""); err != nil {
		t.Fatalf("valid transition new -> confirmed failed: %v", err)
	}

	// Valid: confirmed -> fixed
	if err := tr.UpdateStatus(id, StatusFixed, ""); err != nil {
		t.Fatalf("valid transition confirmed -> fixed failed: %v", err)
	}

	// Valid: fixed -> retest
	if err := tr.UpdateStatus(id, StatusRetest, ""); err != nil {
		t.Fatalf("valid transition fixed -> retest failed: %v", err)
	}

	// Valid: retest -> confirmed
	if err := tr.UpdateStatus(id, StatusConfirmed, ""); err != nil {
		t.Fatalf("valid transition retest -> confirmed failed: %v", err)
	}
}

func TestValidTransition(t *testing.T) {
	tests := []struct {
		from  IssueStatus
		to    IssueStatus
		valid bool
	}{
		{StatusNew, StatusConfirmed, true},
		{StatusNew, StatusFalsePositive, true},
		{StatusNew, StatusFixed, false},
		{StatusNew, StatusAccepted, false},
		{StatusNew, StatusRetest, false},
		{StatusConfirmed, StatusFixed, true},
		{StatusConfirmed, StatusAccepted, true},
		{StatusConfirmed, StatusFalsePositive, true},
		{StatusConfirmed, StatusNew, false},
		{StatusFixed, StatusRetest, true},
		{StatusFixed, StatusNew, false},
		{StatusAccepted, StatusRetest, true},
		{StatusAccepted, StatusNew, false},
		{StatusRetest, StatusNew, true},
		{StatusRetest, StatusConfirmed, true},
		{StatusRetest, StatusFixed, false},
	}
	for _, tt := range tests {
		got := ValidTransition(tt.from, tt.to)
		if got != tt.valid {
			t.Errorf("ValidTransition(%q, %q) = %v, want %v", tt.from, tt.to, got, tt.valid)
		}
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

func TestAuditLogOnStatusChange(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()[:1]) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	// Transition new -> confirmed
	if err := tr.UpdateStatus(id, StatusConfirmed, "verified"); err != nil {
		t.Fatalf("UpdateStatus: %v", err)
	}

	entries, err := tr.GetAuditLog(id)
	if err != nil {
		t.Fatalf("GetAuditLog: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 audit entry, got %d", len(entries))
	}
	if entries[0].Action != "status_change" {
		t.Errorf("expected action 'status_change', got %q", entries[0].Action)
	}
	if entries[0].OldValue != "new" {
		t.Errorf("expected old_value 'new', got %q", entries[0].OldValue)
	}
	if entries[0].NewValue != "confirmed" {
		t.Errorf("expected new_value 'confirmed', got %q", entries[0].NewValue)
	}
}

func TestAuditLogOnNoteAdded(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	tr.ImportFromScanner(sampleFindings()[:1]) //nolint:errcheck
	issues, err := tr.ListIssues(IssueFilter{}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	id := issues[0].ID

	if err := tr.AddNote(id, "test note"); err != nil {
		t.Fatalf("AddNote: %v", err)
	}

	entries, err := tr.GetAuditLog(id)
	if err != nil {
		t.Fatalf("GetAuditLog: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 audit entry, got %d", len(entries))
	}
	if entries[0].Action != "note_added" {
		t.Errorf("expected action 'note_added', got %q", entries[0].Action)
	}
	if entries[0].NewValue != "test note" {
		t.Errorf("expected new_value 'test note', got %q", entries[0].NewValue)
	}
}

func TestImportCollisionAppendsEvidence(t *testing.T) {
	tr, cleanup := tempDB(t)
	defer cleanup()

	// Import a finding with specific evidence.
	f1 := []scanner.Finding{
		{
			CheckName:   "xss-stored",
			Severity:    scanner.SeverityHigh,
			URL:         "https://example.com/post",
			Parameter:   "body",
			Evidence:    "evidence-A",
			Description: "Stored XSS",
		},
	}
	imported, err := tr.ImportFromScanner(f1)
	if err != nil {
		t.Fatalf("ImportFromScanner: %v", err)
	}
	if imported != 1 {
		t.Fatalf("expected 1 imported, got %d", imported)
	}

	// Import the same finding again (same ID) -- evidence should be appended, not a new row.
	imported2, err := tr.ImportFromScanner(f1)
	if err != nil {
		t.Fatalf("ImportFromScanner (collision): %v", err)
	}
	if imported2 != 0 {
		t.Errorf("expected 0 new imports on collision, got %d", imported2)
	}

	// Verify evidence was appended.
	issues, err := tr.ListIssues(IssueFilter{CheckName: "xss-stored"}, 100, 0)
	if err != nil {
		t.Fatalf("ListIssues: %v", err)
	}
	if len(issues) != 1 {
		t.Fatalf("expected 1 issue, got %d", len(issues))
	}
	if !strings.Contains(issues[0].Evidence, "evidence-A") {
		t.Errorf("expected evidence to contain 'evidence-A', got %q", issues[0].Evidence)
	}
}

func TestCreateIssueValidatesSeverityAndStatus(t *testing.T) {
	tr, err := OpenTracker(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if err := tr.CreateIssue(Issue{CheckName: "x", Severity: "banana"}); err == nil {
		t.Error("unknown severity accepted")
	}
	if err := tr.CreateIssue(Issue{CheckName: "x", Severity: "high", Status: "maybe"}); err == nil {
		t.Error("unknown status accepted")
	}
	if err := tr.CreateIssue(Issue{ID: "I-1", CheckName: "x", Severity: "Informational"}); err != nil {
		t.Fatalf("informational should be accepted as info: %v", err)
	}
	if iss, _ := tr.GetIssue("I-1"); iss == nil || iss.Severity != "info" {
		t.Errorf("severity not normalised: %+v", iss)
	}
	for i, st := range []IssueStatus{StatusNew, StatusConfirmed, StatusFalsePositive, StatusFixed, StatusAccepted, StatusRetest} {
		if err := tr.CreateIssue(Issue{ID: fmt.Sprintf("S-%d", i), CheckName: "x", Severity: "low", Status: st}); err != nil {
			t.Errorf("status %q rejected: %v", st, err)
		}
	}
}
