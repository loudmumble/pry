package bountyagent

import (
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/targets"
)

func TestCritiqueVerdict(t *testing.T) {
	cases := []struct {
		name     string
		response string
		want     bool
	}{
		{"plain true positive", "TRUE POSITIVE. The payload executes.", true},
		{"plain false positive", "FALSE POSITIVE — the payload is only reflected in an error message.", false},
		{"true positive that mentions false positives", "TRUE POSITIVE. This is not a false positive because the delay scales with the sleep value.", true},
		{"false positive that mentions true positives", "FALSE POSITIVE. A true positive would show script execution.", false},
		{"markdown wrapped verdict", "**True Positive**\n\nEvidence is consistent.", true},
		{"reasoning block before verdict", "<think>could be a false positive, checking</think>\nTRUE POSITIVE: confirmed.", true},
		{"no verdict, doubtful", "I cannot confirm this without seeing the response body.", false},
		{"no verdict, neutral", "The evidence shows a database error for the id parameter.", true},
	}
	for _, c := range cases {
		if got := critiqueVerdict(c.response); got != c.want {
			t.Errorf("%s: critiqueVerdict = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestURLInScope(t *testing.T) {
	seedOnly := targets.Target{URLs: []string{"https://app.example.com/login"}}
	for u, want := range map[string]bool{
		"https://app.example.com/api/users": true,
		"https://beta.app.example.com/":     true,
		"https://example.com/":              false, // parent domain is not implied
		"https://cdn.jsdelivr.net/x.js":     false, // third party found in JavaScript
		"https://notapp.example.com.evil/":  false,
		"not a url":                         false,
	} {
		if got := urlInScope(seedOnly, u); got != want {
			t.Errorf("seed-only scope: urlInScope(%q) = %v, want %v", u, got, want)
		}
	}

	explicit := targets.Target{
		URLs: []string{"https://app.example.com/"},
		Scope: targets.ScopeConfig{
			InScope:    []string{`^https://[^/]*\.example\.com/`},
			OutOfScope: []string{`^https://blog\.example\.com/`},
		},
	}
	for u, want := range map[string]bool{
		"https://api.example.com/v1":  true,
		"https://blog.example.com/p":  false,
		"https://cdn.jsdelivr.net/x":  false,
		"https://app.example.com/a?b": true,
	} {
		if got := urlInScope(explicit, u); got != want {
			t.Errorf("explicit scope: urlInScope(%q) = %v, want %v", u, got, want)
		}
	}

	// Exclusions apply even when no inclusion pattern was written.
	excludeOnly := targets.Target{
		URLs:  []string{"https://app.example.com/"},
		Scope: targets.ScopeConfig{OutOfScope: []string{`/admin`}},
	}
	if urlInScope(excludeOnly, "https://app.example.com/admin/users") {
		t.Error("out-of-scope pattern ignored when no in-scope pattern is set")
	}
	if !urlInScope(excludeOnly, "https://app.example.com/account") {
		t.Error("seed host rejected when only exclusions are set")
	}
}

func TestCheckpointCanResume(t *testing.T) {
	urls := []string{"https://app.example.com/"}
	for phase, want := range map[HuntStatus]bool{
		StatusScan: true, StatusValidate: true, StatusCritique: true,
		StatusRecon: false, StatusDone: false, StatusIdle: false, "": false,
	} {
		cp := HuntCheckpoint{LastPhase: string(phase), CrawledURLs: urls, Timestamp: time.Now()}
		if got := cp.canResume(); got != want {
			t.Errorf("canResume(%q) = %v, want %v", phase, got, want)
		}
	}
	if (&HuntCheckpoint{LastPhase: string(StatusScan)}).canResume() {
		t.Error("a checkpoint with no URLs must not be resumed")
	}
}

func TestAuthzBypassNeedsMatchingBodies(t *testing.T) {
	a := &BountyAgent{}
	body := make([]byte, 400)
	for i := range body {
		body[i] = 'a'
	}
	same := string(body)
	if !a.detectAuthzBypass("u", same, 200, same, 200) {
		t.Error("identical 200 responses should be flagged for review")
	}
	if a.detectAuthzBypass("u", same, 200, "denied", 403) {
		t.Error("a 403 for the low-privilege user is correct behaviour, not a finding")
	}
	if a.detectAuthzBypass("u", same, 200, same[:100], 200) {
		t.Error("clearly different bodies should not be flagged")
	}
}

func TestLedgerBudget(t *testing.T) {
	l := NewLedger(2, t.TempDir(), "t/1")
	defer l.Close()

	if err := l.Spend(LedgerAITool, "GET", "https://a/1", ""); err != nil {
		t.Fatalf("first discovery request refused: %v", err)
	}
	// Confirmation work is recorded but never counts against the budget.
	if err := l.Spend(LedgerValidate, "", "https://a/1", "xss"); err != nil {
		t.Fatalf("validation refused: %v", err)
	}
	if err := l.Spend(LedgerScan, "", "https://a/2", "deep"); err != nil {
		t.Fatalf("second discovery request refused: %v", err)
	}
	if err := l.Spend(LedgerAuthDiff, "GET", "https://a/3", ""); err != ErrBudgetExhausted {
		t.Fatalf("third discovery request: got %v, want ErrBudgetExhausted", err)
	}
	if err := l.Spend(LedgerCritique, "", "https://a/1", "xss"); err != nil {
		t.Fatalf("critique refused after the budget was spent: %v", err)
	}

	s := l.Summary()
	if s.Discovery != 2 || s.Total != 4 || !s.Exhausted || s.Budget != 2 {
		t.Errorf("summary = %+v", s)
	}
	if s.BySource[LedgerValidate] != 1 || s.BySource[LedgerAuthDiff] != 0 {
		t.Errorf("by source = %v", s.BySource)
	}
	if l.Remaining() != 0 {
		t.Errorf("Remaining = %d, want 0", l.Remaining())
	}
	if s.File == "" {
		t.Error("ledger file was not created")
	}
	if got := len(l.Entries()); got != 4 {
		t.Errorf("entries = %d, want 4 (the refused request must not be recorded)", got)
	}
}

func TestLedgerNilAndUnlimited(t *testing.T) {
	var none *Ledger
	if err := none.Spend(LedgerAITool, "GET", "https://a", ""); err != nil {
		t.Errorf("nil ledger refused a request: %v", err)
	}
	if none.Remaining() != -1 {
		t.Error("nil ledger should be unlimited")
	}
	unlimited := NewLedger(0, "", "t")
	for i := 0; i < 1000; i++ {
		if err := unlimited.Spend(LedgerScan, "", "https://a", ""); err != nil {
			t.Fatalf("unlimited ledger refused request %d: %v", i, err)
		}
	}
	if unlimited.Remaining() != -1 {
		t.Error("budget 0 should mean unlimited")
	}
}
