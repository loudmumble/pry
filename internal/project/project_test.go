package project

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/pry/internal/proxy"
	"github.com/loudmumble/pry/internal/scanner"
)

func tempProjectPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "test.pry")
}

func TestCreateProject(t *testing.T) {
	path := tempProjectPath(t)

	pf, err := CreateProject(path, "Test Project")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	if pf.Name != "Test Project" {
		t.Errorf("Name = %q, want %q", pf.Name, "Test Project")
	}
	if pf.Path != path {
		t.Errorf("Path = %q, want %q", pf.Path, path)
	}
	if pf.Created.IsZero() {
		t.Error("Created should not be zero")
	}
}

func TestCreateProjectAutoSuffix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nosuffix")

	pf, err := CreateProject(path, "Auto Suffix")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	if pf.Path != path+".pry" {
		t.Errorf("Path = %q, want %q", pf.Path, path+".pry")
	}
}

func TestCreateProjectAlreadyExists(t *testing.T) {
	path := tempProjectPath(t)

	pf, err := CreateProject(path, "First")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	pf.Close()

	_, err = CreateProject(path, "Second")
	if err == nil {
		t.Fatal("expected error creating project over existing file")
	}
}

func TestOpenProject(t *testing.T) {
	path := tempProjectPath(t)

	pf, err := CreateProject(path, "Reopen Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	pf.Close()

	pf2, err := OpenProject(path)
	if err != nil {
		t.Fatalf("OpenProject: %v", err)
	}
	defer pf2.Close()

	if pf2.Name != "Reopen Test" {
		t.Errorf("Name = %q, want %q", pf2.Name, "Reopen Test")
	}
}

func TestOpenProjectNotFound(t *testing.T) {
	_, err := OpenProject("/nonexistent/path.pry")
	if err == nil {
		t.Fatal("expected error opening nonexistent file")
	}
}

func TestSaveLoadHistory(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "History Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	entries := []*proxy.RequestEntry{
		{
			ID:              "req-1",
			Method:          "GET",
			URL:             "https://example.com/api",
			Host:            "example.com",
			Path:            "/api",
			Protocol:        "https",
			RequestHeaders:  map[string][]string{"Accept": {"application/json"}},
			ResponseStatus:  200,
			ResponseHeaders: map[string][]string{"Content-Type": {"application/json"}},
			ResponseBody:    []byte(`{"ok":true}`),
			DurationMs:      42,
			Timestamp:       time.Now().UTC(),
			IsIntercepted:   false,
			WasModified:     false,
		},
		{
			ID:             "req-2",
			Method:         "POST",
			URL:            "https://example.com/login",
			Host:           "example.com",
			Path:           "/login",
			Protocol:       "https",
			RequestHeaders: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}},
			RequestBody:    []byte("user=admin&pass=secret"),
			ResponseStatus: 302,
			DurationMs:     100,
			Timestamp:      time.Now().UTC().Add(-time.Minute),
			IsIntercepted:  true,
			WasModified:    true,
		},
	}

	if err := pf.SaveHistory(entries); err != nil {
		t.Fatalf("SaveHistory: %v", err)
	}

	loaded, err := pf.LoadHistory(100, 0)
	if err != nil {
		t.Fatalf("LoadHistory: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("LoadHistory returned %d entries, want 2", len(loaded))
	}

	// Newest first
	if loaded[0].ID != "req-1" {
		t.Errorf("first entry ID = %q, want %q", loaded[0].ID, "req-1")
	}
	if loaded[0].Method != "GET" {
		t.Errorf("first entry Method = %q, want %q", loaded[0].Method, "GET")
	}
	if loaded[0].ResponseStatus != 200 {
		t.Errorf("first entry Status = %d, want 200", loaded[0].ResponseStatus)
	}
	if string(loaded[0].ResponseBody) != `{"ok":true}` {
		t.Errorf("first entry ResponseBody = %q", string(loaded[0].ResponseBody))
	}

	// Second entry
	if loaded[1].ID != "req-2" {
		t.Errorf("second entry ID = %q, want %q", loaded[1].ID, "req-2")
	}
	if !loaded[1].IsIntercepted {
		t.Error("second entry should be intercepted")
	}
	if !loaded[1].WasModified {
		t.Error("second entry should be modified")
	}
}

func TestSaveLoadHistoryPagination(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "Pagination Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	entries := make([]*proxy.RequestEntry, 10)
	for i := 0; i < 10; i++ {
		entries[i] = &proxy.RequestEntry{
			ID:        fmt.Sprintf("req-%d", i),
			Method:    "GET",
			URL:       fmt.Sprintf("https://example.com/%d", i),
			Host:      "example.com",
			Path:      fmt.Sprintf("/%d", i),
			Protocol:  "https",
			Timestamp: time.Now().UTC().Add(time.Duration(i) * time.Second),
		}
	}

	if err := pf.SaveHistory(entries); err != nil {
		t.Fatalf("SaveHistory: %v", err)
	}

	page, err := pf.LoadHistory(3, 0)
	if err != nil {
		t.Fatalf("LoadHistory page 1: %v", err)
	}
	if len(page) != 3 {
		t.Errorf("page 1 has %d entries, want 3", len(page))
	}

	page2, err := pf.LoadHistory(3, 3)
	if err != nil {
		t.Fatalf("LoadHistory page 2: %v", err)
	}
	if len(page2) != 3 {
		t.Errorf("page 2 has %d entries, want 3", len(page2))
	}
}

func TestSaveLoadFindings(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "Findings Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	findings := []scanner.Finding{
		{
			CheckName:   "XSS Reflected",
			Severity:    scanner.SeverityHigh,
			URL:         "https://example.com/search?q=test",
			Parameter:   "q",
			Payload:     "<script>alert(1)</script>",
			Evidence:    "reflected in response",
			Description: "Reflected XSS in search parameter",
		},
		{
			CheckName:   "Missing HSTS",
			Severity:    scanner.SeverityLow,
			URL:         "https://example.com/",
			Description: "Strict-Transport-Security header is missing",
		},
	}

	if err := pf.SaveFindings(findings); err != nil {
		t.Fatalf("SaveFindings: %v", err)
	}

	loaded, err := pf.LoadFindings()
	if err != nil {
		t.Fatalf("LoadFindings: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("LoadFindings returned %d, want 2", len(loaded))
	}

	if loaded[0].CheckName != "XSS Reflected" {
		t.Errorf("first finding CheckName = %q", loaded[0].CheckName)
	}
	if loaded[0].Severity != scanner.SeverityHigh {
		t.Errorf("first finding Severity = %q", loaded[0].Severity)
	}
	if loaded[0].Parameter != "q" {
		t.Errorf("first finding Parameter = %q", loaded[0].Parameter)
	}
	if loaded[1].CheckName != "Missing HSTS" {
		t.Errorf("second finding CheckName = %q", loaded[1].CheckName)
	}
}

func TestSaveLoadScopePatterns(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "Scope Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	patterns := []string{
		`https?://example\.com/.*`,
		`https?://api\.example\.com/.*`,
		`https://staging\.example\.com/.*`,
	}

	if err := pf.SaveScopePatterns(patterns); err != nil {
		t.Fatalf("SaveScopePatterns: %v", err)
	}

	loaded, err := pf.LoadScopePatterns()
	if err != nil {
		t.Fatalf("LoadScopePatterns: %v", err)
	}
	if len(loaded) != 3 {
		t.Fatalf("LoadScopePatterns returned %d, want 3", len(loaded))
	}
	for i, p := range patterns {
		if loaded[i] != p {
			t.Errorf("pattern[%d] = %q, want %q", i, loaded[i], p)
		}
	}

	// Replace with fewer patterns
	if err := pf.SaveScopePatterns([]string{`.*\.test\.com/.*`}); err != nil {
		t.Fatalf("SaveScopePatterns (replace): %v", err)
	}
	loaded2, err := pf.LoadScopePatterns()
	if err != nil {
		t.Fatalf("LoadScopePatterns (after replace): %v", err)
	}
	if len(loaded2) != 1 {
		t.Fatalf("LoadScopePatterns returned %d after replace, want 1", len(loaded2))
	}
}

func TestSaveLoadMatchReplaceRules(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "Rules Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	rules := []proxy.MatchReplaceRule{
		{
			ID:         "mr-1",
			Name:       "Add Auth Header",
			Target:     proxy.TargetRequestHeader,
			Match:      "Bearer OLD_TOKEN",
			Replace:    "Bearer NEW_TOKEN",
			IsRegex:    false,
			Enabled:    true,
			Comment:    "Token rotation",
			HeaderName: "Authorization",
		},
		{
			ID:      "mr-2",
			Name:    "Swap Domain",
			Target:  proxy.TargetRequestURL,
			Match:   `https://prod\.example\.com`,
			Replace: "https://staging.example.com",
			IsRegex: true,
			Enabled: false,
		},
	}

	if err := pf.SaveMatchReplaceRules(rules); err != nil {
		t.Fatalf("SaveMatchReplaceRules: %v", err)
	}

	loaded, err := pf.LoadMatchReplaceRules()
	if err != nil {
		t.Fatalf("LoadMatchReplaceRules: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("LoadMatchReplaceRules returned %d, want 2", len(loaded))
	}

	if loaded[0].ID != "mr-1" {
		t.Errorf("rule[0].ID = %q", loaded[0].ID)
	}
	if loaded[0].Target != proxy.TargetRequestHeader {
		t.Errorf("rule[0].Target = %q", loaded[0].Target)
	}
	if loaded[0].HeaderName != "Authorization" {
		t.Errorf("rule[0].HeaderName = %q", loaded[0].HeaderName)
	}
	if loaded[0].IsRegex {
		t.Error("rule[0] should not be regex")
	}

	if loaded[1].ID != "mr-2" {
		t.Errorf("rule[1].ID = %q", loaded[1].ID)
	}
	if !loaded[1].IsRegex {
		t.Error("rule[1] should be regex")
	}
	if loaded[1].Enabled {
		t.Error("rule[1] should be disabled")
	}
}

func TestSaveLoadMetadata(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "Meta Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	if err := pf.SaveMetadata("proxy_port", "8080"); err != nil {
		t.Fatalf("SaveMetadata: %v", err)
	}
	if err := pf.SaveMetadata("scope_enforced", "true"); err != nil {
		t.Fatalf("SaveMetadata: %v", err)
	}

	val, err := pf.LoadMetadata("proxy_port")
	if err != nil {
		t.Fatalf("LoadMetadata: %v", err)
	}
	if val != "8080" {
		t.Errorf("proxy_port = %q, want %q", val, "8080")
	}

	// Overwrite
	if err := pf.SaveMetadata("proxy_port", "9090"); err != nil {
		t.Fatalf("SaveMetadata overwrite: %v", err)
	}
	val2, err := pf.LoadMetadata("proxy_port")
	if err != nil {
		t.Fatalf("LoadMetadata after overwrite: %v", err)
	}
	if val2 != "9090" {
		t.Errorf("proxy_port after overwrite = %q, want %q", val2, "9090")
	}

	// Missing key
	_, err = pf.LoadMetadata("nonexistent")
	if err == nil {
		t.Error("expected error for missing key")
	}
}

func TestGetInfo(t *testing.T) {
	path := tempProjectPath(t)
	pf, err := CreateProject(path, "Info Test")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	defer pf.Close()

	// Add some data
	pf.SaveHistory([]*proxy.RequestEntry{
		{ID: "r1", Method: "GET", URL: "https://x.com", Host: "x.com", Path: "/", Protocol: "https", Timestamp: time.Now()},
		{ID: "r2", Method: "POST", URL: "https://x.com/a", Host: "x.com", Path: "/a", Protocol: "https", Timestamp: time.Now()},
	})
	pf.SaveFindings([]scanner.Finding{
		{CheckName: "XSS", Severity: scanner.SeverityHigh, URL: "https://x.com", Description: "test"},
	})
	pf.SaveScopePatterns([]string{`https?://x\.com/.*`})
	pf.SaveMatchReplaceRules([]proxy.MatchReplaceRule{
		{ID: "mr-1", Name: "test", Target: proxy.TargetRequestBody, Match: "a", Replace: "b"},
	})

	info := pf.GetInfo()
	if info.Name != "Info Test" {
		t.Errorf("Name = %q", info.Name)
	}
	if info.HistoryCount != 2 {
		t.Errorf("HistoryCount = %d, want 2", info.HistoryCount)
	}
	if info.FindingCount != 1 {
		t.Errorf("FindingCount = %d, want 1", info.FindingCount)
	}
	if info.ScopeCount != 1 {
		t.Errorf("ScopeCount = %d, want 1", info.ScopeCount)
	}
	if info.RuleCount != 1 {
		t.Errorf("RuleCount = %d, want 1", info.RuleCount)
	}
}

func TestRoundTripFullProject(t *testing.T) {
	path := tempProjectPath(t)

	// Create and populate
	pf, err := CreateProject(path, "Full Round Trip")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	pf.SaveHistory([]*proxy.RequestEntry{
		{ID: "r1", Method: "GET", URL: "https://example.com/", Host: "example.com", Path: "/", Protocol: "https", Timestamp: time.Now().UTC()},
	})
	pf.SaveFindings([]scanner.Finding{
		{CheckName: "Test", Severity: scanner.SeverityInfo, URL: "https://example.com/", Description: "test finding"},
	})
	pf.SaveScopePatterns([]string{`https?://example\.com/.*`})
	pf.SaveMatchReplaceRules([]proxy.MatchReplaceRule{
		{ID: "mr-1", Name: "test rule", Target: proxy.TargetRequestBody, Match: "foo", Replace: "bar", Enabled: true},
	})
	pf.SaveMetadata("custom_setting", "value123")
	pf.Close()

	// Reopen and verify everything persisted
	pf2, err := OpenProject(path)
	if err != nil {
		t.Fatalf("OpenProject: %v", err)
	}
	defer pf2.Close()

	if pf2.Name != "Full Round Trip" {
		t.Errorf("Name = %q", pf2.Name)
	}

	history, _ := pf2.LoadHistory(100, 0)
	if len(history) != 1 || history[0].ID != "r1" {
		t.Errorf("history round-trip failed: %d entries", len(history))
	}

	findings, _ := pf2.LoadFindings()
	if len(findings) != 1 || findings[0].CheckName != "Test" {
		t.Errorf("findings round-trip failed: %d entries", len(findings))
	}

	patterns, _ := pf2.LoadScopePatterns()
	if len(patterns) != 1 {
		t.Errorf("scope round-trip failed: %d patterns", len(patterns))
	}

	rules, _ := pf2.LoadMatchReplaceRules()
	if len(rules) != 1 || rules[0].Name != "test rule" {
		t.Errorf("rules round-trip failed: %d rules", len(rules))
	}

	val, _ := pf2.LoadMetadata("custom_setting")
	if val != "value123" {
		t.Errorf("metadata round-trip failed: %q", val)
	}
}

func TestIntruderResultDetailBudgetAndFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "detail.pry")
	pf, err := CreateProject(path, "detail")
	if err != nil {
		t.Fatal(err)
	}
	defer pf.Close()
	if err := pf.SaveIntruderAttack("atk", map[string]any{"template": "x"}); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", 1000)
	evicted := 0
	for i := 1; i <= 10; i++ {
		n, err := pf.SaveIntruderResultDetail("atk", i, big, big, 5000) // 2000 bytes each, budget 5000
		if err != nil {
			t.Fatal(err)
		}
		evicted += n
	}
	if size, _ := pf.IntruderDetailBytes(); size > 5000 {
		t.Fatalf("stored %d bytes, budget 5000", size)
	}
	if evicted == 0 {
		t.Fatal("nothing evicted")
	}
	if _, _, ok, _ := pf.LoadIntruderResultDetail("atk", 10); !ok {
		t.Fatal("newest result lost its detail")
	}
	if _, _, ok, _ := pf.LoadIntruderResultDetail("atk", 1); ok {
		t.Fatal("oldest result kept its detail over budget")
	}

	// Rows written before detail was split out still answer.
	if err := pf.SaveIntruderResult("atk", map[string]any{"id": 42, "request": "GET /old", "response": "HTTP/1.1 200 OK"}); err != nil {
		t.Fatal(err)
	}
	req, resp, ok, err := pf.LoadIntruderResultDetail("atk", 42)
	if err != nil || !ok || req != "GET /old" || resp != "HTTP/1.1 200 OK" {
		t.Fatalf("fallback: %q %q %v %v", req, resp, ok, err)
	}
}
