package proxy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatchReplaceFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "match_replace.json")

	src := NewMatchReplaceEngine()
	if _, err := src.AddRuleFull(MatchReplaceRule{
		Name: "ua", Target: TargetRequestHeader, HeaderName: "User-Agent",
		Match: ".*", Replace: "pry", IsRegex: true, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.SaveFile(path); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}

	dst := NewMatchReplaceEngine()
	skipped, err := dst.LoadFile(path)
	if err != nil || len(skipped) != 0 {
		t.Fatalf("LoadFile: err=%v skipped=%v", err, skipped)
	}
	rules := dst.ListRules()
	if len(rules) != 1 || rules[0].Name != "ua" || rules[0].HeaderName != "User-Agent" || !rules[0].Enabled {
		t.Fatalf("rules not restored: %+v", rules)
	}
}

func TestMatchReplaceLoadFileMissingAndInvalid(t *testing.T) {
	dir := t.TempDir()
	e := NewMatchReplaceEngine()
	if skipped, err := e.LoadFile(filepath.Join(dir, "none.json")); err != nil || skipped != nil {
		t.Fatalf("missing file should be ignored, got skipped=%v err=%v", skipped, err)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`[{"name":"old","target":"request","match":"a","enabled":true}]`), 0600); err != nil {
		t.Fatal(err)
	}
	skipped, err := e.LoadFile(bad)
	if err != nil || len(skipped) != 1 {
		t.Fatalf("rule with an unknown target should be skipped and reported, got skipped=%v err=%v", skipped, err)
	}
	if len(e.ListRules()) != 0 {
		t.Fatal("rejected rule was added")
	}
}
