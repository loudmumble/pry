package wordlists

import "testing"

func TestEmbeddedWordlistsLoad(t *testing.T) {
	list := ListWordlists()
	if len(list) == 0 {
		t.Fatal("expected at least one embedded wordlist")
	}
	first := list[0]
	raw, err := GetWordlist(first.Name)
	if err != nil || len(raw) == 0 {
		t.Fatalf("GetWordlist(%q) failed: len=%d err=%v", first.Name, len(raw), err)
	}
	lines, err := GetWordlistLines(first.Name)
	if err != nil || len(lines) == 0 {
		t.Fatalf("GetWordlistLines(%q) failed: len=%d err=%v", first.Name, len(lines), err)
	}
	if _, err := GetWordlist("does-not-exist-wordlist"); err == nil {
		t.Fatal("expected error for unknown wordlist name")
	}
}
