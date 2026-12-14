package proxy

import (
	"path/filepath"
	"testing"
	"time"
)

// Body and query search match substrings, and LIKE wildcards in the search
// text are taken literally.
func TestFilterEntriesSubstring(t *testing.T) {
	db, err := OpenHistoryDBAt(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, body := range []string{"pass=password123", "nothing here", "100% off_sale"} {
		id := string(rune('a' + i))
		e := &RequestEntry{ID: id, Method: "GET", URL: "http://h/p" + id, Host: "h", Path: "/p" + id, ResponseStatus: 200, ResponseBody: []byte(body), Timestamp: time.Now()}
		if err := db.SaveEntry(e); err != nil {
			t.Fatal(err)
		}
	}
	count := func(f HistoryFilter) int {
		got, err := db.FilterEntries(f)
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	if n := count(HistoryFilter{Body: "password"}); n != 1 {
		t.Errorf("body substring: %d matches, want 1", n)
	}
	if n := count(HistoryFilter{Body: "PASSWORD"}); n != 1 {
		t.Errorf("body search should ignore case: %d matches", n)
	}
	if n := count(HistoryFilter{Body: "%"}); n != 1 {
		t.Errorf("%% taken as a wildcard: %d matches, want 1", n)
	}
	if n := count(HistoryFilter{Body: "s_w"}); n != 0 {
		t.Errorf("_ taken as a wildcard: %d matches, want 0", n)
	}
	if n := count(HistoryFilter{Query: "/pb"}); n != 1 {
		t.Errorf("query substring: %d matches, want 1", n)
	}
}
