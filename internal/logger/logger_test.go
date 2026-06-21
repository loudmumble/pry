package logger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoggerFileOutputJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.log")
	l := New(100)
	if err := l.SetFileOutput(path, "json", false, false, 0); err != nil {
		t.Fatalf("SetFileOutput: %v", err)
	}
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "http://x/", Status: 200, ReqBody: []byte("secret")})
	l.CloseFile()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, `"url":"http://x/"`) {
		t.Errorf("expected url in log line, got: %s", s)
	}
	if strings.Contains(s, "secret") {
		t.Error("request body should be omitted when logReqBodies=false")
	}
}

func TestLoggerFileOutputPlainAndDisable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.log")
	l := New(100)
	if err := l.SetFileOutput(path, "plain", false, false, 0); err != nil {
		t.Fatalf("SetFileOutput: %v", err)
	}
	l.Log(LogEntry{Tool: "scanner", Method: "POST", URL: "http://y/", Status: 404})
	// Disabling must stop further writes.
	l.SetFileOutput("", "", false, false, 0)
	l.Log(LogEntry{Tool: "scanner", Method: "GET", URL: "http://z/", Status: 200})

	data, _ := os.ReadFile(path)
	s := string(data)
	if !strings.Contains(s, "POST http://y/ 404") {
		t.Errorf("plain format unexpected: %s", s)
	}
	if strings.Contains(s, "http://z/") {
		t.Error("entry logged after disabling file output")
	}
}

func TestNew(t *testing.T) {
	l := New(100)
	if l.Count() != 0 {
		t.Errorf("Count = %d, want 0", l.Count())
	}
}

func TestNewDefaultSize(t *testing.T) {
	l := New(0)
	if l.maxSize != 10000 {
		t.Errorf("maxSize = %d, want 10000", l.maxSize)
	}
}

func TestLogAndCount(t *testing.T) {
	l := New(100)

	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/"})
	l.Log(LogEntry{Tool: "scanner", Method: "POST", URL: "https://example.com/api"})

	if l.Count() != 2 {
		t.Errorf("Count = %d, want 2", l.Count())
	}
}

func TestLogAutoID(t *testing.T) {
	l := New(10)
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/"})

	entries := l.GetEntries(10, 0)
	if len(entries) != 1 {
		t.Fatalf("GetEntries returned %d, want 1", len(entries))
	}
	if entries[0].ID == "" {
		t.Error("auto-assigned ID should not be empty")
	}
	if !strings.HasPrefix(entries[0].ID, "log-") {
		t.Errorf("ID = %q, want prefix 'log-'", entries[0].ID)
	}
}

func TestLogPreserveID(t *testing.T) {
	l := New(10)
	l.Log(LogEntry{ID: "custom-id", Tool: "proxy", Method: "GET", URL: "https://example.com/"})

	entries := l.GetEntries(10, 0)
	if entries[0].ID != "custom-id" {
		t.Errorf("ID = %q, want %q", entries[0].ID, "custom-id")
	}
}

func TestRingBufferOverwrite(t *testing.T) {
	l := New(3) // small buffer

	for i := 0; i < 5; i++ {
		l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/" + string(rune('a'+i))})
	}

	if l.Count() != 3 {
		t.Errorf("Count = %d, want 3 (buffer is full)", l.Count())
	}

	entries := l.GetEntries(10, 0)
	if len(entries) != 3 {
		t.Fatalf("GetEntries returned %d, want 3", len(entries))
	}

	// Should have the 3 most recent entries (c, d, e) in reverse order (e, d, c)
	urls := []string{entries[0].URL, entries[1].URL, entries[2].URL}
	if urls[0] != "https://example.com/e" {
		t.Errorf("newest = %q, want 'e'", urls[0])
	}
	if urls[2] != "https://example.com/c" {
		t.Errorf("oldest = %q, want 'c'", urls[2])
	}
}

func TestGetEntriesOrder(t *testing.T) {
	l := New(100)

	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://first.com/", Timestamp: time.Now().Add(-2 * time.Second)})
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://second.com/", Timestamp: time.Now().Add(-time.Second)})
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://third.com/", Timestamp: time.Now()})

	entries := l.GetEntries(10, 0)
	if len(entries) != 3 {
		t.Fatalf("GetEntries returned %d, want 3", len(entries))
	}
	// Newest first
	if entries[0].URL != "https://third.com/" {
		t.Errorf("first = %q, want third.com (newest)", entries[0].URL)
	}
	if entries[2].URL != "https://first.com/" {
		t.Errorf("last = %q, want first.com (oldest)", entries[2].URL)
	}
}

func TestGetEntriesPagination(t *testing.T) {
	l := New(100)
	for i := 0; i < 10; i++ {
		l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/"})
	}

	page1 := l.GetEntries(3, 0)
	if len(page1) != 3 {
		t.Errorf("page 1 = %d entries, want 3", len(page1))
	}

	page2 := l.GetEntries(3, 3)
	if len(page2) != 3 {
		t.Errorf("page 2 = %d entries, want 3", len(page2))
	}

	// Past end
	pastEnd := l.GetEntries(10, 100)
	if pastEnd != nil {
		t.Errorf("past end should return nil, got %d entries", len(pastEnd))
	}
}

func TestSetFilter(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://a.com/", Status: 200})
	l.Log(LogEntry{Tool: "scanner", Method: "POST", URL: "https://b.com/", Status: 404})
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://c.com/", Status: 500})
	l.Log(LogEntry{Tool: "intruder", Method: "GET", URL: "https://d.com/", Status: 200})

	// Filter by tool
	l.SetFilter(LogFilter{Tool: "proxy"})
	entries := l.GetEntries(100, 0)
	if len(entries) != 2 {
		t.Errorf("tool filter: got %d entries, want 2", len(entries))
	}
	for _, e := range entries {
		if e.Tool != "proxy" {
			t.Errorf("tool filter: got tool %q", e.Tool)
		}
	}

	// Filter by status range
	l.SetFilter(LogFilter{MinStatus: 400, MaxStatus: 499})
	entries = l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("status filter: got %d entries, want 1", len(entries))
	}

	// Filter by method
	l.SetFilter(LogFilter{MethodFilter: "POST"})
	entries = l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("method filter: got %d entries, want 1", len(entries))
	}

	// Filter by URL pattern
	l.SetFilter(LogFilter{URLPattern: "b.com"})
	entries = l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("URL filter: got %d entries, want 1", len(entries))
	}

	// Combined filter
	l.SetFilter(LogFilter{Tool: "proxy", MinStatus: 200, MaxStatus: 299})
	entries = l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("combined filter: got %d entries, want 1", len(entries))
	}

	// Reset filter
	l.SetFilter(LogFilter{})
	entries = l.GetEntries(100, 0)
	if len(entries) != 4 {
		t.Errorf("no filter: got %d entries, want 4", len(entries))
	}
}

func TestGetFilter(t *testing.T) {
	l := New(100)
	f := LogFilter{Tool: "proxy", MinStatus: 200}
	l.SetFilter(f)

	got := l.GetFilter()
	if got.Tool != "proxy" || got.MinStatus != 200 {
		t.Errorf("GetFilter = %+v, want %+v", got, f)
	}
}

func TestSearch(t *testing.T) {
	l := New(100)

	l.Log(LogEntry{
		Tool:   "proxy",
		Method: "GET",
		URL:    "https://example.com/api/users",
		ReqHeaders: map[string][]string{
			"Authorization": {"Bearer token123"},
		},
	})
	l.Log(LogEntry{
		Tool:     "scanner",
		Method:   "POST",
		URL:      "https://other.com/login",
		RespBody: []byte(`{"error":"invalid password"}`),
	})
	l.Log(LogEntry{
		Tool:    "repeater",
		Method:  "GET",
		URL:     "https://third.com/",
		ReqBody: []byte("search=token123"),
	})

	// Search URL
	results := l.Search("api/users")
	if len(results) != 1 {
		t.Errorf("search URL: got %d results, want 1", len(results))
	}

	// Search response body
	results = l.Search("invalid password")
	if len(results) != 1 {
		t.Errorf("search body: got %d results, want 1", len(results))
	}

	// Search request headers
	results = l.Search("Bearer token123")
	if len(results) != 1 {
		t.Errorf("search req headers: got %d results, want 1", len(results))
	}

	// Search request body
	results = l.Search("token123")
	if len(results) != 2 { // header + req body
		t.Errorf("search 'token123': got %d results, want 2", len(results))
	}

	// Case insensitive
	results = l.Search("INVALID PASSWORD")
	if len(results) != 1 {
		t.Errorf("case insensitive search: got %d results, want 1", len(results))
	}

	// Empty query returns all
	results = l.Search("")
	if len(results) != 3 {
		t.Errorf("empty search: got %d results, want 3", len(results))
	}
}

func TestSearchWithFilter(t *testing.T) {
	l := New(100)

	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/api"})
	l.Log(LogEntry{Tool: "scanner", Method: "GET", URL: "https://example.com/api"})

	// Set filter to only proxy
	l.SetFilter(LogFilter{Tool: "proxy"})

	results := l.Search("example.com")
	if len(results) != 1 {
		t.Errorf("filtered search: got %d results, want 1 (proxy only)", len(results))
	}
}

func TestExportJSON(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/", Status: 200, Length: 1024, Duration: 42})

	data, err := l.Export("json")
	if err != nil {
		t.Fatalf("Export JSON: %v", err)
	}

	var entries []LogEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("JSON export: %d entries, want 1", len(entries))
	}
	if entries[0].URL != "https://example.com/" {
		t.Errorf("JSON export URL = %q", entries[0].URL)
	}
}

func TestExportCSV(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/", Status: 200, Length: 1024, Duration: 42})
	l.Log(LogEntry{Tool: "scanner", Method: "POST", URL: "https://api.example.com/", Status: 404, Length: 0, Duration: 100})

	data, err := l.Export("csv")
	if err != nil {
		t.Fatalf("Export CSV: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 { // header + 2 rows
		t.Errorf("CSV lines = %d, want 3", len(lines))
	}

	// Check header
	if !strings.Contains(lines[0], "id,timestamp,tool,method,url,status,length,duration_ms") {
		t.Errorf("CSV header = %q", lines[0])
	}
}

func TestExportUnsupportedFormat(t *testing.T) {
	l := New(100)
	_, err := l.Export("xml")
	if err == nil {
		t.Fatal("expected error for unsupported format")
	}
}

func TestClear(t *testing.T) {
	l := New(100)
	for i := 0; i < 5; i++ {
		l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/"})
	}
	if l.Count() != 5 {
		t.Fatalf("before clear: Count = %d", l.Count())
	}

	l.Clear()

	if l.Count() != 0 {
		t.Errorf("after clear: Count = %d, want 0", l.Count())
	}
	entries := l.GetEntries(100, 0)
	if len(entries) != 0 {
		t.Errorf("after clear: GetEntries = %d, want 0", len(entries))
	}
}

func TestFilterCaseInsensitive(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "Proxy", Method: "get", URL: "https://EXAMPLE.com/"})

	l.SetFilter(LogFilter{Tool: "proxy"})
	entries := l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("case insensitive tool filter: got %d, want 1", len(entries))
	}

	l.SetFilter(LogFilter{MethodFilter: "GET"})
	entries = l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("case insensitive method filter: got %d, want 1", len(entries))
	}

	l.SetFilter(LogFilter{URLPattern: "example.com"})
	entries = l.GetEntries(100, 0)
	if len(entries) != 1 {
		t.Errorf("case insensitive URL filter: got %d, want 1", len(entries))
	}
}

func TestConcurrentAccess(t *testing.T) {
	l := New(1000)
	done := make(chan struct{})

	// Writer goroutine
	go func() {
		for i := 0; i < 500; i++ {
			l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/"})
		}
		done <- struct{}{}
	}()

	// Reader goroutine
	go func() {
		for i := 0; i < 500; i++ {
			l.GetEntries(10, 0)
			l.Count()
			l.Search("example")
		}
		done <- struct{}{}
	}()

	<-done
	<-done

	count := l.Count()
	if count != 500 {
		t.Errorf("after concurrent ops: Count = %d, want 500", count)
	}
}

func TestAutoTimestamp(t *testing.T) {
	l := New(10)
	before := time.Now()
	l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "https://example.com/"})
	after := time.Now()

	entries := l.GetEntries(1, 0)
	if entries[0].Timestamp.Before(before) || entries[0].Timestamp.After(after) {
		t.Errorf("auto timestamp %v not between %v and %v", entries[0].Timestamp, before, after)
	}
}

func TestFilterByMimeType(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/page", RespHeaders: map[string][]string{"Content-Type": {"text/html; charset=utf-8"}}})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/api", RespHeaders: map[string][]string{"Content-Type": {"application/json"}}})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/img", RespHeaders: map[string][]string{"Content-Type": {"image/png"}}})

	l.SetFilter(LogFilter{MimeType: "json"})
	entries := l.GetEntries(0, 0)
	if len(entries) != 1 {
		t.Fatalf("expected 1 json entry, got %d", len(entries))
	}
	if entries[0].URL != "http://a.com/api" {
		t.Errorf("expected api URL, got %s", entries[0].URL)
	}
}

func TestFilterByFileExtension(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/app.js"})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/style.css"})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/page.html"})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/api/data?format=json"})

	l.SetFilter(LogFilter{FileExtension: "js"})
	entries := l.GetEntries(0, 0)
	if len(entries) != 1 {
		t.Fatalf("expected 1 js entry, got %d", len(entries))
	}
}

func TestFilterShowOnlyErrors(t *testing.T) {
	l := New(100)
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/ok", Status: 200})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/redir", Status: 302})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/notfound", Status: 404})
	l.Log(LogEntry{Tool: "proxy", URL: "http://a.com/error", Status: 500})

	l.SetFilter(LogFilter{ShowOnlyErrors: true})
	entries := l.GetEntries(0, 0)
	if len(entries) != 2 {
		t.Fatalf("expected 2 error entries (404 + 500), got %d", len(entries))
	}
}

func TestURLExtension(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"http://a.com/app.js", "js"},
		{"http://a.com/style.css?v=2", "css"},
		{"http://a.com/page.html#section", "html"},
		{"http://a.com/api/data", ""},
		{"http://a.com/", ""},
		{"http://a.com/file.tar.gz", "gz"},
	}
	for _, tt := range tests {
		got := urlExtension(tt.url)
		if got != tt.want {
			t.Errorf("urlExtension(%q) = %q, want %q", tt.url, got, tt.want)
		}
	}
}

func TestGetContentType(t *testing.T) {
	e := LogEntry{RespHeaders: map[string][]string{"content-type": {"text/html"}}}
	ct := getContentType(e)
	if ct != "text/html" {
		t.Errorf("expected 'text/html', got %q", ct)
	}

	e2 := LogEntry{RespHeaders: map[string][]string{"X-Custom": {"value"}}}
	ct2 := getContentType(e2)
	if ct2 != "" {
		t.Errorf("expected empty, got %q", ct2)
	}
}

func TestLoggerFileRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rot.log")
	l := New(100)
	// Cap spans ~2 lines so writing several entries forces a rotation while each
	// individual line still fits under the cap.
	const cap = int64(200)
	if err := l.SetFileOutput(path, "plain", false, false, cap); err != nil {
		t.Fatalf("SetFileOutput: %v", err)
	}
	for i := 0; i < 6; i++ {
		l.Log(LogEntry{Tool: "proxy", Method: "GET", URL: "http://example.test/some/long/path", Status: 200})
	}
	l.CloseFile()

	// A backup file must exist after rotation, and the active file must stay under cap.
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Errorf("expected rotated backup %s.1 to exist: %v", path, err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > cap {
		t.Errorf("active log %d bytes exceeds cap %d", fi.Size(), cap)
	}
}
