// Package logger implements a cross-tool traffic capture logger with filtering.
// It uses a ring buffer to store log entries in memory, supporting concurrent
// reads/writes, filtered queries, text search, and export to JSON or CSV.
package logger

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// LogEntry represents a single captured HTTP transaction from any tool.
type LogEntry struct {
	ID          string              `json:"id"`
	Timestamp   time.Time           `json:"timestamp"`
	Tool        string              `json:"tool"` // "proxy", "scanner", "intruder", "repeater", "extension"
	Method      string              `json:"method"`
	URL         string              `json:"url"`
	Status      int                 `json:"status"`
	Length      int                 `json:"length"`
	Duration    int64               `json:"duration"` // milliseconds
	ReqHeaders  map[string][]string `json:"req_headers,omitempty"`
	RespHeaders map[string][]string `json:"resp_headers,omitempty"`
	ReqBody     []byte              `json:"req_body,omitempty"`
	RespBody    []byte              `json:"resp_body,omitempty"`
}

// LogFilter defines criteria for filtering log entries.
type LogFilter struct {
	Tool            string `json:"tool,omitempty"`             // exact tool name, empty = all
	InScopeOnly     bool   `json:"in_scope_only,omitempty"`   // reserved for scope integration
	MinStatus       int    `json:"min_status,omitempty"`      // 0 = no minimum
	MaxStatus       int    `json:"max_status,omitempty"`      // 0 = no maximum
	MethodFilter    string `json:"method_filter,omitempty"`   // exact HTTP method, empty = all
	URLPattern      string `json:"url_pattern,omitempty"`     // substring match on URL
	MimeType        string `json:"mime_type,omitempty"`       // substring match on Content-Type (e.g. "text/html", "json")
	FileExtension   string `json:"file_extension,omitempty"`  // URL file extension filter (e.g. "js", "css", "html")
	ShowOnlyErrors  bool   `json:"show_only_errors,omitempty"` // show only 4xx/5xx responses
}

// Logger is a thread-safe, ring-buffer-backed traffic logger.
// When the buffer is full, the oldest entries are silently dropped.
type Logger struct {
	mu      sync.RWMutex
	entries []LogEntry
	head    int // write position in ring buffer
	count   int // number of valid entries (up to maxSize)
	maxSize int
	filter  LogFilter
	nextID  int64
	// OnLog is an optional callback called after each new entry is stored.
	// It is called outside the write mutex so the callback may safely call
	// logger methods without deadlocking. It MUST be set before the first
	// call to Log(); it is not concurrency-safe to set it later.
	OnLog func(entry LogEntry)

	// File output (optional). Guarded by fileMu, independent of the ring-buffer mutex.
	fileMu        sync.Mutex
	file          *os.File
	filePath      string
	fileFormat    string // "json" (default) or "plain"
	logReqBodies  bool
	logRespBodies bool
	fileMaxBytes  int64 // rotate when the log file exceeds this size (0 = unlimited)
	fileSize      int64 // current size of the open log file
}

// New creates a new Logger with the given maximum capacity.
// If maxSize <= 0, it defaults to 10000.
func New(maxSize int) *Logger {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &Logger{
		entries: make([]LogEntry, maxSize),
		maxSize: maxSize,
	}
}

// Log adds an entry to the ring buffer. If the buffer is full, the oldest
// entry is overwritten. The entry's ID is auto-assigned if empty.
func (l *Logger) Log(entry LogEntry) {
	l.mu.Lock()

	l.nextID++
	if entry.ID == "" {
		entry.ID = fmt.Sprintf("log-%d", l.nextID)
	}
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}

	l.entries[l.head] = entry
	l.head = (l.head + 1) % l.maxSize
	if l.count < l.maxSize {
		l.count++
	}
	cb := l.OnLog
	l.mu.Unlock()

	// Fire callback outside the mutex to avoid deadlocks.
	if cb != nil {
		cb(entry)
	}
	l.writeToFile(entry)
}

// SetFileOutput enables writing each log entry to a file. An empty path disables
// file logging and closes any open file. format is "json" (default) or "plain".
// maxBytes caps the file size; when exceeded the file is rotated to "<path>.1"
// (a single backup) and a fresh file is started. maxBytes <= 0 means unlimited.
func (l *Logger) SetFileOutput(path, format string, reqBodies, respBodies bool, maxBytes int64) error {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()

	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
	if strings.TrimSpace(path) == "" {
		return nil
	}
	path = expandHome(path)
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create log dir: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	l.file = f
	l.filePath = path
	if fi, statErr := f.Stat(); statErr == nil {
		l.fileSize = fi.Size()
	} else {
		l.fileSize = 0
	}
	if format == "" {
		format = "json"
	}
	l.fileFormat = format
	l.logReqBodies = reqBodies
	l.logRespBodies = respBodies
	if maxBytes < 0 {
		maxBytes = 0
	}
	l.fileMaxBytes = maxBytes
	return nil
}

// rotateLocked rotates the current log file to "<path>.1" and opens a fresh one.
// Caller must hold fileMu and l.file must be non-nil.
func (l *Logger) rotateLocked() {
	l.file.Close()
	l.file = nil
	_ = os.Rename(l.filePath, l.filePath+".1") // best effort; replaces any prior backup
	f, err := os.OpenFile(l.filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return // logging disabled until next SetFileOutput; do not crash the proxy
	}
	l.file = f
	l.fileSize = 0
}

// CloseFile closes the log file if open.
func (l *Logger) CloseFile() {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
}

func (l *Logger) writeToFile(entry LogEntry) {
	l.fileMu.Lock()
	defer l.fileMu.Unlock()
	if l.file == nil {
		return
	}
	if !l.logReqBodies {
		entry.ReqBody = nil
	}
	if !l.logRespBodies {
		entry.RespBody = nil
	}

	var line []byte
	if l.fileFormat == "plain" {
		line = []byte(fmt.Sprintf("%s [%s] %s %s %d %dB %dms\n",
			entry.Timestamp.Format(time.RFC3339), entry.Tool, entry.Method, entry.URL,
			entry.Status, entry.Length, entry.Duration))
	} else {
		data, err := json.Marshal(entry)
		if err != nil {
			return
		}
		line = append(data, '\n')
	}

	// Rotate before writing if this line would exceed the size cap.
	if l.fileMaxBytes > 0 && l.fileSize+int64(len(line)) > l.fileMaxBytes {
		l.rotateLocked()
		if l.file == nil {
			return
		}
	}
	n, err := l.file.Write(line)
	if err == nil {
		l.fileSize += int64(n)
	}
}

// expandHome expands a leading ~/ to the user's home directory.
func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// SetFilter sets the active filter. Subsequent GetEntries and Search calls
// will apply this filter.
func (l *Logger) SetFilter(filter LogFilter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.filter = filter
}

// GetFilter returns the currently active filter.
func (l *Logger) GetFilter() LogFilter {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.filter
}

// GetEntries returns filtered entries with pagination. Results are in reverse
// chronological order (newest first). limit <= 0 returns all matching entries.
func (l *Logger) GetEntries(limit, offset int) []LogEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()

	filtered := l.filteredSnapshot()

	if offset >= len(filtered) {
		return nil
	}
	end := len(filtered)
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}

	result := make([]LogEntry, end-offset)
	copy(result, filtered[offset:end])
	return result
}

// Search returns entries where the query string appears in the URL, request/response
// headers, or request/response body. The active filter is also applied.
func (l *Logger) Search(query string) []LogEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if query == "" {
		return l.filteredSnapshot()
	}

	q := strings.ToLower(query)
	var results []LogEntry

	snapshot := l.filteredSnapshot()
	for _, e := range snapshot {
		if matchesSearch(e, q) {
			results = append(results, e)
		}
	}
	return results
}

// Export serializes all filtered entries to the specified format.
// Supported formats: "json" and "csv".
func (l *Logger) Export(format string) ([]byte, error) {
	l.mu.RLock()
	snapshot := l.filteredSnapshot()
	l.mu.RUnlock()

	switch strings.ToLower(format) {
	case "json":
		return json.MarshalIndent(snapshot, "", "  ")
	case "csv":
		return exportCSV(snapshot)
	default:
		return nil, fmt.Errorf("unsupported export format: %q (use \"json\" or \"csv\")", format)
	}
}

// Clear removes all entries from the buffer and resets the ID counter.
func (l *Logger) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = make([]LogEntry, l.maxSize)
	l.head = 0
	l.count = 0
	l.nextID = 0
}

// Count returns the number of entries currently in the buffer (unfiltered).
func (l *Logger) Count() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.count
}

// --- internal helpers ---

// orderedSnapshot returns all valid entries in reverse chronological order (newest first).
// Must be called with at least a read lock held.
func (l *Logger) orderedSnapshot() []LogEntry {
	if l.count == 0 {
		return nil
	}

	result := make([]LogEntry, 0, l.count)
	for i := 0; i < l.count; i++ {
		// Walk backwards from the most recent entry
		idx := (l.head - 1 - i + l.maxSize) % l.maxSize
		result = append(result, l.entries[idx])
	}
	return result
}

// filteredSnapshot returns ordered entries matching the active filter.
// Must be called with at least a read lock held.
func (l *Logger) filteredSnapshot() []LogEntry {
	all := l.orderedSnapshot()
	if isEmptyFilter(l.filter) {
		return all
	}

	var filtered []LogEntry
	for _, e := range all {
		if matchesFilter(e, l.filter) {
			filtered = append(filtered, e)
		}
	}
	return filtered
}

func isEmptyFilter(f LogFilter) bool {
	return f.Tool == "" && f.MinStatus == 0 && f.MaxStatus == 0 &&
		f.MethodFilter == "" && f.URLPattern == "" && !f.InScopeOnly &&
		f.MimeType == "" && f.FileExtension == "" && !f.ShowOnlyErrors
}

func matchesFilter(e LogEntry, f LogFilter) bool {
	if f.Tool != "" && !strings.EqualFold(e.Tool, f.Tool) {
		return false
	}
	if f.MinStatus > 0 && e.Status < f.MinStatus {
		return false
	}
	if f.MaxStatus > 0 && e.Status > f.MaxStatus {
		return false
	}
	if f.MethodFilter != "" && !strings.EqualFold(e.Method, f.MethodFilter) {
		return false
	}
	if f.URLPattern != "" && !strings.Contains(strings.ToLower(e.URL), strings.ToLower(f.URLPattern)) {
		return false
	}
	if f.MimeType != "" {
		ct := getContentType(e)
		if !strings.Contains(strings.ToLower(ct), strings.ToLower(f.MimeType)) {
			return false
		}
	}
	if f.FileExtension != "" {
		ext := urlExtension(e.URL)
		if !strings.EqualFold(ext, f.FileExtension) {
			return false
		}
	}
	if f.ShowOnlyErrors && e.Status < 400 {
		return false
	}
	return true
}

// getContentType extracts Content-Type from response headers.
func getContentType(e LogEntry) string {
	for k, vals := range e.RespHeaders {
		if strings.EqualFold(k, "Content-Type") && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

// urlExtension extracts the file extension from a URL path (e.g. "js" from "/app.js").
func urlExtension(rawURL string) string {
	// Strip query string and fragment.
	path := rawURL
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		path = path[:idx]
	}
	if idx := strings.IndexByte(path, '#'); idx >= 0 {
		path = path[:idx]
	}
	// Find last path segment.
	if idx := strings.LastIndexByte(path, '/'); idx >= 0 {
		path = path[idx+1:]
	}
	// Extract extension.
	if idx := strings.LastIndexByte(path, '.'); idx >= 0 && idx < len(path)-1 {
		return path[idx+1:]
	}
	return ""
}

func matchesSearch(e LogEntry, query string) bool {
	// URL
	if strings.Contains(strings.ToLower(e.URL), query) {
		return true
	}
	// Request headers
	for k, vals := range e.ReqHeaders {
		if strings.Contains(strings.ToLower(k), query) {
			return true
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), query) {
				return true
			}
		}
	}
	// Response headers
	for k, vals := range e.RespHeaders {
		if strings.Contains(strings.ToLower(k), query) {
			return true
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), query) {
				return true
			}
		}
	}
	// Request body
	if len(e.ReqBody) > 0 && strings.Contains(strings.ToLower(string(e.ReqBody)), query) {
		return true
	}
	// Response body
	if len(e.RespBody) > 0 && strings.Contains(strings.ToLower(string(e.RespBody)), query) {
		return true
	}
	return false
}

func exportCSV(entries []LogEntry) ([]byte, error) {
	var buf strings.Builder
	w := csv.NewWriter(&buf)

	// Header row
	if err := w.Write([]string{"id", "timestamp", "tool", "method", "url", "status", "length", "duration_ms"}); err != nil {
		return nil, fmt.Errorf("write csv header: %w", err)
	}

	for _, e := range entries {
		row := []string{
			e.ID,
			e.Timestamp.Format(time.RFC3339),
			e.Tool,
			e.Method,
			e.URL,
			fmt.Sprintf("%d", e.Status),
			fmt.Sprintf("%d", e.Length),
			fmt.Sprintf("%d", e.Duration),
		}
		if err := w.Write(row); err != nil {
			return nil, fmt.Errorf("write csv row: %w", err)
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flush csv: %w", err)
	}
	return []byte(buf.String()), nil
}
