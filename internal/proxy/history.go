package proxy

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
	"strings"
)

// HistoryDB persists proxy request/response pairs to SQLite.
type HistoryDB struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS requests (
	id            TEXT PRIMARY KEY,
	method        TEXT NOT NULL,
	url           TEXT NOT NULL,
	host          TEXT NOT NULL,
	path          TEXT NOT NULL,
	protocol      TEXT NOT NULL DEFAULT 'http',
	req_headers   TEXT,
	req_body      BLOB,
	resp_status   INTEGER DEFAULT 0,
	resp_headers  TEXT,
	resp_body     BLOB,
	duration_ms   INTEGER DEFAULT 0,
	timestamp     TEXT NOT NULL,
	is_intercepted INTEGER DEFAULT 0,
	was_modified   INTEGER DEFAULT 0,
	annotations   TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_requests_host ON requests(host);
CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_method ON requests(method);

CREATE VIRTUAL TABLE IF NOT EXISTS history_fts USING fts5(
	url, host, path, resp_body,
	content=requests,
	content_rowid=rowid
);

CREATE TRIGGER IF NOT EXISTS history_fts_ai AFTER INSERT ON requests BEGIN
	INSERT INTO history_fts(rowid, url, host, path, resp_body)
	VALUES (new.rowid, new.url, new.host, new.path, CAST(new.resp_body AS TEXT));
END;

CREATE TRIGGER IF NOT EXISTS history_fts_ad AFTER DELETE ON requests BEGIN
	INSERT INTO history_fts(history_fts, rowid, url, host, path, resp_body)
	VALUES ('delete', old.rowid, old.url, old.host, old.path, CAST(old.resp_body AS TEXT));
END;

CREATE TRIGGER IF NOT EXISTS history_fts_au AFTER UPDATE ON requests BEGIN
	INSERT INTO history_fts(history_fts, rowid, url, host, path, resp_body)
	VALUES ('delete', old.rowid, old.url, old.host, old.path, CAST(old.resp_body AS TEXT));
	INSERT INTO history_fts(rowid, url, host, path, resp_body)
	VALUES (new.rowid, new.url, new.host, new.path, CAST(new.resp_body AS TEXT));
END;

CREATE TABLE IF NOT EXISTS findings (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	check_name  TEXT NOT NULL,
	severity    TEXT NOT NULL,
	url         TEXT NOT NULL,
	parameter   TEXT DEFAULT '',
	payload     TEXT DEFAULT '',
	evidence    TEXT DEFAULT '',
	description TEXT DEFAULT '',
	source      TEXT NOT NULL DEFAULT 'active',
	timestamp   TEXT NOT NULL,
	finding_json TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_timestamp ON findings(timestamp);
`

const migrateAnnotations = `ALTER TABLE requests ADD COLUMN annotations TEXT DEFAULT ''`
const migrateHighlight = `ALTER TABLE requests ADD COLUMN highlight TEXT DEFAULT ''`
const migrateComment = `ALTER TABLE requests ADD COLUMN comment TEXT DEFAULT ''`
const migrateFindingJSON = `ALTER TABLE findings ADD COLUMN finding_json TEXT DEFAULT ''`

// OpenHistoryDB opens or creates the SQLite history database at the default path.
func OpenHistoryDB() (*HistoryDB, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("get home dir: %w", err)
	}
	dir := filepath.Join(home, ".pry")
	return OpenHistoryDBAt(filepath.Join(dir, "history.db"))
}

// OpenHistoryDBAt opens or creates the SQLite history database at the given path.
func OpenHistoryDBAt(dbPath string) (*HistoryDB, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create history dir: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open history db: %w", err)
	}

	// Set pragmas for performance
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA cache_size=2000",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("set pragma: %w", err)
		}
	}

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	// Migrate: add columns if missing (idempotent)
	db.Exec(migrateAnnotations) //nolint:errcheck // column may already exist
	db.Exec(migrateHighlight)   //nolint:errcheck // column may already exist
	db.Exec(migrateComment)     //nolint:errcheck // column may already exist
	db.Exec(migrateFindingJSON) //nolint:errcheck // column may already exist

	return &HistoryDB{db: db}, nil
}

// SaveEntry persists a RequestEntry to the database.
func (h *HistoryDB) SaveEntry(entry *RequestEntry) error {
	reqHeaders, _ := json.Marshal(entry.RequestHeaders)
	respHeaders, _ := json.Marshal(entry.ResponseHeaders)

	_, err := h.db.Exec(`
		INSERT OR REPLACE INTO requests
			(id, method, url, host, path, protocol, req_headers, req_body,
			 resp_status, resp_headers, resp_body, duration_ms, timestamp,
			 is_intercepted, was_modified, highlight, comment)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID,
		entry.Method,
		entry.URL,
		entry.Host,
		entry.Path,
		entry.Protocol,
		string(reqHeaders),
		entry.RequestBody,
		entry.ResponseStatus,
		string(respHeaders),
		entry.ResponseBody,
		entry.DurationMs,
		entry.Timestamp.Format(time.RFC3339Nano),
		boolToInt(entry.IsIntercepted),
		boolToInt(entry.WasModified),
		entry.Highlight,
		entry.Comment,
	)
	return err
}

// GetEntries retrieves request entries with pagination.
// Returns entries in reverse chronological order.
func (h *HistoryDB) GetEntries(limit, offset int) ([]*RequestEntry, error) {
	rows, err := h.db.Query(`
		SELECT id, method, url, host, path, protocol, req_headers, req_body,
		       resp_status, resp_headers, resp_body, duration_ms, timestamp,
		       is_intercepted, was_modified, highlight, comment
		FROM requests
		ORDER BY timestamp DESC
		LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEntries(rows)
}

// GetEntryByID retrieves a single entry by ID.
func (h *HistoryDB) GetEntryByID(id string) (*RequestEntry, error) {
	rows, err := h.db.Query(`
		SELECT id, method, url, host, path, protocol, req_headers, req_body,
		       resp_status, resp_headers, resp_body, duration_ms, timestamp,
		       is_intercepted, was_modified, highlight, comment
		FROM requests
		WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	entries, err := scanEntries(rows)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	return entries[0], nil
}

// SearchEntries finds entries matching a URL or host pattern.
func (h *HistoryDB) SearchEntries(query string, limit int) ([]*RequestEntry, error) {
	pattern := "%" + query + "%"
	rows, err := h.db.Query(`
		SELECT id, method, url, host, path, protocol, req_headers, req_body,
		       resp_status, resp_headers, resp_body, duration_ms, timestamp,
		       is_intercepted, was_modified, highlight, comment
		FROM requests
		WHERE url LIKE ? OR host LIKE ? OR path LIKE ?
		ORDER BY timestamp DESC
		LIMIT ?`, pattern, pattern, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEntries(rows)
}

// Count returns the total number of stored entries.
func (h *HistoryDB) Count() (int, error) {
	var count int
	err := h.db.QueryRow("SELECT COUNT(*) FROM requests").Scan(&count)
	return count, err
}

// Prune enforces a retention budget: it keeps the newest maxEntries requests
// and deletes the rest, oldest first. Entries the user highlighted or
// commented on are never deleted and do not count towards the budget. It
// returns how many rows were removed. maxEntries <= 0 means no limit.
func (h *HistoryDB) Prune(maxEntries int) (int64, error) {
	if maxEntries <= 0 {
		return 0, nil
	}
	res, err := h.db.Exec(`
		DELETE FROM requests WHERE id IN (
			SELECT id FROM requests
			WHERE COALESCE(highlight, '') = '' AND COALESCE(comment, '') = ''
			ORDER BY timestamp DESC
			LIMIT -1 OFFSET ?
		)`, maxEntries)
	if err != nil {
		return 0, err
	}
	removed, _ := res.RowsAffected()
	if removed > 0 {
		// Hand freed pages back to the WAL-mode file without blocking writers
		// for long; a failure here only delays reclaiming disk space.
		h.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)") //nolint:errcheck
	}
	return removed, nil
}

// Clear removes all entries from the database.
func (h *HistoryDB) Clear() error {
	_, err := h.db.Exec("DELETE FROM requests")
	return err
}

// ClearFindings removes all findings from the database.
func (h *HistoryDB) ClearFindings() error {
	_, err := h.db.Exec("DELETE FROM findings")
	return err
}

// HistoryFilter defines search/filter criteria for history queries.
type HistoryFilter struct {
	Query     string // free-text search in URL/host/path
	Method    string // exact HTTP method (GET, POST, etc.)
	Host      string // exact host match
	MinStatus int    // minimum response status code (inclusive)
	MaxStatus int    // maximum response status code (inclusive)
	Body      string // search in response body content
	Limit     int    // max results (0 = default 100)
}

// likeContains turns s into a LIKE pattern matching any value that contains
// it, escaping LIKE's own wildcards.
func likeContains(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

// FilterEntries retrieves entries matching multiple filter criteria.
func (h *HistoryDB) FilterEntries(f HistoryFilter) ([]*RequestEntry, error) {
	var conditions []string
	var args []interface{}

	if f.Query != "" {
		pattern := likeContains(f.Query)
		conditions = append(conditions, `(url LIKE ? ESCAPE '\' OR host LIKE ? ESCAPE '\' OR path LIKE ? ESCAPE '\')`)
		args = append(args, pattern, pattern, pattern)
	}
	if f.Method != "" {
		conditions = append(conditions, "method = ?")
		args = append(args, f.Method)
	}
	if f.Host != "" {
		conditions = append(conditions, "host = ?")
		args = append(args, f.Host)
	}
	if f.MinStatus > 0 {
		conditions = append(conditions, "resp_status >= ?")
		args = append(args, f.MinStatus)
	}
	if f.MaxStatus > 0 {
		conditions = append(conditions, "resp_status <= ?")
		args = append(args, f.MaxStatus)
	}
	if f.Body != "" {
		// A plain substring match (case-insensitive for ASCII): full-text
		// search matches whole tokens only, so "password" would miss
		// "pass=password123".
		conditions = append(conditions, `CAST(resp_body AS TEXT) LIKE ? ESCAPE '\'`)
		args = append(args, likeContains(f.Body))
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + conditions[0]
		for _, c := range conditions[1:] {
			where += " AND " + c
		}
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}

	query := fmt.Sprintf(`
		SELECT id, method, url, host, path, protocol, req_headers, req_body,
		       resp_status, resp_headers, resp_body, duration_ms, timestamp,
		       is_intercepted, was_modified, highlight, comment
		FROM requests
		%s
		ORDER BY timestamp DESC
		LIMIT ?`, where)
	args = append(args, limit)

	rows, err := h.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	return scanEntries(rows)
}

// SetHighlight updates the highlight color for a history entry.
func (h *HistoryDB) SetHighlight(id, color string) error {
	_, err := h.db.Exec(`UPDATE requests SET highlight = ? WHERE id = ?`, color, id)
	return err
}

// SetComment updates the comment for a history entry.
func (h *HistoryDB) SetComment(id, comment string) error {
	_, err := h.db.Exec(`UPDATE requests SET comment = ? WHERE id = ?`, comment, id)
	return err
}

// DeleteEntries removes history entries by ID.
func (h *HistoryDB) DeleteEntries(ids []string) error {
	for _, id := range ids {
		if _, err := h.db.Exec(`DELETE FROM requests WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the database connection.
func (h *HistoryDB) Close() error {
	if h.db != nil {
		return h.db.Close()
	}
	return nil
}

func scanEntries(rows *sql.Rows) ([]*RequestEntry, error) {
	var entries []*RequestEntry
	for rows.Next() {
		var (
			entry           RequestEntry
			reqHeadersJSON  string
			respHeadersJSON sql.NullString
			timestampStr    string
			isIntercepted   int
			wasModified     int
			highlight       sql.NullString
			comment         sql.NullString
		)

		err := rows.Scan(
			&entry.ID,
			&entry.Method,
			&entry.URL,
			&entry.Host,
			&entry.Path,
			&entry.Protocol,
			&reqHeadersJSON,
			&entry.RequestBody,
			&entry.ResponseStatus,
			&respHeadersJSON,
			&entry.ResponseBody,
			&entry.DurationMs,
			&timestampStr,
			&isIntercepted,
			&wasModified,
			&highlight,
			&comment,
		)
		if err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}

		entry.IsIntercepted = isIntercepted == 1
		entry.WasModified = wasModified == 1
		if highlight.Valid {
			entry.Highlight = highlight.String
		}
		if comment.Valid {
			entry.Comment = comment.String
		}

		if t, err := time.Parse(time.RFC3339Nano, timestampStr); err == nil {
			entry.Timestamp = t
		}

		if reqHeadersJSON != "" {
			json.Unmarshal([]byte(reqHeadersJSON), &entry.RequestHeaders)
		}
		if respHeadersJSON.Valid && respHeadersJSON.String != "" {
			json.Unmarshal([]byte(respHeadersJSON.String), &entry.ResponseHeaders)
		}

		entries = append(entries, &entry)
	}
	return entries, rows.Err()
}

// ========== SAVED FILTERS ==========

const savedFiltersSchema = `CREATE TABLE IF NOT EXISTS saved_filters (
	name TEXT PRIMARY KEY,
	filter_json TEXT NOT NULL,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);`

// SavedFilter is a named, persisted history filter that the user can recall.
type SavedFilter struct {
	Name      string        `json:"name"`
	Filters   HistoryFilter `json:"filters"`
	CreatedAt time.Time     `json:"created_at"`
}

// ensureSavedFiltersTable creates the saved_filters table if it does not exist.
func (h *HistoryDB) ensureSavedFiltersTable() {
	h.db.Exec(savedFiltersSchema) //nolint:errcheck // idempotent DDL
}

// SaveFilter persists a named filter. If a filter with the same name already
// exists it is replaced.
func (h *HistoryDB) SaveFilter(filter SavedFilter) error {
	h.ensureSavedFiltersTable()
	data, err := json.Marshal(filter.Filters)
	if err != nil {
		return fmt.Errorf("marshal filter: %w", err)
	}
	_, err = h.db.Exec(
		`INSERT OR REPLACE INTO saved_filters (name, filter_json, created_at) VALUES (?, ?, ?)`,
		filter.Name, string(data), time.Now().Format(time.RFC3339),
	)
	return err
}

// LoadFilters returns all saved filters ordered by creation time.
func (h *HistoryDB) LoadFilters() ([]SavedFilter, error) {
	h.ensureSavedFiltersTable()
	rows, err := h.db.Query(`SELECT name, filter_json, created_at FROM saved_filters ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var filters []SavedFilter
	for rows.Next() {
		var sf SavedFilter
		var filterJSON string
		var createdStr string
		if err := rows.Scan(&sf.Name, &filterJSON, &createdStr); err != nil {
			return nil, fmt.Errorf("scan saved filter: %w", err)
		}
		if err := json.Unmarshal([]byte(filterJSON), &sf.Filters); err != nil {
			return nil, fmt.Errorf("unmarshal filter %q: %w", sf.Name, err)
		}
		if t, err := time.Parse(time.RFC3339, createdStr); err == nil {
			sf.CreatedAt = t
		}
		filters = append(filters, sf)
	}
	return filters, rows.Err()
}

// DeleteFilter removes a saved filter by name.
func (h *HistoryDB) DeleteFilter(name string) error {
	h.ensureSavedFiltersTable()
	result, err := h.db.Exec(`DELETE FROM saved_filters WHERE name = ?`, name)
	if err != nil {
		return err
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return fmt.Errorf("filter %q not found", name)
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// AnnotateFindings stores scanner findings as JSON annotations on a history entry.
func (h *HistoryDB) AnnotateFindings(id string, findings interface{}) error {
	data, err := json.Marshal(findings)
	if err != nil {
		return fmt.Errorf("marshal findings: %w", err)
	}
	_, err = h.db.Exec(`UPDATE requests SET annotations = ? WHERE id = ?`, string(data), id)
	return err
}

// AppendAnnotation appends a text annotation to an existing entry's annotations field.
func (h *HistoryDB) AppendAnnotation(id string, annotation string) error {
	var existing sql.NullString
	err := h.db.QueryRow(`SELECT annotations FROM requests WHERE id = ?`, id).Scan(&existing)
	if err != nil {
		return err
	}
	updated := annotation
	if existing.Valid && existing.String != "" {
		updated = existing.String + "\n" + annotation
	}
	_, err = h.db.Exec(`UPDATE requests SET annotations = ? WHERE id = ?`, updated, id)
	return err
}

// SearchBody searches response bodies for a pattern using FTS5 full-text search.
// Falls back to LIKE matching if the FTS5 query fails (e.g. special characters).
func (h *HistoryDB) SearchBody(query string, limit int) ([]*RequestEntry, error) {
	if limit <= 0 {
		limit = 100
	}

	// Try FTS5 first for fast full-text search on resp_body.
	rows, err := h.db.Query(`
		SELECT r.id, r.method, r.url, r.host, r.path, r.protocol, r.req_headers, r.req_body,
		       r.resp_status, r.resp_headers, r.resp_body, r.duration_ms, r.timestamp,
		       r.is_intercepted, r.was_modified, r.highlight, r.comment
		FROM requests r
		JOIN history_fts f ON f.rowid = r.rowid
		WHERE history_fts MATCH ?
		ORDER BY r.timestamp DESC
		LIMIT ?`, "{resp_body}: "+query, limit)
	if err == nil {
		defer rows.Close()
		entries, scanErr := scanEntries(rows)
		if scanErr == nil {
			return entries, nil
		}
	}

	// Fallback: LIKE matching for queries that aren't valid FTS5 expressions.
	pattern := "%" + query + "%"
	rows2, err := h.db.Query(`
		SELECT id, method, url, host, path, protocol, req_headers, req_body,
		       resp_status, resp_headers, resp_body, duration_ms, timestamp,
		       is_intercepted, was_modified, highlight, comment
		FROM requests
		WHERE CAST(resp_body AS TEXT) LIKE ?
		ORDER BY timestamp DESC
		LIMIT ?`, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()

	return scanEntries(rows2)
}

// FindingRow represents a scanner finding persisted in the history database.
type FindingRow struct {
	ID          int64  `json:"id"`
	CheckName   string `json:"check_name"`
	Severity    string `json:"severity"`
	URL         string `json:"url"`
	Parameter   string `json:"parameter,omitempty"`
	Payload     string `json:"payload,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Description string `json:"description"`
	Source      string `json:"source"`
	Timestamp   string `json:"timestamp"`
	// FindingJSON is the full marshaled scanner.Finding (rich fields: CVSS,
	// confidence, raw request/response, remediation, PoC, CVEs, …). Empty for
	// rows written before the finding_json column existed.
	FindingJSON string `json:"finding_json,omitempty"`
}

// SaveFinding persists a scanner finding to the findings table (column form only).
func (h *HistoryDB) SaveFinding(checkName, severity, url, parameter, payload, evidence, description, source string) error {
	return h.SaveFindingFull(checkName, severity, url, parameter, payload, evidence, description, source, "")
}

// SaveFindingFull persists a finding along with the full marshaled JSON so that
// rich fields survive a reload (the individual columns only cover the summary).
func (h *HistoryDB) SaveFindingFull(checkName, severity, url, parameter, payload, evidence, description, source, findingJSON string) error {
	_, err := h.db.Exec(`
		INSERT INTO findings (check_name, severity, url, parameter, payload, evidence, description, source, timestamp, finding_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		checkName, severity, url, parameter, payload, evidence, description, source,
		time.Now().Format(time.RFC3339Nano), findingJSON,
	)
	return err
}

// GetFindings retrieves all scanner findings ordered by timestamp descending.
func (h *HistoryDB) GetFindings(limit int) ([]FindingRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := h.db.Query(`
		SELECT id, check_name, severity, url, parameter, payload, evidence, description, source, timestamp, COALESCE(finding_json, '')
		FROM findings
		ORDER BY timestamp DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var findings []FindingRow
	for rows.Next() {
		var f FindingRow
		if err := rows.Scan(&f.ID, &f.CheckName, &f.Severity, &f.URL, &f.Parameter, &f.Payload, &f.Evidence, &f.Description, &f.Source, &f.Timestamp, &f.FindingJSON); err != nil {
			return nil, fmt.Errorf("scan finding row: %w", err)
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}
