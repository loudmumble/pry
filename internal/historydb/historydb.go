// Package historydb provides SQLite-backed persistence for proxied HTTP requests.
package historydb

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Request represents a persisted HTTP request/response pair.
type Request struct {
	ID           int64
	Timestamp    time.Time
	Method       string
	Host         string
	Path         string
	Query        string
	StatusCode   int
	RequestBody  []byte
	ResponseBody []byte
	ContentType  string
	RequestSize  int
	ResponseSize int
	DurationMS   int64
	Flags        string
}

// DB wraps a SQLite connection for HTTP history persistence.
type DB struct {
	db *sql.DB
}

// Open opens (or creates) the history database at the given path.
// Pass an empty path to use the default (~/.pry/history.db).
func Open(path string) (*DB, error) {
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".pry", "history.db")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return nil, fmt.Errorf("create history dir: %w", err)
	}
	db, err := sql.Open("sqlite", path+"?_journal=WAL&_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open history db: %w", err)
	}
	h := &DB{db: db}
	if err := h.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return h, nil
}

// Close closes the database connection.
func (h *DB) Close() error { return h.db.Close() }

func (h *DB) migrate() error {
	_, err := h.db.Exec(`
CREATE TABLE IF NOT EXISTS requests (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	timestamp     INTEGER NOT NULL,
	method        TEXT NOT NULL,
	host          TEXT NOT NULL,
	path          TEXT NOT NULL,
	query         TEXT,
	status_code   INTEGER,
	request_body  BLOB,
	response_body BLOB,
	content_type  TEXT,
	request_size  INTEGER,
	response_size INTEGER,
	duration_ms   INTEGER,
	flags         TEXT
);
CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_host ON requests(host);
CREATE VIRTUAL TABLE IF NOT EXISTS requests_fts USING fts5(
	host, path, content_type, flags,
	content='requests',
	content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS requests_ai AFTER INSERT ON requests BEGIN
	INSERT INTO requests_fts(rowid, host, path, content_type, flags)
	VALUES (new.id, new.host, new.path, new.content_type, new.flags);
END;
CREATE TRIGGER IF NOT EXISTS requests_ad AFTER DELETE ON requests BEGIN
	INSERT INTO requests_fts(requests_fts, rowid, host, path, content_type, flags)
	VALUES ('delete', old.id, old.host, old.path, old.content_type, old.flags);
END;
CREATE TRIGGER IF NOT EXISTS requests_au AFTER UPDATE ON requests BEGIN
	INSERT INTO requests_fts(requests_fts, rowid, host, path, content_type, flags)
	VALUES ('delete', old.id, old.host, old.path, old.content_type, old.flags);
	INSERT INTO requests_fts(rowid, host, path, content_type, flags)
	VALUES (new.id, new.host, new.path, new.content_type, new.flags);
END;
`)
	return err
}

// Add persists a request to the database and returns its assigned ID.
func (h *DB) Add(r *Request) (int64, error) {
	res, err := h.db.Exec(`
INSERT INTO requests (timestamp, method, host, path, query, status_code,
	request_body, response_body, content_type, request_size, response_size,
	duration_ms, flags)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Timestamp.UnixMilli(), r.Method, r.Host, r.Path, r.Query,
		r.StatusCode, r.RequestBody, r.ResponseBody, r.ContentType,
		r.RequestSize, r.ResponseSize, r.DurationMS, r.Flags,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetByID retrieves a single request by its ID.
func (h *DB) GetByID(id int64) (*Request, error) {
	row := h.db.QueryRow(`
SELECT id, timestamp, method, host, path, query, status_code,
	request_body, response_body, content_type, request_size, response_size,
	duration_ms, flags
FROM requests WHERE id = ?`, id)
	return scanRequest(row)
}

// Search returns requests matching a text query (FTS5) or host/path filter.
// query can be an FTS5 expression; limit 0 defaults to 100.
func (h *DB) Search(query string, limit int) ([]*Request, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if query == "" {
		rows, err = h.db.Query(`
SELECT id, timestamp, method, host, path, query, status_code,
	request_body, response_body, content_type, request_size, response_size,
	duration_ms, flags
FROM requests ORDER BY timestamp DESC LIMIT ?`, limit)
	} else {
		rows, err = h.db.Query(`
SELECT r.id, r.timestamp, r.method, r.host, r.path, r.query, r.status_code,
	r.request_body, r.response_body, r.content_type, r.request_size, r.response_size,
	r.duration_ms, r.flags
FROM requests r
JOIN requests_fts f ON f.rowid = r.id
WHERE requests_fts MATCH ?
ORDER BY r.timestamp DESC LIMIT ?`, query, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []*Request
	for rows.Next() {
		r, err := scanRequestRows(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	return results, rows.Err()
}

// Count returns the total number of stored requests.
func (h *DB) Count() (int64, error) {
	var n int64
	err := h.db.QueryRow("SELECT COUNT(*) FROM requests").Scan(&n)
	return n, err
}

// Clear deletes all history records.
func (h *DB) Clear() error {
	_, err := h.db.Exec("DELETE FROM requests")
	return err
}

// Export returns all stored requests.
func (h *DB) Export() ([]*Request, error) {
	return h.Search("", 100000)
}

func scanRequest(row *sql.Row) (*Request, error) {
	var r Request
	var ts int64
	if err := row.Scan(&r.ID, &ts, &r.Method, &r.Host, &r.Path, &r.Query,
		&r.StatusCode, &r.RequestBody, &r.ResponseBody, &r.ContentType,
		&r.RequestSize, &r.ResponseSize, &r.DurationMS, &r.Flags); err != nil {
		return nil, err
	}
	r.Timestamp = time.UnixMilli(ts)
	return &r, nil
}

func scanRequestRows(rows *sql.Rows) (*Request, error) {
	var r Request
	var ts int64
	if err := rows.Scan(&r.ID, &ts, &r.Method, &r.Host, &r.Path, &r.Query,
		&r.StatusCode, &r.RequestBody, &r.ResponseBody, &r.ContentType,
		&r.RequestSize, &r.ResponseSize, &r.DurationMS, &r.Flags); err != nil {
		return nil, err
	}
	r.Timestamp = time.UnixMilli(ts)
	return &r, nil
}
