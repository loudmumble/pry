// Package tracker implements issue management with SQLite persistence for
// tracking vulnerability findings through a status workflow.
package tracker

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/scanner"

	_ "modernc.org/sqlite"
)

// IssueStatus represents the lifecycle state of a tracked issue.
type IssueStatus string

const (
	StatusNew           IssueStatus = "new"
	StatusConfirmed     IssueStatus = "confirmed"
	StatusFalsePositive IssueStatus = "false_positive"
	StatusFixed         IssueStatus = "fixed"
	StatusAccepted      IssueStatus = "accepted" // risk accepted
	StatusRetest        IssueStatus = "retest"
)

// Issue represents a tracked vulnerability finding with workflow metadata.
type Issue struct {
	ID          string      `json:"id"`
	CheckName   string      `json:"check_name"`
	Severity    string      `json:"severity"`
	Confidence  string      `json:"confidence"`
	URL         string      `json:"url"`
	Parameter   string      `json:"parameter,omitempty"`
	Payload     string      `json:"payload,omitempty"`
	Evidence    string      `json:"evidence,omitempty"`
	Description string      `json:"description"`
	Status      IssueStatus `json:"status"`
	Notes       string      `json:"notes,omitempty"`
	Tags        []string    `json:"tags,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
	RequestID   string      `json:"request_id,omitempty"`
}

// IssueFilter defines criteria for listing issues.
type IssueFilter struct {
	Status     IssueStatus `json:"status,omitempty"`
	Severity   string      `json:"severity,omitempty"`
	Confidence string      `json:"confidence,omitempty"`
	CheckName  string      `json:"check_name,omitempty"`
	URLPattern string      `json:"url_pattern,omitempty"`
	Tag        string      `json:"tag,omitempty"`
}

// Tracker manages issues persisted in a SQLite database.
type Tracker struct {
	db *sql.DB
}

const trackerSchema = `
CREATE TABLE IF NOT EXISTS issues (
	id          TEXT PRIMARY KEY,
	check_name  TEXT NOT NULL,
	severity    TEXT NOT NULL,
	confidence  TEXT NOT NULL DEFAULT 'firm',
	url         TEXT NOT NULL,
	parameter   TEXT DEFAULT '',
	payload     TEXT DEFAULT '',
	evidence    TEXT DEFAULT '',
	description TEXT DEFAULT '',
	status      TEXT NOT NULL DEFAULT 'new',
	notes       TEXT DEFAULT '',
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL,
	request_id  TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS issue_tags (
	issue_id TEXT NOT NULL,
	tag      TEXT NOT NULL,
	PRIMARY KEY (issue_id, tag),
	FOREIGN KEY (issue_id) REFERENCES issues(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_issues_status ON issues(status);
CREATE INDEX IF NOT EXISTS idx_issues_severity ON issues(severity);
CREATE INDEX IF NOT EXISTS idx_issues_check_name ON issues(check_name);
CREATE INDEX IF NOT EXISTS idx_issue_tags_tag ON issue_tags(tag);
`

// OpenTracker opens or creates a tracker database at the given path.
func OpenTracker(dbPath string) (*Tracker, error) {
	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create tracker dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=ON")
	if err != nil {
		return nil, fmt.Errorf("open tracker db: %w", err)
	}

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA cache_size=2000",
		"PRAGMA foreign_keys=ON",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("set pragma: %w", err)
		}
	}

	if _, err := db.Exec(trackerSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	return &Tracker{db: db}, nil
}

// Close closes the tracker database connection.
func (t *Tracker) Close() error {
	if t.db != nil {
		return t.db.Close()
	}
	return nil
}

// generateID creates a deterministic issue ID from key fields for deduplication.
func generateID(checkName, url, parameter string) string {
	h := sha256.New()
	h.Write([]byte(checkName))
	h.Write([]byte(url))
	h.Write([]byte(parameter))
	return "ISS-" + hex.EncodeToString(h.Sum(nil))[:12]
}

// ImportFromScanner bulk-imports scanner findings, deduplicating by URL+check+param.
// Returns the number of new issues imported.
func (t *Tracker) ImportFromScanner(findings []scanner.Finding) (int, error) {
	tx, err := t.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	now := time.Now().UTC().Format(time.RFC3339Nano)
	imported := 0

	stmt, err := tx.Prepare(`
		INSERT OR IGNORE INTO issues
			(id, check_name, severity, confidence, url, parameter, payload, evidence, description, status, notes, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, f := range findings {
		id := generateID(f.CheckName, f.URL, f.Parameter)
		confidence := "firm"
		result, err := stmt.Exec(
			id,
			f.CheckName,
			string(f.Severity),
			confidence,
			f.URL,
			f.Parameter,
			f.Payload,
			f.Evidence,
			f.Description,
			string(StatusNew),
			now,
			now,
		)
		if err != nil {
			return imported, fmt.Errorf("insert finding %s: %w", f.CheckName, err)
		}
		affected, raErr := result.RowsAffected()
		if raErr == nil && affected > 0 {
			imported++
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit transaction: %w", err)
	}
	return imported, nil
}

// CreateIssue inserts a new issue into the tracker.
func (t *Tracker) CreateIssue(issue Issue) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if issue.ID == "" {
		issue.ID = generateID(issue.CheckName, issue.URL, issue.Parameter)
	}
	if issue.Status == "" {
		issue.Status = StatusNew
	}

	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	_, err = tx.Exec(`
		INSERT INTO issues
			(id, check_name, severity, confidence, url, parameter, payload, evidence, description, status, notes, created_at, updated_at, request_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		issue.ID,
		issue.CheckName,
		issue.Severity,
		issue.Confidence,
		issue.URL,
		issue.Parameter,
		issue.Payload,
		issue.Evidence,
		issue.Description,
		string(issue.Status),
		issue.Notes,
		now,
		now,
		issue.RequestID,
	)
	if err != nil {
		return fmt.Errorf("insert issue: %w", err)
	}

	if len(issue.Tags) > 0 {
		tagStmt, err := tx.Prepare("INSERT OR IGNORE INTO issue_tags (issue_id, tag) VALUES (?, ?)")
		if err != nil {
			return fmt.Errorf("prepare tag statement: %w", err)
		}
		defer tagStmt.Close()
		for _, tag := range issue.Tags {
			if _, err := tagStmt.Exec(issue.ID, tag); err != nil {
				return fmt.Errorf("insert tag %q: %w", tag, err)
			}
		}
	}

	return tx.Commit()
}

// GetIssue retrieves a single issue by ID.
func (t *Tracker) GetIssue(id string) (*Issue, error) {
	var issue Issue
	var createdStr, updatedStr string

	err := t.db.QueryRow(`
		SELECT id, check_name, severity, confidence, url, parameter, payload, evidence,
		       description, status, notes, created_at, updated_at, request_id
		FROM issues WHERE id = ?`, id).Scan(
		&issue.ID,
		&issue.CheckName,
		&issue.Severity,
		&issue.Confidence,
		&issue.URL,
		&issue.Parameter,
		&issue.Payload,
		&issue.Evidence,
		&issue.Description,
		&issue.Status,
		&issue.Notes,
		&createdStr,
		&updatedStr,
		&issue.RequestID,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("issue %q not found", id)
	}
	if err != nil {
		return nil, fmt.Errorf("get issue: %w", err)
	}

	if t, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
		issue.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, updatedStr); err == nil {
		issue.UpdatedAt = t
	}

	tags, err := t.getTags(id)
	if err != nil {
		return nil, err
	}
	issue.Tags = tags

	return &issue, nil
}

// UpdateStatus changes the status of an issue and optionally appends a note.
func (t *Tracker) UpdateStatus(id string, status IssueStatus, notes string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)

	var query string
	var args []interface{}

	if notes != "" {
		query = `UPDATE issues SET status = ?, notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END, updated_at = ? WHERE id = ?`
		args = []interface{}{string(status), notes, notes, now, id}
	} else {
		query = `UPDATE issues SET status = ?, updated_at = ? WHERE id = ?`
		args = []interface{}{string(status), now, id}
	}

	result, err := t.db.Exec(query, args...)
	if err != nil {
		return fmt.Errorf("update status: %w", err)
	}
	affected, raErr := result.RowsAffected()
	if raErr != nil {
		return fmt.Errorf("rows affected: %w", raErr)
	}
	if affected == 0 {
		return fmt.Errorf("issue %q not found", id)
	}
	return nil
}

// AddNote appends a timestamped note to an issue.
func (t *Tracker) AddNote(id string, note string) error {
	now := time.Now().UTC()
	timestamped := fmt.Sprintf("[%s] %s", now.Format("2006-01-02 15:04"), note)

	result, err := t.db.Exec(`
		UPDATE issues SET
			notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END,
			updated_at = ?
		WHERE id = ?`,
		timestamped, timestamped, now.Format(time.RFC3339Nano), id)
	if err != nil {
		return fmt.Errorf("add note: %w", err)
	}
	affected, raErr := result.RowsAffected()
	if raErr != nil {
		return fmt.Errorf("rows affected: %w", raErr)
	}
	if affected == 0 {
		return fmt.Errorf("issue %q not found", id)
	}
	return nil
}

// AddTags adds tags to an issue.
func (t *Tracker) AddTags(id string, tags []string) error {
	// Verify issue exists
	var exists int
	if err := t.db.QueryRow("SELECT 1 FROM issues WHERE id = ?", id).Scan(&exists); err != nil {
		return fmt.Errorf("issue %q not found", id)
	}

	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	stmt, err := tx.Prepare("INSERT OR IGNORE INTO issue_tags (issue_id, tag) VALUES (?, ?)")
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, tag := range tags {
		if _, err := stmt.Exec(id, strings.TrimSpace(tag)); err != nil {
			return fmt.Errorf("add tag %q: %w", tag, err)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec("UPDATE issues SET updated_at = ? WHERE id = ?", now, id); err != nil {
		return fmt.Errorf("touch issue: %w", err)
	}

	return tx.Commit()
}

// RemoveTags removes tags from an issue.
func (t *Tracker) RemoveTags(id string, tags []string) error {
	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	stmt, err := tx.Prepare("DELETE FROM issue_tags WHERE issue_id = ? AND tag = ?")
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, tag := range tags {
		if _, err := stmt.Exec(id, strings.TrimSpace(tag)); err != nil {
			return fmt.Errorf("remove tag %q: %w", tag, err)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec("UPDATE issues SET updated_at = ? WHERE id = ?", now, id); err != nil {
		return fmt.Errorf("touch issue: %w", err)
	}

	return tx.Commit()
}

// ListIssues retrieves issues matching filter criteria with pagination.
func (t *Tracker) ListIssues(filter IssueFilter, limit, offset int) ([]Issue, error) {
	if limit <= 0 {
		limit = 100
	}

	var conditions []string
	var args []interface{}

	if filter.Status != "" {
		conditions = append(conditions, "i.status = ?")
		args = append(args, string(filter.Status))
	}
	if filter.Severity != "" {
		conditions = append(conditions, "i.severity = ?")
		args = append(args, filter.Severity)
	}
	if filter.Confidence != "" {
		conditions = append(conditions, "i.confidence = ?")
		args = append(args, filter.Confidence)
	}
	if filter.CheckName != "" {
		conditions = append(conditions, "i.check_name = ?")
		args = append(args, filter.CheckName)
	}
	if filter.URLPattern != "" {
		conditions = append(conditions, "i.url LIKE ?")
		args = append(args, "%"+filter.URLPattern+"%")
	}
	if filter.Tag != "" {
		conditions = append(conditions, "EXISTS (SELECT 1 FROM issue_tags t WHERE t.issue_id = i.id AND t.tag = ?)")
		args = append(args, filter.Tag)
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}

	query := fmt.Sprintf(`
		SELECT i.id, i.check_name, i.severity, i.confidence, i.url, i.parameter,
		       i.payload, i.evidence, i.description, i.status, i.notes,
		       i.created_at, i.updated_at, i.request_id
		FROM issues i
		%s
		ORDER BY
			CASE i.severity
				WHEN 'critical' THEN 0
				WHEN 'high' THEN 1
				WHEN 'medium' THEN 2
				WHEN 'low' THEN 3
				WHEN 'info' THEN 4
				ELSE 5
			END,
			i.created_at DESC
		LIMIT ? OFFSET ?`, where)

	args = append(args, limit, offset)

	rows, err := t.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list issues: %w", err)
	}
	defer rows.Close()

	return t.scanIssueRows(rows)
}

// CountByStatus returns issue counts grouped by status.
func (t *Tracker) CountByStatus() (map[IssueStatus]int, error) {
	rows, err := t.db.Query("SELECT status, COUNT(*) FROM issues GROUP BY status")
	if err != nil {
		return nil, fmt.Errorf("count by status: %w", err)
	}
	defer rows.Close()

	counts := make(map[IssueStatus]int)
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, fmt.Errorf("scan count: %w", err)
		}
		counts[IssueStatus(status)] = count
	}
	return counts, rows.Err()
}

// CountBySeverity returns issue counts grouped by severity.
func (t *Tracker) CountBySeverity() (map[string]int, error) {
	rows, err := t.db.Query("SELECT severity, COUNT(*) FROM issues GROUP BY severity")
	if err != nil {
		return nil, fmt.Errorf("count by severity: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, fmt.Errorf("scan count: %w", err)
		}
		counts[severity] = count
	}
	return counts, rows.Err()
}

// MarkFalsePositive sets an issue's status to false_positive and records the reason.
func (t *Tracker) MarkFalsePositive(id string, reason string) error {
	note := fmt.Sprintf("Marked as false positive: %s", reason)
	return t.UpdateStatus(id, StatusFalsePositive, note)
}

// BulkUpdateStatus updates the status of multiple issues at once.
func (t *Tracker) BulkUpdateStatus(ids []string, status IssueStatus) error {
	if len(ids) == 0 {
		return nil
	}

	tx, err := t.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	now := time.Now().UTC().Format(time.RFC3339Nano)
	stmt, err := tx.Prepare("UPDATE issues SET status = ?, updated_at = ? WHERE id = ?")
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, id := range ids {
		if _, err := stmt.Exec(string(status), now, id); err != nil {
			return fmt.Errorf("update issue %q: %w", id, err)
		}
	}

	return tx.Commit()
}

// DeleteIssue removes an issue and its tags from the tracker.
func (t *Tracker) DeleteIssue(id string) error {
	result, err := t.db.Exec("DELETE FROM issues WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete issue: %w", err)
	}
	affected, raErr := result.RowsAffected()
	if raErr != nil {
		return fmt.Errorf("rows affected: %w", raErr)
	}
	if affected == 0 {
		return fmt.Errorf("issue %q not found", id)
	}
	return nil
}

// Search performs full-text search across URL, description, and notes fields.
func (t *Tracker) Search(query string) ([]Issue, error) {
	pattern := "%" + query + "%"
	rows, err := t.db.Query(`
		SELECT i.id, i.check_name, i.severity, i.confidence, i.url, i.parameter,
		       i.payload, i.evidence, i.description, i.status, i.notes,
		       i.created_at, i.updated_at, i.request_id
		FROM issues i
		WHERE i.url LIKE ? OR i.description LIKE ? OR i.notes LIKE ? OR i.check_name LIKE ?
		ORDER BY i.created_at DESC
		LIMIT 200`, pattern, pattern, pattern, pattern)
	if err != nil {
		return nil, fmt.Errorf("search issues: %w", err)
	}
	defer rows.Close()

	return t.scanIssueRows(rows)
}

// Clear removes all issues and tags from the tracker database.
func (t *Tracker) Clear() error {
	if _, err := t.db.Exec("DELETE FROM issue_tags"); err != nil {
		return fmt.Errorf("clear tags: %w", err)
	}
	if _, err := t.db.Exec("DELETE FROM issues"); err != nil {
		return fmt.Errorf("clear issues: %w", err)
	}
	return nil
}

// --- internal helpers ---

func (t *Tracker) getTags(issueID string) ([]string, error) {
	rows, err := t.db.Query("SELECT tag FROM issue_tags WHERE issue_id = ? ORDER BY tag", issueID)
	if err != nil {
		return nil, fmt.Errorf("get tags: %w", err)
	}
	defer rows.Close()

	var tags []string
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, fmt.Errorf("scan tag: %w", err)
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

func (t *Tracker) scanIssueRows(rows *sql.Rows) ([]Issue, error) {
	var issues []Issue
	for rows.Next() {
		var issue Issue
		var createdStr, updatedStr string

		err := rows.Scan(
			&issue.ID,
			&issue.CheckName,
			&issue.Severity,
			&issue.Confidence,
			&issue.URL,
			&issue.Parameter,
			&issue.Payload,
			&issue.Evidence,
			&issue.Description,
			&issue.Status,
			&issue.Notes,
			&createdStr,
			&updatedStr,
			&issue.RequestID,
		)
		if err != nil {
			return nil, fmt.Errorf("scan issue: %w", err)
		}

		if ct, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
			issue.CreatedAt = ct
		}
		if ut, err := time.Parse(time.RFC3339Nano, updatedStr); err == nil {
			issue.UpdatedAt = ut
		}

		issues = append(issues, issue)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Batch-load tags for all issues in one query instead of N+1 getTags calls.
	if len(issues) > 0 {
		ids := make([]string, len(issues))
		for i := range issues {
			ids[i] = issues[i].ID
		}
		tagMap, err := t.getTagsBatch(ids)
		if err != nil {
			return nil, err
		}
		for i := range issues {
			issues[i].Tags = tagMap[issues[i].ID]
		}
	}

	return issues, nil
}

// getTagsBatch fetches tags for multiple issue IDs in a single query and
// returns a map of issue_id -> []string.
func (t *Tracker) getTagsBatch(ids []string) (map[string][]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}

	placeholders := make([]string, len(ids))
	args := make([]interface{}, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}

	query := fmt.Sprintf(
		"SELECT issue_id, tag FROM issue_tags WHERE issue_id IN (%s) ORDER BY tag",
		strings.Join(placeholders, ","),
	)

	rows, err := t.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("batch get tags: %w", err)
	}
	defer rows.Close()

	tagMap := make(map[string][]string)
	for rows.Next() {
		var issueID, tag string
		if err := rows.Scan(&issueID, &tag); err != nil {
			return nil, fmt.Errorf("scan batch tag: %w", err)
		}
		tagMap[issueID] = append(tagMap[issueID], tag)
	}
	return tagMap, rows.Err()
}
