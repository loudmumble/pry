// Package project implements .pry project file save/load using SQLite.
// A project file persists all proxy state (history, findings, scope, match/replace
// rules, and arbitrary metadata) into a single portable file.
package project

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/loudmumble/pry/internal/macro"
	"github.com/loudmumble/pry/internal/proxy"
	"github.com/loudmumble/pry/internal/scanner"
	"github.com/loudmumble/pry/internal/tracker"

	_ "modernc.org/sqlite"
)

// currentSchemaVersion tracks the project file schema version for migrations.
// Increment this when adding schema changes; add migration logic in openDB().
const currentSchemaVersion = 2

const projectSchema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS history (
	id             TEXT PRIMARY KEY,
	method         TEXT NOT NULL,
	url            TEXT NOT NULL,
	host           TEXT NOT NULL,
	path           TEXT NOT NULL,
	protocol       TEXT NOT NULL DEFAULT 'http',
	req_headers    TEXT,
	req_body       BLOB,
	resp_status    INTEGER DEFAULT 0,
	resp_headers   TEXT,
	resp_body      BLOB,
	duration_ms    INTEGER DEFAULT 0,
	timestamp      TEXT NOT NULL,
	is_intercepted INTEGER DEFAULT 0,
	was_modified   INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_history_host ON history(host);
CREATE INDEX IF NOT EXISTS idx_history_timestamp ON history(timestamp);
CREATE INDEX IF NOT EXISTS idx_history_host_ts ON history(host, timestamp);
CREATE INDEX IF NOT EXISTS idx_history_method ON history(method);
CREATE INDEX IF NOT EXISTS idx_history_status ON history(resp_status);

CREATE TABLE IF NOT EXISTS discovered_assets (
	host       TEXT PRIMARY KEY,
	data_json  TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	check_name  TEXT NOT NULL,
	severity    TEXT NOT NULL,
	url         TEXT NOT NULL,
	parameter   TEXT DEFAULT '',
	payload     TEXT DEFAULT '',
	evidence    TEXT DEFAULT '',
	description TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);

CREATE TABLE IF NOT EXISTS scope_patterns (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	pattern TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS match_replace_rules (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	target      TEXT NOT NULL,
	match_str   TEXT NOT NULL,
	replace_str TEXT NOT NULL,
	is_regex    INTEGER DEFAULT 0,
	enabled     INTEGER DEFAULT 1,
	comment     TEXT DEFAULT '',
	header_name TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS tracker_issues (
	id            TEXT PRIMARY KEY,
	check_name    TEXT NOT NULL,
	severity      TEXT NOT NULL,
	confidence    TEXT DEFAULT '',
	url           TEXT NOT NULL,
	parameter     TEXT DEFAULT '',
	payload       TEXT DEFAULT '',
	evidence      TEXT DEFAULT '',
	description   TEXT DEFAULT '',
	cvss          REAL DEFAULT 0,
	remediation   TEXT DEFAULT '',
	poc           TEXT DEFAULT '',
	exploit_steps TEXT DEFAULT '',
	cves          TEXT DEFAULT '',
	refs          TEXT DEFAULT '',
	status        TEXT NOT NULL DEFAULT 'new',
	notes         TEXT DEFAULT '',
	tags          TEXT DEFAULT '[]',
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL,
	request_id    TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_tracker_issues_status ON tracker_issues(status);

CREATE TABLE IF NOT EXISTS macros (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL,
	description TEXT DEFAULT '',
	data_json   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intruder_attacks (
	id          TEXT PRIMARY KEY,
	config_json TEXT NOT NULL,
	created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intruder_results (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	attack_id   TEXT NOT NULL,
	result_json TEXT NOT NULL,
	FOREIGN KEY(attack_id) REFERENCES intruder_attacks(id) ON DELETE CASCADE
);

-- Request/response of each intruder result, apart from its row so listing
-- results stays cheap; trimmed oldest-first to the configured disk budget.
CREATE TABLE IF NOT EXISTS intruder_result_detail (
	attack_id TEXT NOT NULL,
	result_id INTEGER NOT NULL,
	request   TEXT NOT NULL,
	response  TEXT NOT NULL,
	PRIMARY KEY(attack_id, result_id)
);

CREATE TABLE IF NOT EXISTS repeater_tabs (
	id           TEXT PRIMARY KEY,
	name         TEXT NOT NULL,
	request_raw  TEXT NOT NULL,
	response_raw TEXT DEFAULT '',
	url          TEXT NOT NULL,
	method       TEXT NOT NULL,
	order_idx    INTEGER DEFAULT 0
);
`

// ProjectFile represents an open .pry project backed by SQLite.
type ProjectFile struct {
	db       *sql.DB
	Path     string
	Name     string
	Created  time.Time
	Modified time.Time

	// detailBytes caches the size of intruder_result_detail; -1 = unknown.
	detailBytes int64
}

// ProjectInfo contains summary information about a project file.
type ProjectInfo struct {
	Name         string    `json:"name"`
	Path         string    `json:"path"`
	Created      time.Time `json:"created"`
	Modified     time.Time `json:"modified"`
	HistoryCount int       `json:"history_count"`
	FindingCount int       `json:"finding_count"`
	ScopeCount   int       `json:"scope_count"`
	RuleCount    int       `json:"rule_count"`
}

// CreateProject creates a new .pry project file at the given path.
// The file must not already exist. Name is stored as project metadata.
func CreateProject(path string, name string) (*ProjectFile, error) {
	if !hasPrySuffix(path) {
		path += ".pry"
	}

	// Ensure parent directory exists
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create project directory: %w", err)
		}
	}

	// Fail if file already exists
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("project file already exists: %s", path)
	}

	db, err := openDB(path)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	pf := &ProjectFile{
		db:          db,
		Path:        path,
		Name:        name,
		Created:     now,
		Modified:    now,
		detailBytes: -1,
	}

	// Store project metadata
	if err := pf.SaveMetadata("name", name); err != nil {
		db.Close()
		os.Remove(path)
		return nil, fmt.Errorf("save project name: %w", err)
	}
	if err := pf.SaveMetadata("created", now.Format(time.RFC3339Nano)); err != nil {
		db.Close()
		os.Remove(path)
		return nil, fmt.Errorf("save created time: %w", err)
	}
	if err := pf.SaveMetadata("modified", now.Format(time.RFC3339Nano)); err != nil {
		db.Close()
		os.Remove(path)
		return nil, fmt.Errorf("save modified time: %w", err)
	}

	return pf, nil
}

// OpenProject opens an existing .pry project file.
func OpenProject(path string) (*ProjectFile, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, fmt.Errorf("project file not found: %s", path)
	}

	db, err := openDB(path)
	if err != nil {
		return nil, err
	}

	pf := &ProjectFile{
		db:          db,
		Path:        path,
		detailBytes: -1,
	}

	// Load metadata
	if name, err := pf.LoadMetadata("name"); err == nil {
		pf.Name = name
	}
	if created, err := pf.LoadMetadata("created"); err == nil {
		if t, err := time.Parse(time.RFC3339Nano, created); err == nil {
			pf.Created = t
		}
	}
	if modified, err := pf.LoadMetadata("modified"); err == nil {
		if t, err := time.Parse(time.RFC3339Nano, modified); err == nil {
			pf.Modified = t
		}
	}

	return pf, nil
}

// Close closes the project database and updates the modified timestamp.
func (pf *ProjectFile) Close() error {
	if pf.db == nil {
		return nil
	}
	now := time.Now().UTC()
	pf.Modified = now
	// Best-effort update modified time before closing
	pf.SaveMetadata("modified", now.Format(time.RFC3339Nano)) //nolint:errcheck
	return pf.db.Close()
}

// SaveHistory bulk-saves proxy history entries into the project file.
func (pf *ProjectFile) SaveHistory(entries []*proxy.RequestEntry) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	stmt, err := tx.Prepare(`
		INSERT INTO history
			(id, method, url, host, path, protocol, req_headers, req_body,
			 resp_status, resp_headers, resp_body, duration_ms, timestamp,
			 is_intercepted, was_modified)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			method=excluded.method,
			url=excluded.url,
			host=excluded.host,
			path=excluded.path,
			protocol=excluded.protocol,
			req_headers=excluded.req_headers,
			req_body=excluded.req_body,
			resp_status=excluded.resp_status,
			resp_headers=excluded.resp_headers,
			resp_body=excluded.resp_body,
			duration_ms=excluded.duration_ms,
			timestamp=excluded.timestamp,
			is_intercepted=excluded.is_intercepted,
			was_modified=excluded.was_modified`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, e := range entries {
		reqHeaders, _ := json.Marshal(e.RequestHeaders)
		respHeaders, _ := json.Marshal(e.ResponseHeaders)

		_, err := stmt.Exec(
			e.ID,
			e.Method,
			e.URL,
			e.Host,
			e.Path,
			e.Protocol,
			string(reqHeaders),
			e.RequestBody,
			e.ResponseStatus,
			string(respHeaders),
			e.ResponseBody,
			e.DurationMs,
			e.Timestamp.Format(time.RFC3339Nano),
			boolToInt(e.IsIntercepted),
			boolToInt(e.WasModified),
		)
		if err != nil {
			return fmt.Errorf("insert entry %s: %w", e.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadHistory restores proxy history entries from the project file with pagination.
// Results are returned in reverse chronological order.
// Note: OFFSET-based pagination is kept for backward compatibility. For large
// result sets, prefer LoadHistoryAfter which uses keyset pagination -- the
// database seeks directly to the cursor row via the indexed timestamp column
// instead of scanning and discarding offset rows.
func (pf *ProjectFile) LoadHistory(limit, offset int) ([]*proxy.RequestEntry, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := pf.db.Query(`
		SELECT id, method, url, host, path, protocol, req_headers, req_body,
		       resp_status, resp_headers, resp_body, duration_ms, timestamp,
		       is_intercepted, was_modified
		FROM history
		ORDER BY timestamp DESC
		LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("query history: %w", err)
	}
	defer rows.Close()

	return scanHistoryRows(rows)
}

// LoadHistoryAfter uses keyset (cursor) pagination to fetch history entries
// older than the given cursor timestamp. This is O(limit) regardless of how
// deep into the result set you are, unlike OFFSET which is O(offset + limit).
// Pass time.Time{} (zero value) to start from the most recent entry.
func (pf *ProjectFile) LoadHistoryAfter(cursor time.Time, limit int) ([]*proxy.RequestEntry, error) {
	if limit <= 0 {
		limit = 100
	}

	var rows *sql.Rows
	var err error

	if cursor.IsZero() {
		rows, err = pf.db.Query(`
			SELECT id, method, url, host, path, protocol, req_headers, req_body,
			       resp_status, resp_headers, resp_body, duration_ms, timestamp,
			       is_intercepted, was_modified
			FROM history
			ORDER BY timestamp DESC
			LIMIT ?`, limit)
	} else {
		rows, err = pf.db.Query(`
			SELECT id, method, url, host, path, protocol, req_headers, req_body,
			       resp_status, resp_headers, resp_body, duration_ms, timestamp,
			       is_intercepted, was_modified
			FROM history
			WHERE timestamp < ?
			ORDER BY timestamp DESC
			LIMIT ?`, cursor.Format(time.RFC3339Nano), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("query history (keyset): %w", err)
	}
	defer rows.Close()

	return scanHistoryRows(rows)
}

// SaveFindings persists scanner findings into the project file.
func (pf *ProjectFile) SaveFindings(findings []scanner.Finding) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	stmt, err := tx.Prepare(`
		INSERT INTO findings (check_name, severity, url, parameter, payload, evidence, description)
		VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, f := range findings {
		_, err := stmt.Exec(
			f.CheckName,
			string(f.Severity),
			f.URL,
			f.Parameter,
			f.Payload,
			f.Evidence,
			f.Description,
		)
		if err != nil {
			return fmt.Errorf("insert finding %s: %w", f.CheckName, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadFindings restores all scanner findings from the project file.
func (pf *ProjectFile) LoadFindings() ([]scanner.Finding, error) {
	rows, err := pf.db.Query(`
		SELECT check_name, severity, url, parameter, payload, evidence, description
		FROM findings
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("query findings: %w", err)
	}
	defer rows.Close()

	var findings []scanner.Finding
	for rows.Next() {
		var f scanner.Finding
		var sev string
		if err := rows.Scan(&f.CheckName, &sev, &f.URL, &f.Parameter, &f.Payload, &f.Evidence, &f.Description); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		f.Severity = scanner.Severity(sev)
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// SaveScopePatterns persists scope regex patterns into the project file.
// Existing patterns are replaced entirely.
func (pf *ProjectFile) SaveScopePatterns(patterns []string) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec("DELETE FROM scope_patterns"); err != nil {
		return fmt.Errorf("clear scope patterns: %w", err)
	}

	stmt, err := tx.Prepare("INSERT INTO scope_patterns (pattern) VALUES (?)")
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, p := range patterns {
		if _, err := stmt.Exec(p); err != nil {
			return fmt.Errorf("insert pattern %q: %w", p, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadScopePatterns restores scope regex patterns from the project file.
func (pf *ProjectFile) LoadScopePatterns() ([]string, error) {
	rows, err := pf.db.Query("SELECT pattern FROM scope_patterns ORDER BY id ASC")
	if err != nil {
		return nil, fmt.Errorf("query scope patterns: %w", err)
	}
	defer rows.Close()

	var patterns []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("scan pattern: %w", err)
		}
		patterns = append(patterns, p)
	}
	return patterns, rows.Err()
}

// SaveMatchReplaceRules persists match/replace rules into the project file.
// Existing rules are replaced entirely.
func (pf *ProjectFile) SaveMatchReplaceRules(rules []proxy.MatchReplaceRule) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec("DELETE FROM match_replace_rules"); err != nil {
		return fmt.Errorf("clear rules: %w", err)
	}

	stmt, err := tx.Prepare(`
		INSERT INTO match_replace_rules
			(id, name, target, match_str, replace_str, is_regex, enabled, comment, header_name)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, r := range rules {
		_, err := stmt.Exec(
			r.ID,
			r.Name,
			string(r.Target),
			r.Match,
			r.Replace,
			boolToInt(r.IsRegex),
			boolToInt(r.Enabled),
			r.Comment,
			r.HeaderName,
		)
		if err != nil {
			return fmt.Errorf("insert rule %s: %w", r.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadMatchReplaceRules restores match/replace rules from the project file.
func (pf *ProjectFile) LoadMatchReplaceRules() ([]proxy.MatchReplaceRule, error) {
	rows, err := pf.db.Query(`
		SELECT id, name, target, match_str, replace_str, is_regex, enabled, comment, header_name
		FROM match_replace_rules`)
	if err != nil {
		return nil, fmt.Errorf("query rules: %w", err)
	}
	defer rows.Close()

	var rules []proxy.MatchReplaceRule
	for rows.Next() {
		var r proxy.MatchReplaceRule
		var target string
		var isRegex, enabled int
		if err := rows.Scan(&r.ID, &r.Name, &target, &r.Match, &r.Replace, &isRegex, &enabled, &r.Comment, &r.HeaderName); err != nil {
			return nil, fmt.Errorf("scan rule: %w", err)
		}
		r.Target = proxy.MatchReplaceTarget(target)
		r.IsRegex = isRegex == 1
		r.Enabled = enabled == 1
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// SaveTrackerIssues persists tracker issues into the project file.
// Existing issues are replaced entirely.
func (pf *ProjectFile) SaveTrackerIssues(issues []tracker.Issue) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec("DELETE FROM tracker_issues"); err != nil {
		return fmt.Errorf("clear tracker issues: %w", err)
	}

	stmt, err := tx.Prepare(`
		INSERT INTO tracker_issues
			(id, check_name, severity, confidence, url, parameter, payload, evidence,
			 description, cvss, remediation, poc, exploit_steps, cves, refs,
			 status, notes, tags, created_at, updated_at, request_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, iss := range issues {
		tagsJSON, _ := json.Marshal(iss.Tags)
		_, err := stmt.Exec(
			iss.ID, iss.CheckName, iss.Severity, iss.Confidence,
			iss.URL, iss.Parameter, iss.Payload, iss.Evidence,
			iss.Description, iss.CVSS, iss.Remediation, iss.PoC,
			iss.ExploitSteps, iss.CVEs, iss.References,
			string(iss.Status), iss.Notes, string(tagsJSON),
			iss.CreatedAt.Format(time.RFC3339Nano),
			iss.UpdatedAt.Format(time.RFC3339Nano),
			iss.RequestID,
		)
		if err != nil {
			return fmt.Errorf("insert issue %s: %w", iss.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadTrackerIssues restores all tracker issues from the project file.
func (pf *ProjectFile) LoadTrackerIssues() ([]tracker.Issue, error) {
	rows, err := pf.db.Query(`
		SELECT id, check_name, severity, confidence, url, parameter, payload, evidence,
		       description, cvss, remediation, poc, exploit_steps, cves, refs,
		       status, notes, tags, created_at, updated_at, request_id
		FROM tracker_issues
		ORDER BY created_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("query tracker issues: %w", err)
	}
	defer rows.Close()

	var issues []tracker.Issue
	for rows.Next() {
		var iss tracker.Issue
		var status, tagsJSON, createdStr, updatedStr string
		if err := rows.Scan(
			&iss.ID, &iss.CheckName, &iss.Severity, &iss.Confidence,
			&iss.URL, &iss.Parameter, &iss.Payload, &iss.Evidence,
			&iss.Description, &iss.CVSS, &iss.Remediation, &iss.PoC,
			&iss.ExploitSteps, &iss.CVEs, &iss.References,
			&status, &iss.Notes, &tagsJSON,
			&createdStr, &updatedStr, &iss.RequestID,
		); err != nil {
			return nil, fmt.Errorf("scan issue: %w", err)
		}
		iss.Status = tracker.IssueStatus(status)
		if t, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
			iss.CreatedAt = t
		}
		if t, err := time.Parse(time.RFC3339Nano, updatedStr); err == nil {
			iss.UpdatedAt = t
		}
		json.Unmarshal([]byte(tagsJSON), &iss.Tags) //nolint:errcheck
		issues = append(issues, iss)
	}
	return issues, rows.Err()
}

// SaveMacros persists macro definitions into the project file as JSON blobs.
// Existing macros are replaced entirely.
func (pf *ProjectFile) SaveMacros(macros []macro.Macro) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec("DELETE FROM macros"); err != nil {
		return fmt.Errorf("clear macros: %w", err)
	}

	stmt, err := tx.Prepare(`INSERT INTO macros (id, name, description, data_json) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for _, m := range macros {
		data, err := json.Marshal(m)
		if err != nil {
			return fmt.Errorf("marshal macro %s: %w", m.ID, err)
		}
		if _, err := stmt.Exec(m.ID, m.Name, m.Description, string(data)); err != nil {
			return fmt.Errorf("insert macro %s: %w", m.ID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadMacros restores all macro definitions from the project file.
func (pf *ProjectFile) LoadMacros() ([]macro.Macro, error) {
	rows, err := pf.db.Query(`SELECT data_json FROM macros ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("query macros: %w", err)
	}
	defer rows.Close()

	var macros []macro.Macro
	for rows.Next() {
		var dataJSON string
		if err := rows.Scan(&dataJSON); err != nil {
			return nil, fmt.Errorf("scan macro: %w", err)
		}
		var m macro.Macro
		if err := json.Unmarshal([]byte(dataJSON), &m); err != nil {
			return nil, fmt.Errorf("unmarshal macro: %w", err)
		}
		macros = append(macros, m)
	}
	return macros, rows.Err()
}

// ExportData is the top-level structure for a JSON project export.
type ExportData struct {
	Name     string                   `json:"name"`
	Created  time.Time                `json:"created"`
	Modified time.Time                `json:"modified"`
	History  []exportHistoryEntry     `json:"history"`
	Findings []scanner.Finding        `json:"findings"`
	Scope    []string                 `json:"scope"`
	Rules    []proxy.MatchReplaceRule `json:"match_replace_rules"`
	Issues   []tracker.Issue          `json:"tracker_issues"`
	Macros   []macro.Macro            `json:"macros"`
}

type exportHistoryEntry struct {
	ID             string    `json:"id"`
	Method         string    `json:"method"`
	URL            string    `json:"url"`
	Host           string    `json:"host"`
	Path           string    `json:"path"`
	Protocol       string    `json:"protocol"`
	ResponseStatus int       `json:"response_status"`
	DurationMs     int64     `json:"duration_ms"`
	Timestamp      time.Time `json:"timestamp"`
	IsIntercepted  bool      `json:"is_intercepted"`
	WasModified    bool      `json:"was_modified"`
}

// Export dumps the entire project to a JSON file at the given path.
// History entries include metadata only (no request/response bodies).
func (pf *ProjectFile) Export(path string) error {
	data := ExportData{
		Name:     pf.Name,
		Created:  pf.Created,
		Modified: pf.Modified,
	}

	// Load history metadata only
	rows, err := pf.db.Query(`
		SELECT id, method, url, host, path, protocol, resp_status, duration_ms,
		       timestamp, is_intercepted, was_modified
		FROM history ORDER BY timestamp DESC`)
	if err != nil {
		return fmt.Errorf("query history for export: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e exportHistoryEntry
		var tsStr string
		var intercepted, modified int
		if err := rows.Scan(&e.ID, &e.Method, &e.URL, &e.Host, &e.Path, &e.Protocol,
			&e.ResponseStatus, &e.DurationMs, &tsStr, &intercepted, &modified); err != nil {
			return fmt.Errorf("scan history for export: %w", err)
		}
		e.IsIntercepted = intercepted == 1
		e.WasModified = modified == 1
		if t, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
			e.Timestamp = t
		}
		data.History = append(data.History, e)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate history for export: %w", err)
	}

	data.Findings, _ = pf.LoadFindings()
	data.Scope, _ = pf.LoadScopePatterns()
	data.Rules, _ = pf.LoadMatchReplaceRules()
	data.Issues, _ = pf.LoadTrackerIssues()
	data.Macros, _ = pf.LoadMacros()

	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal export: %w", err)
	}

	if err := os.WriteFile(path, out, 0600); err != nil {
		return fmt.Errorf("write export file: %w", err)
	}
	return nil
}

// SaveMetadata stores a key-value pair in the project metadata table.
func (pf *ProjectFile) SaveMetadata(key, value string) error {
	_, err := pf.db.Exec(
		"INSERT OR REPLACE INTO project_meta (key, value) VALUES (?, ?)",
		key, value,
	)
	if err != nil {
		return fmt.Errorf("save metadata %q: %w", key, err)
	}
	return nil
}

// LoadMetadata retrieves a value from the project metadata table.
// Returns an error if the key does not exist.
func (pf *ProjectFile) LoadMetadata(key string) (string, error) {
	var value string
	err := pf.db.QueryRow(
		"SELECT value FROM project_meta WHERE key = ?", key,
	).Scan(&value)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("metadata key %q not found", key)
	}
	if err != nil {
		return "", fmt.Errorf("load metadata %q: %w", key, err)
	}
	return value, nil
}

// GetInfo returns summary information about the project file.
func (pf *ProjectFile) GetInfo() ProjectInfo {
	info := ProjectInfo{
		Name:     pf.Name,
		Path:     pf.Path,
		Created:  pf.Created,
		Modified: pf.Modified,
	}

	pf.db.QueryRow("SELECT COUNT(*) FROM history").Scan(&info.HistoryCount)          //nolint:errcheck
	pf.db.QueryRow("SELECT COUNT(*) FROM findings").Scan(&info.FindingCount)         //nolint:errcheck
	pf.db.QueryRow("SELECT COUNT(*) FROM scope_patterns").Scan(&info.ScopeCount)     //nolint:errcheck
	pf.db.QueryRow("SELECT COUNT(*) FROM match_replace_rules").Scan(&info.RuleCount) //nolint:errcheck

	return info
}

// --- internal helpers ---

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open project db: %w", err)
	}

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

	if _, err := db.Exec(projectSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	// Run integrity check
	var integrityResult string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&integrityResult); err != nil {
		db.Close()
		return nil, fmt.Errorf("integrity check failed: %w", err)
	}
	if integrityResult != "ok" {
		db.Close()
		return nil, fmt.Errorf("project file corrupted: %s. Create a backup before attempting recovery", path)
	}

	// Schema versioning
	var version string
	err = db.QueryRow("SELECT value FROM meta WHERE key = 'schema_version'").Scan(&version)
	if err == sql.ErrNoRows {
		// New project or pre-versioning project — stamp with current version
		if _, err := db.Exec("INSERT INTO meta (key, value) VALUES ('schema_version', ?)",
			strconv.Itoa(currentSchemaVersion)); err != nil {
			db.Close()
			return nil, fmt.Errorf("set initial schema version: %w", err)
		}
	} else if err != nil {
		db.Close()
		return nil, fmt.Errorf("read schema version: %w", err)
	} else {
		v, err := strconv.Atoi(version)
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("invalid schema version %q: %w", version, err)
		}
		if v > currentSchemaVersion {
			db.Close()
			return nil, fmt.Errorf("project file created by newer version (schema %d, supported %d)", v, currentSchemaVersion)
		}
		if v < currentSchemaVersion {
			if err := migrateSchema(db, v); err != nil {
				db.Close()
				return nil, fmt.Errorf("migrate schema from v%d: %w", v, err)
			}
			if _, err := db.Exec("UPDATE meta SET value = ? WHERE key = 'schema_version'",
				strconv.Itoa(currentSchemaVersion)); err != nil {
				db.Close()
				return nil, fmt.Errorf("update schema version: %w", err)
			}
		}
	}

	return db, nil
}

// migrateSchema applies incremental schema migrations from oldVersion to currentSchemaVersion.
// Each version bump gets its own case block. The CREATE TABLE IF NOT EXISTS in projectSchema
// handles new tables for fresh projects; this function handles existing projects that were
// created at an older schema version where the new tables don't exist yet.
func migrateSchema(db *sql.DB, oldVersion int) error {
	// v1 -> v2: tracker_issues and macros tables (already in projectSchema CREATE IF NOT EXISTS,
	// but for existing v1 databases the schema was executed before these tables were added).
	if oldVersion < 2 {
		migrations := []string{
			`CREATE TABLE IF NOT EXISTS tracker_issues (
				id            TEXT PRIMARY KEY,
				check_name    TEXT NOT NULL,
				severity      TEXT NOT NULL,
				confidence    TEXT DEFAULT '',
				url           TEXT NOT NULL,
				parameter     TEXT DEFAULT '',
				payload       TEXT DEFAULT '',
				evidence      TEXT DEFAULT '',
				description   TEXT DEFAULT '',
				cvss          REAL DEFAULT 0,
				remediation   TEXT DEFAULT '',
				poc           TEXT DEFAULT '',
				exploit_steps TEXT DEFAULT '',
				cves          TEXT DEFAULT '',
				refs          TEXT DEFAULT '',
				status        TEXT NOT NULL DEFAULT 'new',
				notes         TEXT DEFAULT '',
				tags          TEXT DEFAULT '[]',
				created_at    TEXT NOT NULL,
				updated_at    TEXT NOT NULL,
				request_id    TEXT DEFAULT ''
			)`,
			`CREATE INDEX IF NOT EXISTS idx_tracker_issues_status ON tracker_issues(status)`,
			`CREATE TABLE IF NOT EXISTS macros (
				id          TEXT PRIMARY KEY,
				name        TEXT NOT NULL,
				description TEXT DEFAULT '',
				data_json   TEXT NOT NULL
			)`,
		}
		for _, m := range migrations {
			if _, err := db.Exec(m); err != nil {
				return fmt.Errorf("v1->v2 migration: %w", err)
			}
		}
	}
	return nil
}

func hasPrySuffix(path string) bool {
	return len(path) > 4 && path[len(path)-4:] == ".pry"
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (pf *ProjectFile) touch() {
	pf.Modified = time.Now().UTC()
	pf.SaveMetadata("modified", pf.Modified.Format(time.RFC3339Nano)) //nolint:errcheck
}

func scanHistoryRows(rows *sql.Rows) ([]*proxy.RequestEntry, error) {
	var entries []*proxy.RequestEntry
	for rows.Next() {
		var (
			entry           proxy.RequestEntry
			reqHeadersJSON  string
			respHeadersJSON sql.NullString
			timestampStr    string
			isIntercepted   int
			wasModified     int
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
		)
		if err != nil {
			return nil, fmt.Errorf("scan row: %w", err)
		}

		entry.IsIntercepted = isIntercepted == 1
		entry.WasModified = wasModified == 1

		if t, err := time.Parse(time.RFC3339Nano, timestampStr); err == nil {
			entry.Timestamp = t
		}

		if reqHeadersJSON != "" {
			if err := json.Unmarshal([]byte(reqHeadersJSON), &entry.RequestHeaders); err != nil {
				log.Printf("warning: failed to parse request headers for entry %s: %v", entry.ID, err)
			}
		}
		if respHeadersJSON.Valid && respHeadersJSON.String != "" {
			if err := json.Unmarshal([]byte(respHeadersJSON.String), &entry.ResponseHeaders); err != nil {
				log.Printf("warning: failed to parse response headers for entry %s: %v", entry.ID, err)
			}
		}

		entries = append(entries, &entry)
	}
	return entries, rows.Err()
}

// Merge copies data from the src project file into the dst project file.
// It skips duplicate history entries (by ID), findings (by check_name+url+parameter),
// tracker issues (by ID), and macros (by name).
func Merge(dst, src string) error {
	dstPF, err := OpenProject(dst)
	if err != nil {
		return fmt.Errorf("open destination project: %w", err)
	}
	defer dstPF.Close()

	srcPF, err := OpenProject(src)
	if err != nil {
		return fmt.Errorf("open source project: %w", err)
	}
	defer srcPF.Close()

	// --- Merge history entries (skip duplicates by ID) ---
	srcHistory, err := srcPF.LoadHistory(1000000, 0)
	if err != nil {
		return fmt.Errorf("load source history: %w", err)
	}
	if len(srcHistory) > 0 {
		dstHistory, err := dstPF.LoadHistory(1000000, 0)
		if err != nil {
			return fmt.Errorf("load destination history: %w", err)
		}
		existingIDs := make(map[string]bool, len(dstHistory))
		for _, e := range dstHistory {
			existingIDs[e.ID] = true
		}
		var newEntries []*proxy.RequestEntry
		for _, e := range srcHistory {
			if !existingIDs[e.ID] {
				newEntries = append(newEntries, e)
			}
		}
		if len(newEntries) > 0 {
			if err := dstPF.SaveHistory(newEntries); err != nil {
				return fmt.Errorf("save merged history: %w", err)
			}
		}
	}

	// --- Merge findings (skip duplicates by check_name+url+parameter) ---
	srcFindings, err := srcPF.LoadFindings()
	if err != nil {
		return fmt.Errorf("load source findings: %w", err)
	}
	if len(srcFindings) > 0 {
		dstFindings, err := dstPF.LoadFindings()
		if err != nil {
			return fmt.Errorf("load destination findings: %w", err)
		}
		existingFindings := make(map[string]bool, len(dstFindings))
		for _, f := range dstFindings {
			key := f.CheckName + "|" + f.URL + "|" + f.Parameter
			existingFindings[key] = true
		}
		var newFindings []scanner.Finding
		for _, f := range srcFindings {
			key := f.CheckName + "|" + f.URL + "|" + f.Parameter
			if !existingFindings[key] {
				newFindings = append(newFindings, f)
			}
		}
		if len(newFindings) > 0 {
			if err := dstPF.SaveFindings(newFindings); err != nil {
				return fmt.Errorf("save merged findings: %w", err)
			}
		}
	}

	// --- Merge tracker issues (skip duplicates by ID) ---
	srcIssues, err := srcPF.LoadTrackerIssues()
	if err != nil {
		return fmt.Errorf("load source tracker issues: %w", err)
	}
	if len(srcIssues) > 0 {
		dstIssues, err := dstPF.LoadTrackerIssues()
		if err != nil {
			return fmt.Errorf("load destination tracker issues: %w", err)
		}
		existingIssueIDs := make(map[string]bool, len(dstIssues))
		for _, iss := range dstIssues {
			existingIssueIDs[iss.ID] = true
		}
		var newIssues []tracker.Issue
		for _, iss := range srcIssues {
			if !existingIssueIDs[iss.ID] {
				newIssues = append(newIssues, iss)
			}
		}
		if len(newIssues) > 0 {
			allIssues := append(dstIssues, newIssues...)
			if err := dstPF.SaveTrackerIssues(allIssues); err != nil {
				return fmt.Errorf("save merged tracker issues: %w", err)
			}
		}
	}

	// --- Merge macros (skip duplicates by name) ---
	srcMacros, err := srcPF.LoadMacros()
	if err != nil {
		return fmt.Errorf("load source macros: %w", err)
	}
	if len(srcMacros) > 0 {
		dstMacros, err := dstPF.LoadMacros()
		if err != nil {
			return fmt.Errorf("load destination macros: %w", err)
		}
		existingNames := make(map[string]bool, len(dstMacros))
		for _, m := range dstMacros {
			existingNames[m.Name] = true
		}
		var newMacros []macro.Macro
		for _, m := range srcMacros {
			if !existingNames[m.Name] {
				newMacros = append(newMacros, m)
			}
		}
		if len(newMacros) > 0 {
			allMacros := append(dstMacros, newMacros...)
			if err := dstPF.SaveMacros(allMacros); err != nil {
				return fmt.Errorf("save merged macros: %w", err)
			}
		}
	}

	return nil
}

// SaveIntruderAttack persists an intruder attack configuration.
func (pf *ProjectFile) SaveIntruderAttack(id string, cfg any) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal intruder config: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = pf.db.Exec(`
		INSERT OR REPLACE INTO intruder_attacks (id, config_json, created_at)
		VALUES (?, ?, ?)`, id, string(data), now)
	if err != nil {
		return fmt.Errorf("insert intruder attack: %w", err)
	}
	pf.touch()
	return nil
}

// LoadIntruderAttacks returns all persisted intruder attacks.
func (pf *ProjectFile) LoadIntruderAttacks() (map[string]any, error) {
	rows, err := pf.db.Query(`SELECT id, config_json FROM intruder_attacks ORDER BY created_at ASC`)
	if err != nil {
		return nil, fmt.Errorf("query intruder attacks: %w", err)
	}
	defer rows.Close()

	results := make(map[string]any)
	for rows.Next() {
		var id, dataJSON string
		if err := rows.Scan(&id, &dataJSON); err != nil {
			return nil, fmt.Errorf("scan intruder attack: %w", err)
		}
		var cfg any
		if err := json.Unmarshal([]byte(dataJSON), &cfg); err != nil {
			continue
		}
		results[id] = cfg
	}
	return results, rows.Err()
}

// SaveIntruderResult persists a single result for an intruder attack.
func (pf *ProjectFile) SaveIntruderResult(attackID string, result any) error {
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshal intruder result: %w", err)
	}
	_, err = pf.db.Exec(`
		INSERT INTO intruder_results (attack_id, result_json)
		VALUES (?, ?)`, attackID, string(data))
	if err != nil {
		return fmt.Errorf("insert intruder result: %w", err)
	}
	pf.touch()
	return nil
}

// LoadIntruderResults returns all results for a specific intruder attack.
func (pf *ProjectFile) LoadIntruderResults(attackID string) ([]any, error) {
	rows, err := pf.db.Query(`SELECT result_json FROM intruder_results WHERE attack_id = ? ORDER BY id ASC`, attackID)
	if err != nil {
		return nil, fmt.Errorf("query intruder results: %w", err)
	}
	defer rows.Close()

	var results []any
	for rows.Next() {
		var dataJSON string
		if err := rows.Scan(&dataJSON); err != nil {
			return nil, fmt.Errorf("scan intruder result: %w", err)
		}
		var res any
		if err := json.Unmarshal([]byte(dataJSON), &res); err != nil {
			continue
		}
		results = append(results, res)
	}
	return results, rows.Err()
}

// SaveRepeaterTabs replaces all persisted repeater tabs with the given set.
func (pf *ProjectFile) SaveRepeaterTabs(tabs []any) error {
	tx, err := pf.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.Exec("DELETE FROM repeater_tabs"); err != nil {
		return fmt.Errorf("clear repeater tabs: %w", err)
	}

	stmt, err := tx.Prepare(`
		INSERT INTO repeater_tabs (id, name, request_raw, response_raw, url, method, order_idx)
		VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	for i, t := range tabs {
		m, ok := t.(map[string]any)
		if !ok {
			continue
		}
		id, _ := m["id"].(string)
		name, _ := m["name"].(string)
		req, _ := m["request_raw"].(string)
		resp, _ := m["response_raw"].(string)
		url, _ := m["url"].(string)
		method, _ := m["method"].(string)

		if id == "" {
			continue
		}
		if _, err := stmt.Exec(id, name, req, resp, url, method, i); err != nil {
			return fmt.Errorf("insert repeater tab %s: %w", id, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	pf.touch()
	return nil
}

// LoadRepeaterTabs returns all persisted repeater tabs.
func (pf *ProjectFile) LoadRepeaterTabs() ([]any, error) {
	rows, err := pf.db.Query(`
		SELECT id, name, request_raw, response_raw, url, method
		FROM repeater_tabs
		ORDER BY order_idx ASC`)
	if err != nil {
		return nil, fmt.Errorf("query repeater tabs: %w", err)
	}
	defer rows.Close()

	var results []any
	for rows.Next() {
		var id, name, req, resp, url, method string
		if err := rows.Scan(&id, &name, &req, &resp, &url, &method); err != nil {
			return nil, fmt.Errorf("scan repeater tab: %w", err)
		}
		results = append(results, map[string]any{
			"id":           id,
			"name":         name,
			"request_raw":  req,
			"response_raw": resp,
			"url":          url,
			"method":       method,
		})
	}
	return results, rows.Err()
}

// ── Intruder result detail ───────────────────────────────────────────────────

// SaveIntruderResultDetail stores one result's request and response. When
// budgetBytes > 0 and the stored detail exceeds it, the oldest detail is
// deleted until it fits; the result rows themselves are kept, so the attack
// still lists every row. It returns how many results lost their detail.
func (pf *ProjectFile) SaveIntruderResultDetail(attackID string, resultID int, request, response string, budgetBytes int64) (int, error) {
	if _, err := pf.db.Exec(`INSERT OR REPLACE INTO intruder_result_detail (attack_id, result_id, request, response) VALUES (?, ?, ?, ?)`,
		attackID, resultID, request, response); err != nil {
		return 0, fmt.Errorf("insert intruder result detail: %w", err)
	}
	if pf.detailBytes < 0 {
		if _, err := pf.IntruderDetailBytes(); err != nil {
			return 0, err
		}
	} else {
		pf.detailBytes += int64(len(request) + len(response))
	}
	if budgetBytes <= 0 || pf.detailBytes <= budgetBytes {
		return 0, nil
	}
	// Trim in batches of the oldest rows, subtracting what each batch held so
	// the table is not re-summed per result.
	const batch = 256
	evicted := 0
	for pf.detailBytes > budgetBytes {
		var size sql.NullInt64
		var count int
		if err := pf.db.QueryRow(`SELECT SUM(LENGTH(CAST(request AS BLOB)) + LENGTH(CAST(response AS BLOB))), COUNT(*)
			FROM (SELECT request, response FROM intruder_result_detail ORDER BY rowid LIMIT ?)`, batch).Scan(&size, &count); err != nil {
			return evicted, fmt.Errorf("size oldest intruder detail: %w", err)
		}
		if count == 0 {
			pf.detailBytes = 0
			break
		}
		if _, err := pf.db.Exec(`DELETE FROM intruder_result_detail WHERE rowid IN (SELECT rowid FROM intruder_result_detail ORDER BY rowid LIMIT ?)`, batch); err != nil {
			return evicted, fmt.Errorf("trim intruder result detail: %w", err)
		}
		evicted += count
		pf.detailBytes -= size.Int64
	}
	return evicted, nil
}

// IntruderDetailBytes returns how much request/response text is stored.
func (pf *ProjectFile) IntruderDetailBytes() (int64, error) {
	var n sql.NullInt64
	if err := pf.db.QueryRow(`SELECT SUM(LENGTH(CAST(request AS BLOB)) + LENGTH(CAST(response AS BLOB))) FROM intruder_result_detail`).Scan(&n); err != nil {
		return 0, fmt.Errorf("size intruder result detail: %w", err)
	}
	pf.detailBytes = n.Int64
	return pf.detailBytes, nil
}

// LoadIntruderResultDetail returns a stored result's request and response.
// Projects written before detail was split out kept it inside the result
// row, which is read as a fallback. ok is false when neither has it.
func (pf *ProjectFile) LoadIntruderResultDetail(attackID string, resultID int) (request, response string, ok bool, err error) {
	err = pf.db.QueryRow(`SELECT request, response FROM intruder_result_detail WHERE attack_id = ? AND result_id = ?`, attackID, resultID).Scan(&request, &response)
	if err == nil {
		return request, response, true, nil
	}
	if err != sql.ErrNoRows {
		return "", "", false, fmt.Errorf("load intruder result detail: %w", err)
	}
	var req, resp sql.NullString
	err = pf.db.QueryRow(`SELECT json_extract(result_json, '$.request'), json_extract(result_json, '$.response')
		FROM intruder_results WHERE attack_id = ? AND json_extract(result_json, '$.id') = ? LIMIT 1`, attackID, resultID).Scan(&req, &resp)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("load intruder result: %w", err)
	}
	if !req.Valid && !resp.Valid {
		return "", "", false, nil
	}
	return req.String, resp.String, true, nil
}

// LoadHistoryAfterID returns up to limit history entries with rowid < cursorRowID
// (or the most recent entries when cursorRowID <= 0) using SQLite rowid keyset
// pagination so large projects (up to 1M rows) avoid O(N) OFFSET scans.
// Returns the entries and the lowest rowid seen (pass as cursorRowID for the next page).
func (pf *ProjectFile) LoadHistoryAfterID(cursorRowID int64, limit int) ([]*proxy.RequestEntry, int64, error) {
	if limit <= 0 {
		limit = 200
	}
	var rows *sql.Rows
	var err error
	if cursorRowID > 0 {
		rows, err = pf.db.Query(
			`SELECT rowid, id, method, url, host, path, protocol, req_headers, req_body,
			        resp_status, resp_headers, resp_body, duration_ms, timestamp,
			        is_intercepted, was_modified
			 FROM history WHERE rowid < ? ORDER BY rowid DESC LIMIT ?`, cursorRowID, limit)
	} else {
		rows, err = pf.db.Query(
			`SELECT rowid, id, method, url, host, path, protocol, req_headers, req_body,
			        resp_status, resp_headers, resp_body, duration_ms, timestamp,
			        is_intercepted, was_modified
			 FROM history ORDER BY rowid DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, 0, fmt.Errorf("keyset load history: %w", err)
	}
	defer rows.Close()

	var entries []*proxy.RequestEntry
	var lastRowID int64
	for rows.Next() {
		var e proxy.RequestEntry
		var reqHdrsJSON, respHdrsJSON, tsStr string
		var isIntercepted, wasModified int
		if err := rows.Scan(
			&lastRowID, &e.ID, &e.Method, &e.URL, &e.Host, &e.Path, &e.Protocol,
			&reqHdrsJSON, &e.RequestBody, &e.ResponseStatus, &respHdrsJSON,
			&e.ResponseBody, &e.DurationMs, &tsStr, &isIntercepted, &wasModified,
		); err != nil {
			return nil, 0, fmt.Errorf("scan history row: %w", err)
		}
		_ = json.Unmarshal([]byte(reqHdrsJSON), &e.RequestHeaders)
		_ = json.Unmarshal([]byte(respHdrsJSON), &e.ResponseHeaders)
		e.Timestamp, _ = time.Parse(time.RFC3339Nano, tsStr)
		e.IsIntercepted = isIntercepted != 0
		e.WasModified = wasModified != 0
		entries = append(entries, &e)
	}
	return entries, lastRowID, rows.Err()
}

// SaveDiscoveredAssetsJSON persists passively harvested assets for a host into the project DB.
func (pf *ProjectFile) SaveDiscoveredAssetsJSON(host, dataJSON string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := pf.db.Exec(
		`INSERT INTO discovered_assets(host, data_json, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(host) DO UPDATE SET data_json=excluded.data_json, updated_at=excluded.updated_at`,
		strings.ToLower(strings.TrimSpace(host)), dataJSON, now,
	)
	return err
}

// LoadDiscoveredAssetsJSON loads all persisted discovered asset blobs keyed by host.
func (pf *ProjectFile) LoadDiscoveredAssetsJSON() (map[string]string, error) {
	rows, err := pf.db.Query(`SELECT host, data_json FROM discovered_assets`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var h, data string
		if err := rows.Scan(&h, &data); err != nil {
			return nil, err
		}
		out[h] = data
	}
	return out, rows.Err()
}
