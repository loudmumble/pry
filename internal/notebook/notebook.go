// Package notebook implements an engagement notebook for storing
// penetration testing notes, linked to findings and proxy history entries.
package notebook

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Notebook manages engagement notes persisted in a SQLite database.
type Notebook struct {
	db     *sql.DB
	hasFTS bool
}

// Note represents a single engagement note with optional links to findings
// and proxy history entries.
type Note struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Content    string    `json:"content"` // markdown
	Tags       []string  `json:"tags"`
	FindingRef string    `json:"finding_ref,omitempty"` // links to finding ID
	RequestRef string    `json:"request_ref,omitempty"` // links to history entry ID
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

const notebookSchema = `
CREATE TABLE IF NOT EXISTS notes (
	id          TEXT PRIMARY KEY,
	title       TEXT NOT NULL DEFAULT '',
	content     TEXT NOT NULL DEFAULT '',
	tags        TEXT NOT NULL DEFAULT '[]',
	finding_ref TEXT DEFAULT '',
	request_ref TEXT DEFAULT '',
	created_at  DATETIME NOT NULL,
	updated_at  DATETIME NOT NULL
);
`

const notebookFTSSchema = `
CREATE VIRTUAL TABLE IF NOT EXISTS notes_fts USING fts5(title, content, tags);
`

// Open creates or opens a notebook database at the given path.
func Open(dbPath string) (*Notebook, error) {
	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create notebook dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=ON")
	if err != nil {
		return nil, fmt.Errorf("open notebook db: %w", err)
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

	if _, err := db.Exec(notebookSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	hasFTS := false
	if _, ftsErr := db.Exec(notebookFTSSchema); ftsErr == nil {
		hasFTS = true
	}

	return &Notebook{db: db, hasFTS: hasFTS}, nil
}

// Close closes the notebook database connection.
func (n *Notebook) Close() error {
	if n.db != nil {
		return n.db.Close()
	}
	return nil
}

// Create adds a new note and returns its generated ID.
func (n *Notebook) Create(note Note) (string, error) {
	if note.ID == "" {
		note.ID = generateNoteID()
	}
	now := time.Now().UTC()
	if note.CreatedAt.IsZero() {
		note.CreatedAt = now
	}
	note.UpdatedAt = now

	tagsJSON, err := json.Marshal(note.Tags)
	if err != nil {
		tagsJSON = []byte("[]")
	}

	_, err = n.db.Exec(`
		INSERT INTO notes (id, title, content, tags, finding_ref, request_ref, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		note.ID, note.Title, note.Content, string(tagsJSON),
		note.FindingRef, note.RequestRef,
		note.CreatedAt.Format(time.RFC3339Nano),
		note.UpdatedAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return "", fmt.Errorf("insert note: %w", err)
	}

	if n.hasFTS {
		n.db.Exec(`INSERT INTO notes_fts (rowid, title, content, tags) VALUES (
			(SELECT rowid FROM notes WHERE id = ?), ?, ?, ?)`,
			note.ID, note.Title, note.Content, string(tagsJSON),
		) //nolint:errcheck
	}

	return note.ID, nil
}

// Update modifies an existing note by ID.
func (n *Notebook) Update(id string, note Note) error {
	now := time.Now().UTC()
	note.UpdatedAt = now

	tagsJSON, err := json.Marshal(note.Tags)
	if err != nil {
		tagsJSON = []byte("[]")
	}

	result, err := n.db.Exec(`
		UPDATE notes SET title = ?, content = ?, tags = ?, finding_ref = ?,
		request_ref = ?, updated_at = ?
		WHERE id = ?`,
		note.Title, note.Content, string(tagsJSON),
		note.FindingRef, note.RequestRef,
		now.Format(time.RFC3339Nano), id,
	)
	if err != nil {
		return fmt.Errorf("update note: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("note not found: %s", id)
	}

	if n.hasFTS {
		n.db.Exec(`DELETE FROM notes_fts WHERE rowid = (SELECT rowid FROM notes WHERE id = ?)`, id) //nolint:errcheck
		n.db.Exec(`INSERT INTO notes_fts (rowid, title, content, tags) VALUES (
			(SELECT rowid FROM notes WHERE id = ?), ?, ?, ?)`,
			id, note.Title, note.Content, string(tagsJSON),
		) //nolint:errcheck
	}

	return nil
}

// Delete removes a note by ID.
func (n *Notebook) Delete(id string) error {
	if n.hasFTS {
		n.db.Exec(`DELETE FROM notes_fts WHERE rowid = (SELECT rowid FROM notes WHERE id = ?)`, id) //nolint:errcheck
	}

	result, err := n.db.Exec(`DELETE FROM notes WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete note: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("note not found: %s", id)
	}
	return nil
}

// List returns notes filtered by tag (empty string returns all).
func (n *Notebook) List(tag string) ([]Note, error) {
	var rows *sql.Rows
	var err error

	if tag != "" {
		// Search for tag in the JSON array string
		rows, err = n.db.Query(`
			SELECT id, title, content, tags, finding_ref, request_ref, created_at, updated_at
			FROM notes WHERE tags LIKE ? ORDER BY updated_at DESC`,
			"%"+tag+"%",
		)
	} else {
		rows, err = n.db.Query(`
			SELECT id, title, content, tags, finding_ref, request_ref, created_at, updated_at
			FROM notes ORDER BY updated_at DESC`)
	}
	if err != nil {
		return nil, fmt.Errorf("list notes: %w", err)
	}
	defer rows.Close()

	return scanNotes(rows)
}

// Get retrieves a single note by ID.
func (n *Notebook) Get(id string) (*Note, error) {
	row := n.db.QueryRow(`
		SELECT id, title, content, tags, finding_ref, request_ref, created_at, updated_at
		FROM notes WHERE id = ?`, id)

	note, err := scanNote(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("note not found: %s", id)
		}
		return nil, fmt.Errorf("get note: %w", err)
	}
	return note, nil
}

// Search performs full-text search on notes. Falls back to LIKE-based search
// if FTS5 is not available.
func (n *Notebook) Search(query string) ([]Note, error) {
	var rows *sql.Rows
	var err error

	if n.hasFTS && query != "" {
		rows, err = n.db.Query(`
			SELECT n.id, n.title, n.content, n.tags, n.finding_ref, n.request_ref,
				n.created_at, n.updated_at
			FROM notes n
			JOIN notes_fts f ON n.rowid = f.rowid
			WHERE notes_fts MATCH ?
			ORDER BY rank`, query)
	} else {
		pattern := "%" + query + "%"
		rows, err = n.db.Query(`
			SELECT id, title, content, tags, finding_ref, request_ref, created_at, updated_at
			FROM notes
			WHERE title LIKE ? OR content LIKE ? OR tags LIKE ?
			ORDER BY updated_at DESC`, pattern, pattern, pattern)
	}
	if err != nil {
		return nil, fmt.Errorf("search notes: %w", err)
	}
	defer rows.Close()

	return scanNotes(rows)
}

// ExportMarkdown returns all notes as a single markdown document organized by tag.
func (n *Notebook) ExportMarkdown() (string, error) {
	notes, err := n.List("")
	if err != nil {
		return "", err
	}

	if len(notes) == 0 {
		return "# Engagement Notebook\n\nNo notes recorded.\n", nil
	}

	// Group by tag
	tagGroups := make(map[string][]Note)
	untagged := []Note{}

	for _, note := range notes {
		if len(note.Tags) == 0 {
			untagged = append(untagged, note)
		} else {
			for _, tag := range note.Tags {
				tagGroups[tag] = append(tagGroups[tag], note)
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("# Engagement Notebook\n\n")
	sb.WriteString(fmt.Sprintf("*Exported: %s*\n\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("**Total Notes: %d**\n\n", len(notes)))
	sb.WriteString("---\n\n")

	// Sort tag names
	tags := make([]string, 0, len(tagGroups))
	for tag := range tagGroups {
		tags = append(tags, tag)
	}
	sort.Strings(tags)

	// Write tagged sections
	for _, tag := range tags {
		sb.WriteString(fmt.Sprintf("## %s\n\n", tag))
		for _, note := range tagGroups[tag] {
			writeNoteMarkdown(&sb, note)
		}
	}

	// Write untagged section
	if len(untagged) > 0 {
		sb.WriteString("## Untagged\n\n")
		for _, note := range untagged {
			writeNoteMarkdown(&sb, note)
		}
	}

	return sb.String(), nil
}

// writeNoteMarkdown writes a single note as markdown.
func writeNoteMarkdown(sb *strings.Builder, note Note) {
	sb.WriteString(fmt.Sprintf("### %s\n\n", note.Title))
	if note.FindingRef != "" {
		sb.WriteString(fmt.Sprintf("*Finding: %s*\n\n", note.FindingRef))
	}
	if note.RequestRef != "" {
		sb.WriteString(fmt.Sprintf("*Request: %s*\n\n", note.RequestRef))
	}
	sb.WriteString(note.Content)
	sb.WriteString("\n\n")
	sb.WriteString(fmt.Sprintf("*Created: %s | Updated: %s*\n\n",
		note.CreatedAt.Format("2006-01-02 15:04"),
		note.UpdatedAt.Format("2006-01-02 15:04")))
	sb.WriteString("---\n\n")
}

// --- helpers ---

func generateNoteID() string {
	return fmt.Sprintf("NOTE-%d", time.Now().UnixNano())
}

func scanNotes(rows *sql.Rows) ([]Note, error) {
	var notes []Note
	for rows.Next() {
		var note Note
		var tagsJSON, createdAt, updatedAt, findingRef, requestRef string
		err := rows.Scan(&note.ID, &note.Title, &note.Content, &tagsJSON,
			&findingRef, &requestRef, &createdAt, &updatedAt)
		if err != nil {
			return nil, fmt.Errorf("scan note: %w", err)
		}
		note.FindingRef = findingRef
		note.RequestRef = requestRef
		json.Unmarshal([]byte(tagsJSON), &note.Tags) //nolint:errcheck
		note.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		note.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
		notes = append(notes, note)
	}
	return notes, rows.Err()
}

func scanNote(row *sql.Row) (*Note, error) {
	var note Note
	var tagsJSON, createdAt, updatedAt, findingRef, requestRef string
	err := row.Scan(&note.ID, &note.Title, &note.Content, &tagsJSON,
		&findingRef, &requestRef, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	note.FindingRef = findingRef
	note.RequestRef = requestRef
	json.Unmarshal([]byte(tagsJSON), &note.Tags) //nolint:errcheck
	note.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
	note.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedAt)
	return &note, nil
}
