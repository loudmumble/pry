package bountyagent

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/loudmumble/pry/internal/scanner"
)

type KnowledgeBase struct {
	db *sql.DB
}

type KnownFinding struct {
	ID            int64     `json:"id"`
	TargetID      string    `json:"target_id"`
	ProgramID     string    `json:"program_id"`
	URL           string    `json:"url"`
	URLPattern    string    `json:"url_pattern"`
	CheckName     string    `json:"check_name"`
	Severity      string    `json:"severity"`
	Status        string    `json:"status"` // discovered, submitted, accepted, duplicate, informational
	SubmittedAt   time.Time `json:"submitted_at,omitempty"`
	AcceptedAt    time.Time `json:"accepted_at,omitempty"`
	Feedback      string    `json:"feedback,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

type AttackPattern struct {
	ID            int64     `json:"id"`
	TechStack     string    `json:"tech_stack"`
	CheckCategory string    `json:"check_category"`
	SuccessCount  int       `json:"success_count"`
	TotalCount    int       `json:"total_count"`
	SuccessRate   float64   `json:"success_rate"`
	LastUsed      time.Time `json:"last_used"`
}

func OpenKnowledgeBase(dbPath string) (*KnowledgeBase, error) {
	if dbPath == "" || dbPath == "~/.pry/targets.knowledge.db" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dbPath = home + "/.pry/targets.knowledge.db"
	}
	os.MkdirAll(filepath.Dir(dbPath), 0755)

	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open knowledge base: %w", err)
	}

	if err := createKnowledgeSchema(db); err != nil {
		db.Close()
		return nil, err
	}

	return &KnowledgeBase{db: db}, nil
}

func createKnowledgeSchema(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS known_findings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_id TEXT NOT NULL,
			program_id TEXT,
			url TEXT NOT NULL,
			url_pattern TEXT NOT NULL,
			check_name TEXT NOT NULL,
			severity TEXT,
			status TEXT DEFAULT 'discovered',
			submitted_at DATETIME,
			accepted_at DATETIME,
			feedback TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(target_id, url_pattern, check_name)
		);

		CREATE TABLE IF NOT EXISTS attack_patterns (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			tech_stack TEXT NOT NULL,
			check_category TEXT NOT NULL,
			success_count INTEGER DEFAULT 0,
			total_count INTEGER DEFAULT 0,
			success_rate REAL DEFAULT 0.0,
			last_used DATETIME DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tech_stack, check_category)
		);

		CREATE INDEX IF NOT EXISTS idx_findings_target ON known_findings(target_id);
		CREATE INDEX IF NOT EXISTS idx_findings_program ON known_findings(program_id);
		CREATE INDEX IF NOT EXISTS idx_findings_pattern ON known_findings(url_pattern, check_name);
		CREATE INDEX IF NOT EXISTS idx_patterns_stack ON attack_patterns(tech_stack);
	`)
	return err
}

func (kb *KnowledgeBase) IsDuplicate(targetID, programID, url, checkName string) bool {
	pattern := extractURLPattern(url)

	var count int
	err := kb.db.QueryRow(`
		SELECT COUNT(*) FROM known_findings
		WHERE target_id = ? AND url_pattern = ? AND check_name = ? AND status != 'discovered'
	`, targetID, pattern, checkName).Scan(&count)

	if err != nil {
		return false
	}

	return count > 0
}

func (kb *KnowledgeBase) RecordFinding(targetID, programID string, f scanner.Finding) error {
	pattern := extractURLPattern(f.URL)

	data, _ := json.Marshal(f)
	_, err := kb.db.Exec(`
		INSERT OR IGNORE INTO known_findings (target_id, program_id, url, url_pattern, check_name, severity)
		VALUES (?, ?, ?, ?, ?, ?)
	`, targetID, programID, f.URL, pattern, f.CheckName, string(f.Severity))

	_ = data
	return err
}

func (kb *KnowledgeBase) UpdateStatus(targetID, url, checkName, status, feedback string) error {
	pattern := extractURLPattern(url)

	var query string
	var args []interface{}

	switch status {
	case "submitted":
		query = `UPDATE known_findings SET status = ?, submitted_at = ?, feedback = ? WHERE target_id = ? AND url_pattern = ? AND check_name = ?`
		args = []interface{}{status, time.Now(), feedback, targetID, pattern, checkName}
	case "accepted":
		query = `UPDATE known_findings SET status = ?, accepted_at = ?, feedback = ? WHERE target_id = ? AND url_pattern = ? AND check_name = ?`
		args = []interface{}{status, time.Now(), feedback, targetID, pattern, checkName}
	default:
		query = `UPDATE known_findings SET status = ?, feedback = ? WHERE target_id = ? AND url_pattern = ? AND check_name = ?`
		args = []interface{}{status, feedback, targetID, pattern, checkName}
	}

	_, err := kb.db.Exec(query, args...)
	return err
}

func (kb *KnowledgeBase) RecordAttackPattern(techStack, checkCategory string, success bool) error {
	_, err := kb.db.Exec(`
		INSERT INTO attack_patterns (tech_stack, check_category, success_count, total_count, success_rate, last_used)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(tech_stack, check_category) DO UPDATE SET
			success_count = success_count + ?,
			total_count = total_count + 1,
			success_rate = CAST(success_count + ? AS REAL) / (total_count + 1),
			last_used = ?
	`, techStack, checkCategory, boolToInt(success), 1, boolToFloat(success), time.Now(),
		boolToInt(success), boolToInt(success), time.Now())

	return err
}

func (kb *KnowledgeBase) GetTopPatterns(techStack string, limit int) ([]AttackPattern, error) {
	rows, err := kb.db.Query(`
		SELECT id, tech_stack, check_category, success_count, total_count, success_rate, last_used
		FROM attack_patterns
		WHERE tech_stack = ?
		ORDER BY success_rate DESC, total_count DESC
		LIMIT ?
	`, techStack, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var patterns []AttackPattern
	for rows.Next() {
		var p AttackPattern
		err := rows.Scan(&p.ID, &p.TechStack, &p.CheckCategory, &p.SuccessCount, &p.TotalCount, &p.SuccessRate, &p.LastUsed)
		if err != nil {
			continue
		}
		patterns = append(patterns, p)
	}

	return patterns, nil
}

func (kb *KnowledgeBase) GetDuplicateStats(programID string) (total, duplicates int, err error) {
	err = kb.db.QueryRow(`
		SELECT COUNT(*), COUNT(CASE WHEN status = 'duplicate' THEN 1 END)
		FROM known_findings WHERE program_id = ?
	`, programID).Scan(&total, &duplicates)
	return
}

func (kb *KnowledgeBase) Close() error {
	if kb.db != nil {
		return kb.db.Close()
	}
	return nil
}

func extractURLPattern(url string) string {
	if len(url) > 100 {
		return url[:100]
	}
	return url
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func boolToFloat(b bool) float64 {
	if b {
		return 1.0
	}
	return 0.0
}
