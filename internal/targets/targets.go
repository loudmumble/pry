// Package targets manages bug bounty program targets, scope enforcement,
// authentication profiles, and Docker-based isolated testing environments.
package targets

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers "sqlite" driver
)

// TargetType identifies the kind of target.
type TargetType string

const (
	TargetWeb    TargetType = "web"    // Live web application
	TargetAPI    TargetType = "api"    // API endpoint
	TargetMobile TargetType = "mobile" // Mobile app backend
	TargetSource TargetType = "source" // Source code (calls Phantom)
	TargetDocker TargetType = "docker" // Docker image to spin up
)

// Target represents a bug bounty program target.
type Target struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Type        TargetType    `json:"type"`
	URLs        []string      `json:"urls"`
	Scope       ScopeConfig   `json:"scope"`
	Auth        []AuthProfile `json:"auth,omitempty"`
	Platform    PlatformInfo  `json:"platform"`
	DockerImage string        `json:"docker_image,omitempty"`
	SourcePath  string        `json:"source_path,omitempty"`
	Notes       string        `json:"notes,omitempty"`
	Tags        []string      `json:"tags,omitempty"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

// ScopeConfig defines what is in-scope and out-of-scope for testing.
type ScopeConfig struct {
	InScope    []string `json:"in_scope"`     // Regex patterns for in-scope URLs/domains
	OutOfScope []string `json:"out_of_scope"` // Regex patterns for exclusions
	AssetTypes []string `json:"asset_types"`  // "web", "api", "mobile"
	Rules      string   `json:"rules"`        // Free-text program rules
}

// IsInScope returns true if the given URL matches in-scope patterns and
// does not match any out-of-scope patterns.
func (s *ScopeConfig) IsInScope(url string) bool {
	// No in-scope patterns means nothing is excluded by inclusion — but the
	// out-of-scope patterns below still apply. (They used to be skipped
	// entirely for targets that only listed exclusions.)
	if len(s.InScope) > 0 {
		inScope := false
		for _, pattern := range s.InScope {
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue
			}
			if re.MatchString(url) {
				inScope = true
				break
			}
		}
		if !inScope {
			return false
		}
	}

	for _, pattern := range s.OutOfScope {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		if re.MatchString(url) {
			return false
		}
	}
	return true
}

// AuthProfile holds authentication credentials for a target.
type AuthProfile struct {
	Name     string            `json:"name"`
	Type     string            `json:"type"` // "bearer", "cookie", "basic", "oauth2", "api_key", "custom"
	Headers  map[string]string `json:"headers,omitempty"`
	Cookies  map[string]string `json:"cookies,omitempty"`
	LoginURL string            `json:"login_url,omitempty"`
	Username string            `json:"username,omitempty"`
	Password string            `json:"password,omitempty"`
	Token    string            `json:"token,omitempty"`
}

// PlatformInfo links a target to a bug bounty platform program.
type PlatformInfo struct {
	Platform   string `json:"platform"`    // "hackerone", "bugcrowd", "hackenproof", "custom"
	ProgramID  string `json:"program_id"`  // Program slug or ID
	ProgramURL string `json:"program_url"` // Direct link to program page
	PolicyURL  string `json:"policy_url"`  // Link to disclosure policy
}

// TargetStore manages targets in a SQLite database.
type TargetStore struct {
	db *sql.DB
}

// OpenStore opens or creates a target store at the given path.
func OpenStore(dbPath string) (*TargetStore, error) {
	os.MkdirAll(filepath.Dir(dbPath), 0755)
	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open target store: %w", err)
	}
	if err := createSchema(db); err != nil {
		db.Close()
		return nil, err
	}
	return &TargetStore{db: db}, nil
}

// Close closes the store.
func (s *TargetStore) Close() error { return s.db.Close() }

func createSchema(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS targets (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		type TEXT NOT NULL DEFAULT 'web',
		urls TEXT NOT NULL DEFAULT '[]',
		scope TEXT NOT NULL DEFAULT '{}',
		auth TEXT NOT NULL DEFAULT '[]',
		platform TEXT NOT NULL DEFAULT '{}',
		docker_image TEXT DEFAULT '',
		source_path TEXT DEFAULT '',
		notes TEXT DEFAULT '',
		tags TEXT DEFAULT '[]',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`)
	return err
}

// Add inserts a new target.
func (s *TargetStore) Add(t Target) error {
	if t.ID == "" {
		t.ID = generateTargetID(t.Name)
	}
	now := time.Now()
	t.CreatedAt = now
	t.UpdatedAt = now

	urlsJSON, _ := json.Marshal(t.URLs)
	scopeJSON, _ := json.Marshal(t.Scope)
	authJSON, _ := json.Marshal(t.Auth)
	platformJSON, _ := json.Marshal(t.Platform)
	tagsJSON, _ := json.Marshal(t.Tags)

	_, err := s.db.Exec(
		`INSERT INTO targets (id, name, type, urls, scope, auth, platform, docker_image, source_path, notes, tags, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, string(t.Type), string(urlsJSON), string(scopeJSON),
		string(authJSON), string(platformJSON), t.DockerImage, t.SourcePath,
		t.Notes, string(tagsJSON), t.CreatedAt, t.UpdatedAt,
	)
	return err
}

// Get retrieves a target by ID.
func (s *TargetStore) Get(id string) (*Target, error) {
	row := s.db.QueryRow(`SELECT id, name, type, urls, scope, auth, platform, docker_image, source_path, notes, tags, created_at, updated_at FROM targets WHERE id = ?`, id)
	return scanTarget(row)
}

// List returns all targets.
func (s *TargetStore) List() ([]Target, error) {
	rows, err := s.db.Query(`SELECT id, name, type, urls, scope, auth, platform, docker_image, source_path, notes, tags, created_at, updated_at FROM targets ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var targets []Target
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			continue
		}
		targets = append(targets, *t)
	}
	return targets, nil
}

// Delete removes a target.
func (s *TargetStore) Delete(id string) error {
	_, err := s.db.Exec(`DELETE FROM targets WHERE id = ?`, id)
	return err
}

// Update replaces a target's data.
func (s *TargetStore) Update(t Target) error {
	t.UpdatedAt = time.Now()
	urlsJSON, _ := json.Marshal(t.URLs)
	scopeJSON, _ := json.Marshal(t.Scope)
	authJSON, _ := json.Marshal(t.Auth)
	platformJSON, _ := json.Marshal(t.Platform)
	tagsJSON, _ := json.Marshal(t.Tags)

	_, err := s.db.Exec(
		`UPDATE targets SET name=?, type=?, urls=?, scope=?, auth=?, platform=?, docker_image=?, source_path=?, notes=?, tags=?, updated_at=? WHERE id=?`,
		t.Name, string(t.Type), string(urlsJSON), string(scopeJSON),
		string(authJSON), string(platformJSON), t.DockerImage, t.SourcePath,
		t.Notes, string(tagsJSON), t.UpdatedAt, t.ID,
	)
	return err
}

type scannable interface {
	Scan(dest ...interface{}) error
}

func scanTarget(row scannable) (*Target, error) {
	var t Target
	var urls, scope, auth, platform, tags string
	err := row.Scan(&t.ID, &t.Name, &t.Type, &urls, &scope, &auth, &platform,
		&t.DockerImage, &t.SourcePath, &t.Notes, &tags, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, err
	}
	json.Unmarshal([]byte(urls), &t.URLs)
	json.Unmarshal([]byte(scope), &t.Scope)
	json.Unmarshal([]byte(auth), &t.Auth)
	json.Unmarshal([]byte(platform), &t.Platform)
	json.Unmarshal([]byte(tags), &t.Tags)
	return &t, nil
}

func generateTargetID(name string) string {
	slug := strings.ToLower(strings.ReplaceAll(name, " ", "-"))
	slug = regexp.MustCompile(`[^a-z0-9-]`).ReplaceAllString(slug, "")
	if len(slug) > 30 {
		slug = slug[:30]
	}
	return fmt.Sprintf("%s-%d", slug, time.Now().Unix()%100000)
}

// ExportAll returns all targets as JSON.
func (s *TargetStore) ExportAll() ([]byte, error) {
	targets, err := s.List()
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(targets, "", "  ")
}

// ImportJSON imports targets from JSON data.
func (s *TargetStore) ImportJSON(data []byte) (int, error) {
	var targets []Target
	if err := json.Unmarshal(data, &targets); err != nil {
		return 0, err
	}
	count := 0
	for _, t := range targets {
		if err := s.Add(t); err == nil {
			count++
		}
	}
	return count, nil
}

// FindByPlatform returns targets for a specific platform and program.
func (s *TargetStore) FindByPlatform(platform, programID string) ([]Target, error) {
	targets, err := s.List()
	if err != nil {
		return nil, err
	}
	var matches []Target
	for _, t := range targets {
		if t.Platform.Platform == platform && (programID == "" || t.Platform.ProgramID == programID) {
			matches = append(matches, t)
		}
	}
	return matches, nil
}
