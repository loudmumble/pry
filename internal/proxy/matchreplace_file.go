package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// DefaultMatchReplacePath is where the GUI, the CLI proxy and the MCP server
// keep match/replace rules, so a rule made in one is used by the others.
func DefaultMatchReplacePath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pry", "match_replace.json")
}

// SaveFile writes every rule to path as JSON.
func (e *MatchReplaceEngine) SaveFile(path string) error {
	data, err := json.MarshalIndent(e.ListRules(), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// LoadFile adds the rules saved at path. A missing file is not an error. A
// rule the engine rejects (for example one saved with the old
// "request"/"response" targets, which never applied) is skipped and returned
// in skipped so the caller can report it.
func (e *MatchReplaceEngine) LoadFile(path string) (skipped []error, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rules []MatchReplaceRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, r := range rules {
		if _, err := e.AddRuleFull(r); err != nil {
			skipped = append(skipped, fmt.Errorf("rule %q: %w", r.Name, err))
		}
	}
	return skipped, nil
}
