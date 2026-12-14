package mcp

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps the tests away from the real ~/.pry rules file.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "pry-mcp-test")
	if err != nil {
		panic(err)
	}
	matchReplacePath = func() string { return filepath.Join(dir, "match_replace.json") }
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
