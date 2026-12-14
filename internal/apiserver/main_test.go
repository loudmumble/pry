package apiserver

import (
	"os"
	"testing"
)

// TestMain points HOME at a temporary directory so the tests never touch the
// real ~/.pry tracker, history or CA.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "pry-apiserver-test")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", dir)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
