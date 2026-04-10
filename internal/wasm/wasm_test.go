package wasm

import (
	"testing"
)

// Minimal valid WASM binary: magic + version + empty type section
var minimalWASM = []byte{
	0x00, 0x61, 0x73, 0x6d, // magic: \0asm
	0x01, 0x00, 0x00, 0x00, // version: 1
}

func TestAnalyzeMinimalWASM(t *testing.T) {
	a := NewAnalyzer()
	result, err := a.Analyze(minimalWASM)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if !result.Valid {
		t.Error("expected valid WASM")
	}
	if result.Version != 1 {
		t.Errorf("expected version 1, got %d", result.Version)
	}
}

func TestAnalyzeInvalidBinary(t *testing.T) {
	a := NewAnalyzer()
	_, err := a.Analyze([]byte("not a wasm file"))
	if err == nil {
		t.Error("expected error for invalid binary")
	}
}

func TestAnalyzeEmptyInput(t *testing.T) {
	a := NewAnalyzer()
	_, err := a.Analyze(nil)
	if err == nil {
		t.Error("expected error for nil input")
	}
	_, err = a.Analyze([]byte{})
	if err == nil {
		t.Error("expected error for empty input")
	}
}

func TestExtractStrings(t *testing.T) {
	a := NewAnalyzer()
	data := []byte("hello\x00world\x00some longer string here\x00ab\x00")
	strings := a.ExtractStrings(data)

	found := make(map[string]bool)
	for _, s := range strings {
		found[s] = true
	}

	if !found["hello"] {
		t.Error("expected 'hello' in extracted strings")
	}
	if !found["world"] {
		t.Error("expected 'world' in extracted strings")
	}
	if !found["some longer string here"] {
		t.Error("expected 'some longer string here' in extracted strings")
	}
	// "ab" is only 2 chars, below minLen=4 default
	if found["ab"] {
		t.Error("'ab' should be below minLen threshold")
	}
}

// WASM binary with a memory section (no max)
var wasmWithMemory = []byte{
	0x00, 0x61, 0x73, 0x6d, // magic
	0x01, 0x00, 0x00, 0x00, // version
	0x05,                   // memory section ID
	0x03,                   // section size: 3 bytes
	0x01,                   // count: 1 memory
	0x00,                   // flags: no max
	0x01,                   // initial: 1 page
}

func TestAnalyzeMemorySection(t *testing.T) {
	a := NewAnalyzer()
	result, err := a.Analyze(wasmWithMemory)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if result.Memory == nil {
		t.Fatal("expected memory info")
	}
	if result.Memory.InitialPages != 1 {
		t.Errorf("expected 1 initial page, got %d", result.Memory.InitialPages)
	}
	if result.Memory.HasMax {
		t.Error("expected no max for this memory")
	}

	// Should flag unbounded memory as a finding
	hasUnbounded := false
	for _, f := range result.Findings {
		if f.Title == "Unbounded Linear Memory" {
			hasUnbounded = true
		}
	}
	if !hasUnbounded {
		t.Error("expected 'Unbounded Linear Memory' finding")
	}
}

func TestSecurityStringDetection(t *testing.T) {
	a := NewAnalyzer()
	// Build a fake WASM with embedded password string
	data := append([]byte{}, minimalWASM...)
	data = append(data, []byte("my_password_here_is_secret")...)

	result, err := a.Analyze(data)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	hasPasswordFinding := false
	for _, f := range result.Findings {
		if f.Severity == "high" {
			hasPasswordFinding = true
		}
	}
	if !hasPasswordFinding {
		t.Error("expected high-severity finding for password string in WASM")
	}
}
