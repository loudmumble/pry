package wasm

import (
	"strings"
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

func TestDisassembleMinimal(t *testing.T) {
	a := NewAnalyzer()
	// WASM with a simple function body: i32.const 42, return, end
	wasmWithCode := []byte{
		0x00, 0x61, 0x73, 0x6d, // magic
		0x01, 0x00, 0x00, 0x00, // version
		// Type section: (func (result i32))
		0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F,
		// Function section: 1 function, type 0
		0x03, 0x02, 0x01, 0x00,
		// Export section: export "answer" as func 0
		0x07, 0x0A, 0x01, 0x06, 0x61, 0x6E, 0x73, 0x77, 0x65, 0x72, 0x00, 0x00,
		// Code section: 1 body
		0x0A, 0x06, 0x01, // section, size, count
		0x04, // body size
		0x00, // 0 locals
		0x41, 0x2A, // i32.const 42
		0x0B, // end
	}

	result, err := a.Disassemble(wasmWithCode)
	if err != nil {
		t.Fatalf("disassemble: %v", err)
	}
	if len(result.Functions) != 1 {
		t.Fatalf("expected 1 function, got %d", len(result.Functions))
	}

	fn := result.Functions[0]
	if fn.Name != "answer" {
		t.Errorf("expected function name 'answer', got %q", fn.Name)
	}

	// Should have i32.const and end instructions
	foundConst := false
	foundEnd := false
	for _, instr := range fn.Instructions {
		if instr.Mnemonic == "i32.const" {
			foundConst = true
			if instr.Operands != "42" {
				t.Errorf("expected i32.const 42, got %s", instr.Operands)
			}
		}
		if instr.Mnemonic == "end" {
			foundEnd = true
		}
	}
	if !foundConst {
		t.Error("expected i32.const instruction")
	}
	if !foundEnd {
		t.Error("expected end instruction")
	}

	// Test WAT format output
	wat := result.FormatWAT()
	if !strings.Contains(wat, "answer") {
		t.Error("WAT output should contain function name 'answer'")
	}
	if !strings.Contains(wat, "i32.const 42") {
		t.Error("WAT output should contain 'i32.const 42'")
	}
}

func TestControlFlowGraph(t *testing.T) {
	// Create a function body with a branch
	fn := FunctionBody{
		Index: 0,
		Name:  "test_cfg",
		Instructions: []Instruction{
			{Offset: 0, Opcode: 0x20, Mnemonic: "local.get", Operands: "$0"},
			{Offset: 2, Opcode: 0x04, Mnemonic: "if", Operands: "void"},
			{Offset: 4, Opcode: 0x41, Mnemonic: "i32.const", Operands: "1"},
			{Offset: 6, Opcode: 0x05, Mnemonic: "else"},
			{Offset: 7, Opcode: 0x41, Mnemonic: "i32.const", Operands: "0"},
			{Offset: 9, Opcode: 0x0B, Mnemonic: "end"},
			{Offset: 10, Opcode: 0x0B, Mnemonic: "end"},
		},
	}

	cfg := BuildControlFlow(fn)
	if len(cfg.Blocks) < 2 {
		t.Errorf("expected at least 2 basic blocks, got %d", len(cfg.Blocks))
	}

	// Test DOT output
	dot := cfg.FormatDOT()
	if !strings.Contains(dot, "digraph") {
		t.Error("DOT output should contain 'digraph'")
	}
	if !strings.Contains(dot, "test_cfg") {
		t.Error("DOT output should contain function name")
	}
}

func TestFuzzInputGeneration(t *testing.T) {
	a := NewAnalyzer()
	// Same WASM with exported function
	wasmWithCode := []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F,
		0x03, 0x02, 0x01, 0x00,
		0x07, 0x0A, 0x01, 0x06, 0x61, 0x6E, 0x73, 0x77, 0x65, 0x72, 0x00, 0x00,
		0x0A, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2A, 0x0B,
	}

	result, err := a.GenerateFuzzInputs(wasmWithCode)
	if err != nil {
		t.Fatalf("fuzz: %v", err)
	}
	// Function has no parameters (result i32 only), so no fuzz inputs expected
	t.Logf("fuzz inputs: %d functions, %d findings", len(result.Inputs), len(result.Findings))
}

func TestJSBridgeAnalysis(t *testing.T) {
	a := NewAnalyzer()
	exports := []WASMExport{
		{Name: "process_input", Kind: "function", Index: 0},
		{Name: "encrypt", Kind: "function", Index: 1},
	}

	jsCode := `
		const input = document.getElementById("user-data").value;
		const result = instance.exports.process_input(input.length);
		const encrypted = wasm.exports.encrypt(data);
		fetch("/api/submit", { body: JSON.stringify(result) });
	`

	result := a.AnalyzeJSBridge(jsCode, exports)
	if len(result.JSCalls) < 2 {
		t.Errorf("expected at least 2 JS→WASM calls, got %d", len(result.JSCalls))
	}
	if len(result.DataFlows) == 0 {
		t.Log("note: data flow detection depends on line proximity")
	}
	t.Logf("bridge: %d calls, %d flows, %d findings", len(result.JSCalls), len(result.DataFlows), len(result.Findings))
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
