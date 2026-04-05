package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- CharSubstitution Generator Tests ---

func TestCharSubstitutionGeneratorPerCharVariants(t *testing.T) {
	subs := map[rune]rune{'a': '@', 'e': '3'}
	g := NewCharSubstitutionGenerator([]string{"apple"}, subs)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	// "apple" has 'a' at pos 0, 'e' at pos 4
	// Expected: original, variant with pos-0 substituted, variant with pos-4 substituted
	if len(results) != 3 {
		t.Fatalf("expected 3 variants (original + 2 per-char), got %d: %v", len(results), results)
	}
	if results[0] != "apple" {
		t.Errorf("first should be original 'apple', got %q", results[0])
	}
	if results[1] != "@pple" {
		t.Errorf("second should be '@pple', got %q", results[1])
	}
	if results[2] != "appl3" {
		t.Errorf("third should be 'appl3', got %q", results[2])
	}
}

func TestCharSubstitutionGeneratorMultipleOccurrences(t *testing.T) {
	subs := map[rune]rune{'a': '@'}
	g := NewCharSubstitutionGenerator([]string{"banana"}, subs)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	// "banana" has 'a' at positions 1, 3, 5
	// Expected: original + 3 per-char variants
	if len(results) != 4 {
		t.Fatalf("expected 4 variants, got %d: %v", len(results), results)
	}
	if results[1] != "b@nana" {
		t.Errorf("expected 'b@nana', got %q", results[1])
	}
	if results[2] != "ban@na" {
		t.Errorf("expected 'ban@na', got %q", results[2])
	}
	if results[3] != "banan@" {
		t.Errorf("expected 'banan@', got %q", results[3])
	}
}

func TestCharSubstitutionGeneratorNoMatch(t *testing.T) {
	subs := map[rune]rune{'x': 'y'}
	g := NewCharSubstitutionGenerator([]string{"hello"}, subs)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	// No substitutable chars, only original
	if len(results) != 1 {
		t.Fatalf("expected 1 (original only), got %d: %v", len(results), results)
	}
}

func TestCharSubstitutionGeneratorReset(t *testing.T) {
	subs := map[rune]rune{'a': '@'}
	g := NewCharSubstitutionGenerator([]string{"a"}, subs)

	v, ok := g.Next()
	if !ok || v != "a" {
		t.Fatalf("expected 'a', got %q", v)
	}
	v, ok = g.Next()
	if !ok || v != "@" {
		t.Fatalf("expected '@', got %q", v)
	}
	_, ok = g.Next()
	if ok {
		t.Error("expected exhausted")
	}

	g.Reset()
	v, ok = g.Next()
	if !ok || v != "a" {
		t.Errorf("after reset expected 'a', got %q", v)
	}
}

// --- CaseModification Generator Tests ---

func TestCaseModificationGeneratorAllModes(t *testing.T) {
	g := NewCaseModificationGenerator([]string{"Hello World"}, "all")

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 4 {
		t.Fatalf("expected 4 variants (lower, upper, proper, toggle), got %d: %v", len(results), results)
	}
	if results[0] != "hello world" {
		t.Errorf("lower: expected 'hello world', got %q", results[0])
	}
	if results[1] != "HELLO WORLD" {
		t.Errorf("upper: expected 'HELLO WORLD', got %q", results[1])
	}
	if results[2] != "Hello World" {
		t.Errorf("proper: expected 'Hello World', got %q", results[2])
	}
	if results[3] != "hELLO wORLD" {
		t.Errorf("toggle: expected 'hELLO wORLD', got %q", results[3])
	}
}

func TestCaseModificationGeneratorDefaultIsAll(t *testing.T) {
	g := NewCaseModificationGenerator([]string{"test"}, "")

	count := 0
	for {
		_, ok := g.Next()
		if !ok {
			break
		}
		count++
	}

	if count != 4 {
		t.Errorf("default mode should produce 4 variants (all), got %d", count)
	}
}

func TestCaseModificationGeneratorSingleMode(t *testing.T) {
	g := NewCaseModificationGenerator([]string{"Test"}, "upper")

	v, ok := g.Next()
	if !ok || v != "TEST" {
		t.Errorf("expected 'TEST', got %q", v)
	}
	_, ok = g.Next()
	if ok {
		t.Error("expected exhausted after single mode")
	}
}

func TestCaseModificationGeneratorReset(t *testing.T) {
	g := NewCaseModificationGenerator([]string{"Hi"}, "upper")

	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}

	g.Reset()
	v, ok := g.Next()
	if !ok || v != "HI" {
		t.Errorf("after reset expected 'HI', got %q", v)
	}
}

// --- RuntimeFile Generator Tests ---

func TestRuntimeFileGenerator(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.txt")
	os.WriteFile(path, []byte("line1\nline2\nline3\n"), 0600)

	g := NewRuntimeFileGenerator(path)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 lines, got %d: %v", len(results), results)
	}
	if results[0] != "line1" || results[2] != "line3" {
		t.Errorf("unexpected content: %v", results)
	}
}

func TestRuntimeFileGeneratorMissingFile(t *testing.T) {
	g := NewRuntimeFileGenerator("/nonexistent/file.txt")

	_, ok := g.Next()
	if ok {
		t.Error("expected false for missing file")
	}
}

func TestRuntimeFileGeneratorReset(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "payloads.txt")
	os.WriteFile(path, []byte("alpha\nbeta\n"), 0600)

	g := NewRuntimeFileGenerator(path)
	g.Next()
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}

	g.Reset()
	v, ok := g.Next()
	if !ok || v != "alpha" {
		t.Errorf("after reset expected 'alpha', got %q", v)
	}
}

// --- CharacterFrobber Generator Tests ---

func TestCharacterFrobberGenerator(t *testing.T) {
	g := NewCharacterFrobberGenerator("ABC")

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 variants (one per byte), got %d: %v", len(results), results)
	}
	// pos 0: 'A'+1='B', rest unchanged
	if results[0] != "BBC" {
		t.Errorf("pos 0: expected 'BBC', got %q", results[0])
	}
	// pos 1: 'B'+1='C', rest unchanged
	if results[1] != "ACC" {
		t.Errorf("pos 1: expected 'ACC', got %q", results[1])
	}
	// pos 2: 'C'+1='D', rest unchanged
	if results[2] != "ABD" {
		t.Errorf("pos 2: expected 'ABD', got %q", results[2])
	}
}

func TestCharacterFrobberGeneratorEmpty(t *testing.T) {
	g := NewCharacterFrobberGenerator("")
	_, ok := g.Next()
	if ok {
		t.Error("expected false for empty string")
	}
}

func TestCharacterFrobberGeneratorReset(t *testing.T) {
	g := NewCharacterFrobberGenerator("XY")
	g.Next()
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}

	g.Reset()
	v, ok := g.Next()
	if !ok || v != "YY" {
		t.Errorf("after reset expected 'YY', got %q", v)
	}
}

// --- BitFlipper Generator Tests ---

func TestBitFlipperGeneratorASCII(t *testing.T) {
	g := NewBitFlipperGenerator("A", false) // 'A' = 0x41 = 01000001

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 8 {
		t.Fatalf("expected 8 variants (8 bits per byte), got %d", len(results))
	}
	// Bit 7 (MSB) flip: 0x41 ^ 0x80 = 0xC1
	if results[0] != "\xc1" {
		t.Errorf("bit 7 flip: expected 0xC1, got %x", results[0])
	}
}

func TestBitFlipperGeneratorHex(t *testing.T) {
	g := NewBitFlipperGenerator("ff", true) // 0xFF = 11111111

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 8 {
		t.Fatalf("expected 8 variants, got %d", len(results))
	}
	// Bit 7 flip: 0xFF ^ 0x80 = 0x7F
	if results[0] != "7f" {
		t.Errorf("bit 7 flip: expected '7f', got %q", results[0])
	}
}

func TestBitFlipperGeneratorReset(t *testing.T) {
	g := NewBitFlipperGenerator("A", false)
	g.Next()
	g.Reset()
	v, ok := g.Next()
	if !ok {
		t.Error("expected ok after reset")
	}
	if v != "\xc1" {
		t.Errorf("after reset, expected bit-7 flip, got %x", v)
	}
}

// --- CustomIterator Generator Tests ---

func TestCustomIteratorGenerator(t *testing.T) {
	positions := [][]string{
		{"a", "b"},
		{"1", "2"},
	}
	seps := []string{":"}
	g := NewCustomIteratorGenerator(positions, seps)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	// Cartesian product: a:1, a:2, b:1, b:2
	expected := []string{"a:1", "a:2", "b:1", "b:2"}
	if len(results) != len(expected) {
		t.Fatalf("expected %d results, got %d: %v", len(expected), len(results), results)
	}
	for i, e := range expected {
		if results[i] != e {
			t.Errorf("index %d: expected %q, got %q", i, e, results[i])
		}
	}
}

func TestCustomIteratorGeneratorSinglePosition(t *testing.T) {
	g := NewCustomIteratorGenerator([][]string{{"x", "y", "z"}}, nil)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
}

func TestCustomIteratorGeneratorEmpty(t *testing.T) {
	g := NewCustomIteratorGenerator(nil, nil)
	_, ok := g.Next()
	if ok {
		t.Error("expected false for empty positions")
	}
}

func TestCustomIteratorGeneratorReset(t *testing.T) {
	g := NewCustomIteratorGenerator([][]string{{"a"}}, nil)
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok := g.Next()
	if !ok || v != "a" {
		t.Errorf("after reset expected 'a', got %q", v)
	}
}

// --- ECBBlockShuffler Generator Tests ---

func TestECBBlockShufflerGenerator(t *testing.T) {
	// 2 blocks of 4 bytes each = 8 bytes hex = 16 hex chars
	// Block1=01020304, Block2=05060708
	hex := "0102030405060708"
	g := NewECBBlockShufflerGenerator(hex, 4)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	// 2 blocks -> 2! = 2 permutations
	if len(results) != 2 {
		t.Fatalf("expected 2 permutations, got %d: %v", len(results), results)
	}
	// Original order and reversed order
	if results[0] != "0102030405060708" {
		t.Errorf("first permutation should be original order, got %q", results[0])
	}
	if results[1] != "0506070801020304" {
		t.Errorf("second permutation should be reversed, got %q", results[1])
	}
}

func TestECBBlockShufflerGeneratorSingleBlock(t *testing.T) {
	g := NewECBBlockShufflerGenerator("0102030405060708", 8)
	// Single block, no permutations possible
	_, ok := g.Next()
	if ok {
		t.Error("expected false for single block")
	}
}

func TestECBBlockShufflerGeneratorInvalidHex(t *testing.T) {
	g := NewECBBlockShufflerGenerator("zzzz", 2)
	_, ok := g.Next()
	if ok {
		t.Error("expected false for invalid hex")
	}
}

func TestECBBlockShufflerGeneratorReset(t *testing.T) {
	g := NewECBBlockShufflerGenerator("0102030405060708", 4)
	g.Next()
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok := g.Next()
	if !ok || v != "0102030405060708" {
		t.Errorf("after reset expected original order, got %q", v)
	}
}

// --- ExtensionGenerated Generator Tests ---

func TestExtensionGeneratedGenerator(t *testing.T) {
	g := NewExtensionGeneratedGenerator([]string{"ext1", "ext2", "ext3"})

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3, got %d", len(results))
	}
	if results[0] != "ext1" || results[2] != "ext3" {
		t.Errorf("unexpected: %v", results)
	}
}

func TestExtensionGeneratedGeneratorEmpty(t *testing.T) {
	g := NewExtensionGeneratedGenerator(nil)
	_, ok := g.Next()
	if ok {
		t.Error("expected false for empty list")
	}
}

func TestExtensionGeneratedGeneratorReset(t *testing.T) {
	g := NewExtensionGeneratedGenerator([]string{"x"})
	g.Next()
	_, ok := g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok := g.Next()
	if !ok || v != "x" {
		t.Errorf("after reset expected 'x', got %q", v)
	}
}

// --- CopyOtherPayload Generator Tests ---

func TestCopyOtherPayloadGenerator(t *testing.T) {
	source := NewNumberGenerator(1, 3, 1, "decimal", 0)
	g := NewCopyOtherPayloadGenerator(source)

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	expected := []string{"1", "2", "3"}
	if len(results) != len(expected) {
		t.Fatalf("expected %d, got %d: %v", len(expected), len(results), results)
	}
	for i, e := range expected {
		if results[i] != e {
			t.Errorf("index %d: expected %q, got %q", i, e, results[i])
		}
	}
}

func TestCopyOtherPayloadGeneratorNilSource(t *testing.T) {
	g := NewCopyOtherPayloadGenerator(nil)
	_, ok := g.Next()
	if ok {
		t.Error("expected false for nil source")
	}
}

func TestCopyOtherPayloadGeneratorReset(t *testing.T) {
	source := NewNumberGenerator(10, 10, 1, "decimal", 0)
	g := NewCopyOtherPayloadGenerator(source)

	v, ok := g.Next()
	if !ok || v != "10" {
		t.Fatalf("expected '10', got %q", v)
	}
	_, ok = g.Next()
	if ok {
		t.Error("expected exhausted")
	}
	g.Reset()
	v, ok = g.Next()
	if !ok || v != "10" {
		t.Errorf("after reset expected '10', got %q", v)
	}
}

// --- IllegalUnicode Generator Tests ---

func TestIllegalUnicodeGenerator(t *testing.T) {
	g := NewIllegalUnicodeGenerator([]string{"<script>"})

	var results []string
	for {
		v, ok := g.Next()
		if !ok {
			break
		}
		results = append(results, v)
	}

	// Each payload produces 5 variants: original, overlong2, overlong3, utf7, double-url-encoded
	if len(results) != 5 {
		t.Fatalf("expected 5 variants, got %d", len(results))
	}
	if results[0] != "<script>" {
		t.Errorf("first should be original, got %q", results[0])
	}
	// Double URL encoded should contain %25
	if !strings.Contains(results[4], "%25") {
		t.Errorf("double URL encoded should contain '%%25', got %q", results[4])
	}
	// Overlong 2-byte variant should differ from original (non-ASCII bytes)
	if results[1] == results[0] {
		t.Errorf("overlong 2-byte variant should differ from original")
	}
}

func TestIllegalUnicodeGeneratorMultiPayloads(t *testing.T) {
	g := NewIllegalUnicodeGenerator([]string{"a", "b"})

	count := 0
	for {
		_, ok := g.Next()
		if !ok {
			break
		}
		count++
	}

	// 2 payloads * 5 variants each = 10
	if count != 10 {
		t.Errorf("expected 10 variants, got %d", count)
	}
}

func TestIllegalUnicodeGeneratorReset(t *testing.T) {
	g := NewIllegalUnicodeGenerator([]string{"x"})
	for {
		_, ok := g.Next()
		if !ok {
			break
		}
	}
	g.Reset()
	v, ok := g.Next()
	if !ok || v != "x" {
		t.Errorf("after reset expected 'x', got %q", v)
	}
}
