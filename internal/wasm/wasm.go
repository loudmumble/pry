// Package wasm provides WebAssembly binary analysis for vulnerability discovery.
// Parses WASM binary format, extracts strings, maps imports/exports, and
// identifies potential security issues in the JS↔WASM bridge.
package wasm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// WASMAnalysis holds the full analysis results for a WASM binary.
type WASMAnalysis struct {
	Valid       bool          `json:"valid"`
	Version     uint32        `json:"version"`
	Imports     []WASMImport  `json:"imports"`
	Exports     []WASMExport  `json:"exports"`
	Strings     []string      `json:"strings"`
	Functions   int           `json:"functions"`
	Memory      *MemoryInfo   `json:"memory,omitempty"`
	Sections    []SectionInfo `json:"sections"`
	Findings    []WASMFinding `json:"findings"`
}

// WASMImport represents an imported function/global/memory/table.
type WASMImport struct {
	Module string `json:"module"`
	Name   string `json:"name"`
	Kind   string `json:"kind"` // "function", "table", "memory", "global"
}

// WASMExport represents an exported function/global/memory/table.
type WASMExport struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Index uint32 `json:"index"`
}

// MemoryInfo describes the linear memory configuration.
type MemoryInfo struct {
	InitialPages uint32 `json:"initial_pages"` // 64KB per page
	MaxPages     uint32 `json:"max_pages,omitempty"`
	HasMax       bool   `json:"has_max"`
}

// SectionInfo describes a WASM section.
type SectionInfo struct {
	ID   byte   `json:"id"`
	Name string `json:"name"`
	Size uint32 `json:"size"`
}

// WASMFinding is a potential security issue found in the WASM binary.
type WASMFinding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Evidence    string `json:"evidence"`
}

// WASM section IDs
const (
	sectionCustom   byte = 0
	sectionType     byte = 1
	sectionImport   byte = 2
	sectionFunction byte = 3
	sectionTable    byte = 4
	sectionMemory   byte = 5
	sectionGlobal   byte = 6
	sectionExport   byte = 7
	sectionStart    byte = 8
	sectionElement  byte = 9
	sectionCode     byte = 10
	sectionData     byte = 11
)

var sectionNames = map[byte]string{
	0: "custom", 1: "type", 2: "import", 3: "function", 4: "table",
	5: "memory", 6: "global", 7: "export", 8: "start", 9: "element",
	10: "code", 11: "data",
}

// Analyzer performs WASM binary analysis.
type Analyzer struct{}

// NewAnalyzer creates a new WASM analyzer.
func NewAnalyzer() *Analyzer { return &Analyzer{} }

// Analyze performs full analysis on a WASM binary.
func (a *Analyzer) Analyze(wasmBytes []byte) (*WASMAnalysis, error) {
	r := bytes.NewReader(wasmBytes)
	result := &WASMAnalysis{}

	// Read magic number and version
	magic := make([]byte, 4)
	if _, err := io.ReadFull(r, magic); err != nil {
		return nil, fmt.Errorf("read magic: %w", err)
	}
	if !bytes.Equal(magic, []byte{0x00, 0x61, 0x73, 0x6d}) {
		return nil, fmt.Errorf("not a WASM binary (magic: %x)", magic)
	}
	result.Valid = true

	if err := binary.Read(r, binary.LittleEndian, &result.Version); err != nil {
		return nil, fmt.Errorf("read version: %w", err)
	}

	// Parse sections
	for {
		sectionID, err := r.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}

		size, err := readLEB128(r)
		if err != nil {
			break
		}

		name := sectionNames[sectionID]
		if name == "" {
			name = fmt.Sprintf("unknown(%d)", sectionID)
		}
		result.Sections = append(result.Sections, SectionInfo{
			ID: sectionID, Name: name, Size: size,
		})

		sectionData := make([]byte, size)
		if _, err := io.ReadFull(r, sectionData); err != nil {
			break
		}

		switch sectionID {
		case sectionImport:
			result.Imports = parseImports(sectionData)
		case sectionExport:
			result.Exports = parseExports(sectionData)
		case sectionMemory:
			result.Memory = parseMemory(sectionData)
		case sectionFunction:
			result.Functions = countFunctions(sectionData)
		}
	}

	// Extract strings from the entire binary
	result.Strings = extractStrings(wasmBytes, 4)

	// Run security checks
	result.Findings = a.findSecurityIssues(result)

	return result, nil
}

// ExtractStrings returns printable strings from a WASM binary.
func (a *Analyzer) ExtractStrings(wasmBytes []byte) []string {
	return extractStrings(wasmBytes, 4)
}

// MapImports returns all imports from a WASM binary.
func (a *Analyzer) MapImports(wasmBytes []byte) []WASMImport {
	analysis, err := a.Analyze(wasmBytes)
	if err != nil {
		return nil
	}
	return analysis.Imports
}

// MapExports returns all exports from a WASM binary.
func (a *Analyzer) MapExports(wasmBytes []byte) []WASMExport {
	analysis, err := a.Analyze(wasmBytes)
	if err != nil {
		return nil
	}
	return analysis.Exports
}

func (a *Analyzer) findSecurityIssues(analysis *WASMAnalysis) []WASMFinding {
	var findings []WASMFinding

	// Check for dangerous imports
	dangerousImports := map[string]string{
		"eval":               "Arbitrary code execution via eval()",
		"Function":           "Dynamic function creation",
		"__wbg_new_":         "Potential object creation from WASM",
		"__wbindgen_throw":   "Error handling that may leak info",
		"fetch":              "HTTP requests from WASM",
		"XMLHttpRequest":     "HTTP requests from WASM",
		"crypto":             "Cryptographic operations",
		"localStorage":       "Client-side storage access",
		"document":           "DOM manipulation",
		"innerHTML":          "Potential XSS via innerHTML",
	}

	for _, imp := range analysis.Imports {
		for pattern, desc := range dangerousImports {
			if strings.Contains(imp.Name, pattern) {
				findings = append(findings, WASMFinding{
					Title:       fmt.Sprintf("Dangerous Import: %s.%s", imp.Module, imp.Name),
					Severity:    "medium",
					Description: desc,
					Evidence:    fmt.Sprintf("Import: %s.%s (kind: %s)", imp.Module, imp.Name, imp.Kind),
				})
			}
		}
	}

	// Check for unbounded memory
	if analysis.Memory != nil && !analysis.Memory.HasMax {
		findings = append(findings, WASMFinding{
			Title:       "Unbounded Linear Memory",
			Severity:    "low",
			Description: "WASM module has no maximum memory limit, potential for memory exhaustion DoS",
			Evidence:    fmt.Sprintf("Initial: %d pages (%.1f MB), max: unlimited", analysis.Memory.InitialPages, float64(analysis.Memory.InitialPages)*64/1024),
		})
	}

	// Check strings for sensitive patterns
	sensitivePatterns := []struct {
		pattern string
		desc    string
	}{
		{"password", "Password string in WASM binary"},
		{"secret", "Secret string in WASM binary"},
		{"api_key", "API key reference in WASM binary"},
		{"apikey", "API key reference in WASM binary"},
		{"token", "Token reference in WASM binary"},
		{"private_key", "Private key reference in WASM binary"},
		{"aws_", "AWS credential reference in WASM binary"},
		{"BEGIN RSA", "RSA key material in WASM binary"},
		{"BEGIN PRIVATE", "Private key material in WASM binary"},
	}

	for _, s := range analysis.Strings {
		lower := strings.ToLower(s)
		for _, sp := range sensitivePatterns {
			if strings.Contains(lower, sp.pattern) {
				findings = append(findings, WASMFinding{
					Title:       sp.desc,
					Severity:    "high",
					Description: fmt.Sprintf("Found string containing %q in WASM binary", sp.pattern),
					Evidence:    s,
				})
				break
			}
		}
	}

	return findings
}

// LEB128 unsigned reader
func readLEB128(r io.ByteReader) (uint32, error) {
	var result uint32
	var shift uint
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		result |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
	}
	return result, nil
}

func parseImports(data []byte) []WASMImport {
	r := bytes.NewReader(data)
	count, _ := readLEB128(r)
	imports := make([]WASMImport, 0, count)

	for i := uint32(0); i < count; i++ {
		modLen, _ := readLEB128(r)
		mod := make([]byte, modLen)
		r.Read(mod)

		nameLen, _ := readLEB128(r)
		name := make([]byte, nameLen)
		r.Read(name)

		kind, _ := r.ReadByte()
		kindStr := "unknown"
		switch kind {
		case 0:
			kindStr = "function"
			readLEB128(r) // type index
		case 1:
			kindStr = "table"
			r.ReadByte() // elem type
			readLEB128(r) // limits flag
			readLEB128(r) // min
		case 2:
			kindStr = "memory"
			readLEB128(r) // limits flag
			readLEB128(r) // min
		case 3:
			kindStr = "global"
			r.ReadByte() // value type
			r.ReadByte() // mutability
		}

		imports = append(imports, WASMImport{
			Module: string(mod),
			Name:   string(name),
			Kind:   kindStr,
		})
	}
	return imports
}

func parseExports(data []byte) []WASMExport {
	r := bytes.NewReader(data)
	count, _ := readLEB128(r)
	exports := make([]WASMExport, 0, count)

	for i := uint32(0); i < count; i++ {
		nameLen, _ := readLEB128(r)
		name := make([]byte, nameLen)
		r.Read(name)

		kind, _ := r.ReadByte()
		index, _ := readLEB128(r)

		kindStr := "unknown"
		switch kind {
		case 0:
			kindStr = "function"
		case 1:
			kindStr = "table"
		case 2:
			kindStr = "memory"
		case 3:
			kindStr = "global"
		}

		exports = append(exports, WASMExport{
			Name:  string(name),
			Kind:  kindStr,
			Index: index,
		})
	}
	return exports
}

func parseMemory(data []byte) *MemoryInfo {
	r := bytes.NewReader(data)
	readLEB128(r) // count (always 1 in MVP)
	flags, _ := r.ReadByte()
	min, _ := readLEB128(r)

	mem := &MemoryInfo{InitialPages: min}
	if flags&1 != 0 {
		max, _ := readLEB128(r)
		mem.MaxPages = max
		mem.HasMax = true
	}
	return mem
}

func countFunctions(data []byte) int {
	r := bytes.NewReader(data)
	count, _ := readLEB128(r)
	return int(count)
}

func extractStrings(data []byte, minLen int) []string {
	var strings []string
	var current []byte

	for _, b := range data {
		if unicode.IsPrint(rune(b)) && b < 128 {
			current = append(current, b)
		} else {
			if len(current) >= minLen {
				strings = append(strings, string(current))
			}
			current = current[:0]
		}
	}
	if len(current) >= minLen {
		strings = append(strings, string(current))
	}

	// Deduplicate
	seen := make(map[string]bool)
	unique := make([]string, 0)
	for _, s := range strings {
		if !seen[s] {
			seen[s] = true
			unique = append(unique, s)
		}
	}
	return unique
}
