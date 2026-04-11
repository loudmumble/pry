package wasm

import (
	"bytes"
	"fmt"
	"strings"
)

// Instruction represents a decoded WASM instruction.
type Instruction struct {
	Offset   uint32 `json:"offset"`
	Opcode   byte   `json:"opcode"`
	Mnemonic string `json:"mnemonic"`
	Operands string `json:"operands,omitempty"`
	Raw      []byte `json:"raw,omitempty"`
}

// FunctionBody represents a decoded function with its instructions.
type FunctionBody struct {
	Index        int           `json:"index"`
	Name         string        `json:"name,omitempty"`
	Locals       []LocalDecl   `json:"locals"`
	Instructions []Instruction `json:"instructions"`
	Size         uint32        `json:"size"`
}

// LocalDecl represents a group of local variable declarations.
type LocalDecl struct {
	Count    uint32 `json:"count"`
	TypeName string `json:"type"`
	TypeByte byte   `json:"type_byte"`
}

// DisassemblyResult contains the full disassembly of a WASM module.
type DisassemblyResult struct {
	Functions []FunctionBody `json:"functions"`
	Findings  []WASMFinding  `json:"findings,omitempty"`
}

// WASM opcodes — covering the most common ~80 instructions
var opcodeNames = map[byte]string{
	// Control flow
	0x00: "unreachable", 0x01: "nop", 0x02: "block", 0x03: "loop",
	0x04: "if", 0x05: "else", 0x0B: "end", 0x0C: "br",
	0x0D: "br_if", 0x0E: "br_table", 0x0F: "return", 0x10: "call",
	0x11: "call_indirect",
	// Parametric
	0x1A: "drop", 0x1B: "select",
	// Variable access
	0x20: "local.get", 0x21: "local.set", 0x22: "local.tee",
	0x23: "global.get", 0x24: "global.set",
	// Memory
	0x28: "i32.load", 0x29: "i64.load", 0x2A: "f32.load", 0x2B: "f64.load",
	0x2C: "i32.load8_s", 0x2D: "i32.load8_u", 0x2E: "i32.load16_s", 0x2F: "i32.load16_u",
	0x30: "i64.load8_s", 0x31: "i64.load8_u", 0x32: "i64.load16_s", 0x33: "i64.load16_u",
	0x34: "i64.load32_s", 0x35: "i64.load32_u",
	0x36: "i32.store", 0x37: "i64.store", 0x38: "f32.store", 0x39: "f64.store",
	0x3A: "i32.store8", 0x3B: "i32.store16", 0x3C: "i64.store8", 0x3D: "i64.store16",
	0x3E: "i64.store32",
	0x3F: "memory.size", 0x40: "memory.grow",
	// Constants
	0x41: "i32.const", 0x42: "i64.const", 0x43: "f32.const", 0x44: "f64.const",
	// Comparison
	0x45: "i32.eqz", 0x46: "i32.eq", 0x47: "i32.ne",
	0x48: "i32.lt_s", 0x49: "i32.lt_u", 0x4A: "i32.gt_s", 0x4B: "i32.gt_u",
	0x4C: "i32.le_s", 0x4D: "i32.le_u", 0x4E: "i32.ge_s", 0x4F: "i32.ge_u",
	0x50: "i64.eqz", 0x51: "i64.eq", 0x52: "i64.ne",
	// Numeric
	0x67: "i32.clz", 0x68: "i32.ctz", 0x69: "i32.popcnt",
	0x6A: "i32.add", 0x6B: "i32.sub", 0x6C: "i32.mul",
	0x6D: "i32.div_s", 0x6E: "i32.div_u", 0x6F: "i32.rem_s", 0x70: "i32.rem_u",
	0x71: "i32.and", 0x72: "i32.or", 0x73: "i32.xor",
	0x74: "i32.shl", 0x75: "i32.shr_s", 0x76: "i32.shr_u",
	0x77: "i32.rotl", 0x78: "i32.rotr",
	0x79: "i64.clz", 0x7A: "i64.ctz", 0x7B: "i64.popcnt",
	0x7C: "i64.add", 0x7D: "i64.sub", 0x7E: "i64.mul",
	0x7F: "i64.div_s", 0x80: "i64.div_u", 0x81: "i64.rem_s", 0x82: "i64.rem_u",
	0x83: "i64.and", 0x84: "i64.or", 0x85: "i64.xor",
	// Float
	0x92: "f32.add", 0x93: "f32.sub", 0x94: "f32.mul", 0x95: "f32.div",
	0xA0: "f64.add", 0xA1: "f64.sub", 0xA2: "f64.mul", 0xA3: "f64.div",
	// Conversions
	0xA7: "i32.wrap_i64", 0xAC: "i64.extend_i32_s", 0xAD: "i64.extend_i32_u",
	0xBC: "i32.reinterpret_f32", 0xBD: "i64.reinterpret_f64",
	0xBE: "f32.reinterpret_i32", 0xBF: "f64.reinterpret_i64",
}

var typeNames = map[byte]string{
	0x7F: "i32", 0x7E: "i64", 0x7D: "f32", 0x7C: "f64",
	0x70: "funcref", 0x6F: "externref", 0x40: "void",
}

// Disassemble decodes the code section of a WASM binary into human-readable instructions.
func (a *Analyzer) Disassemble(wasmBytes []byte) (*DisassemblyResult, error) {
	analysis, err := a.Analyze(wasmBytes)
	if err != nil {
		return nil, err
	}

	result := &DisassemblyResult{}

	// Find the code section in the raw binary
	r := bytes.NewReader(wasmBytes)
	// Skip magic + version
	r.Seek(8, 0)

	var codeSectionData []byte
	for {
		sectionID, err := r.ReadByte()
		if err != nil {
			break
		}
		size, err := readLEB128(r)
		if err != nil {
			break
		}
		data := make([]byte, size)
		r.Read(data)
		if sectionID == sectionCode {
			codeSectionData = data
			break
		}
	}

	if codeSectionData == nil {
		return result, nil // no code section
	}

	// Parse code section
	codeReader := bytes.NewReader(codeSectionData)
	funcCount, _ := readLEB128(codeReader)

	// Build export name map
	exportNames := make(map[int]string)
	for _, exp := range analysis.Exports {
		if exp.Kind == "function" {
			exportNames[int(exp.Index)] = exp.Name
		}
	}

	importFuncCount := 0
	for _, imp := range analysis.Imports {
		if imp.Kind == "function" {
			importFuncCount++
		}
	}

	for i := uint32(0); i < funcCount; i++ {
		bodySize, _ := readLEB128(codeReader)
		bodyData := make([]byte, bodySize)
		codeReader.Read(bodyData)

		fb := parseFunctionBody(bodyData, int(i))
		fb.Index = importFuncCount + int(i)
		if name, ok := exportNames[fb.Index]; ok {
			fb.Name = name
		}
		fb.Size = bodySize
		result.Functions = append(result.Functions, fb)
	}

	// Security analysis on disassembled code
	result.Findings = a.analyzeDisassembly(result.Functions)

	return result, nil
}

func parseFunctionBody(data []byte, idx int) FunctionBody {
	r := bytes.NewReader(data)
	fb := FunctionBody{Index: idx}

	// Parse locals
	localDeclCount, _ := readLEB128(r)
	for j := uint32(0); j < localDeclCount; j++ {
		count, _ := readLEB128(r)
		typeByte, _ := r.ReadByte()
		typeName := typeNames[typeByte]
		if typeName == "" {
			typeName = fmt.Sprintf("0x%02x", typeByte)
		}
		fb.Locals = append(fb.Locals, LocalDecl{Count: count, TypeName: typeName, TypeByte: typeByte})
	}

	// Parse instructions
	offset := uint32(len(data) - r.Len())
	for r.Len() > 0 {
		instrOffset := uint32(len(data) - r.Len())
		opcode, err := r.ReadByte()
		if err != nil {
			break
		}

		mnemonic := opcodeNames[opcode]
		if mnemonic == "" {
			mnemonic = fmt.Sprintf("unknown_0x%02x", opcode)
		}

		var operands string
		raw := []byte{opcode}

		switch opcode {
		case 0x02, 0x03, 0x04: // block, loop, if — block type
			bt, _ := r.ReadByte()
			raw = append(raw, bt)
			if tn, ok := typeNames[bt]; ok {
				operands = tn
			}
		case 0x0C, 0x0D: // br, br_if — label index
			idx, _ := readLEB128(r)
			operands = fmt.Sprintf("%d", idx)
		case 0x10: // call — function index
			idx, _ := readLEB128(r)
			operands = fmt.Sprintf("func[%d]", idx)
		case 0x11: // call_indirect — type index + table index
			tidx, _ := readLEB128(r)
			r.ReadByte() // table index (always 0 in MVP)
			operands = fmt.Sprintf("type[%d]", tidx)
		case 0x20, 0x21, 0x22: // local.get/set/tee
			idx, _ := readLEB128(r)
			operands = fmt.Sprintf("$%d", idx)
		case 0x23, 0x24: // global.get/set
			idx, _ := readLEB128(r)
			operands = fmt.Sprintf("global[%d]", idx)
		case 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
			0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
			0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E:
			// memory ops — alignment + offset
			align, _ := readLEB128(r)
			memOffset, _ := readLEB128(r)
			operands = fmt.Sprintf("align=%d offset=%d", align, memOffset)
		case 0x3F, 0x40: // memory.size/grow
			r.ReadByte() // memory index (always 0)
		case 0x41: // i32.const
			val, _ := readSignedLEB128(r)
			operands = fmt.Sprintf("%d", val)
		case 0x42: // i64.const
			val, _ := readSignedLEB128(r)
			operands = fmt.Sprintf("%d", val)
		case 0x43: // f32.const
			buf := make([]byte, 4)
			r.Read(buf)
			operands = fmt.Sprintf("0x%x", buf)
		case 0x44: // f64.const
			buf := make([]byte, 8)
			r.Read(buf)
			operands = fmt.Sprintf("0x%x", buf)
		case 0x0E: // br_table
			count, _ := readLEB128(r)
			labels := make([]string, count+1)
			for li := uint32(0); li <= count; li++ {
				idx, _ := readLEB128(r)
				labels[li] = fmt.Sprintf("%d", idx)
			}
			operands = strings.Join(labels, " ")
		}

		fb.Instructions = append(fb.Instructions, Instruction{
			Offset:   instrOffset,
			Opcode:   opcode,
			Mnemonic: mnemonic,
			Operands: operands,
			Raw:      raw,
		})

		_ = offset // suppress unused
	}

	return fb
}

// FormatWAT returns the disassembly in WAT-like format.
func (r *DisassemblyResult) FormatWAT() string {
	var buf strings.Builder
	for _, fn := range r.Functions {
		name := fn.Name
		if name == "" {
			name = fmt.Sprintf("func_%d", fn.Index)
		}
		buf.WriteString(fmt.Sprintf("(func $%s ;; index=%d size=%d\n", name, fn.Index, fn.Size))
		for _, local := range fn.Locals {
			buf.WriteString(fmt.Sprintf("  (local %s ;; x%d\n", local.TypeName, local.Count))
		}
		indent := 1
		for _, instr := range fn.Instructions {
			if instr.Mnemonic == "end" || instr.Mnemonic == "else" {
				if indent > 1 {
					indent--
				}
			}
			pad := strings.Repeat("  ", indent)
			if instr.Operands != "" {
				buf.WriteString(fmt.Sprintf("%s%s %s\n", pad, instr.Mnemonic, instr.Operands))
			} else {
				buf.WriteString(fmt.Sprintf("%s%s\n", pad, instr.Mnemonic))
			}
			if instr.Mnemonic == "block" || instr.Mnemonic == "loop" || instr.Mnemonic == "if" || instr.Mnemonic == "else" {
				indent++
			}
		}
		buf.WriteString(")\n\n")
	}
	return buf.String()
}

// analyzeDisassembly runs security checks on disassembled code.
func (a *Analyzer) analyzeDisassembly(functions []FunctionBody) []WASMFinding {
	var findings []WASMFinding

	for _, fn := range functions {
		name := fn.Name
		if name == "" {
			name = fmt.Sprintf("func_%d", fn.Index)
		}

		hasMemoryGrow := false
		hasBoundsCheck := false
		hasDiv := false
		hasDivGuard := false
		hasCallIndirect := false

		for i, instr := range fn.Instructions {
			switch instr.Mnemonic {
			case "memory.grow":
				hasMemoryGrow = true
				// Check if preceded by a bounds check (i32.lt_u, i32.le_u, br_if)
				if i > 0 {
					prev := fn.Instructions[i-1].Mnemonic
					if prev == "i32.lt_u" || prev == "i32.le_u" || prev == "i32.ge_u" || prev == "br_if" {
						hasBoundsCheck = true
					}
				}
			case "i32.div_s", "i32.div_u", "i64.div_s", "i64.div_u",
				"i32.rem_s", "i32.rem_u", "i64.rem_s", "i64.rem_u":
				hasDiv = true
				if i > 0 {
					prev := fn.Instructions[i-1].Mnemonic
					if prev == "i32.eqz" || prev == "i64.eqz" || prev == "br_if" || prev == "if" {
						hasDivGuard = true
					}
				}
			case "call_indirect":
				hasCallIndirect = true
			case "i32.reinterpret_f32", "i64.reinterpret_f64", "f32.reinterpret_i32", "f64.reinterpret_i64":
				findings = append(findings, WASMFinding{
					Title:       fmt.Sprintf("Type Reinterpretation in %s", name),
					Severity:    "low",
					Description: "Function uses type reinterpretation which may indicate type confusion",
					Evidence:    fmt.Sprintf("%s at offset 0x%x", instr.Mnemonic, instr.Offset),
				})
			}
		}

		if hasMemoryGrow && !hasBoundsCheck {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Unbounded memory.grow in %s", name),
				Severity:    "medium",
				Description: "Function calls memory.grow without a preceding bounds check — potential memory exhaustion",
				Evidence:    fmt.Sprintf("Function %s (index %d)", name, fn.Index),
			})
		}

		if hasDiv && !hasDivGuard {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Unguarded Division in %s", name),
				Severity:    "medium",
				Description: "Function performs division without checking for zero divisor — potential crash/trap",
				Evidence:    fmt.Sprintf("Function %s (index %d)", name, fn.Index),
			})
		}

		if hasCallIndirect {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Indirect Call in %s", name),
				Severity:    "low",
				Description: "Function uses call_indirect (function pointer) — potential type confusion if table is corrupted",
				Evidence:    fmt.Sprintf("Function %s (index %d)", name, fn.Index),
			})
		}
	}

	return findings
}

// readSignedLEB128 reads a signed LEB128 value.
func readSignedLEB128(r *bytes.Reader) (int64, error) {
	var result int64
	var shift uint
	for {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		result |= int64(b&0x7f) << shift
		shift += 7
		if b&0x80 == 0 {
			if shift < 64 && b&0x40 != 0 {
				result |= -(1 << shift)
			}
			break
		}
	}
	return result, nil
}
