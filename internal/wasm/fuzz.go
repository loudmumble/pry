package wasm

import (
	"fmt"
	"math"
	"strings"
)

// FuzzInput represents a set of test inputs for a WASM function.
type FuzzInput struct {
	FuncName string        `json:"func_name"`
	FuncIndex int          `json:"func_index"`
	ParamTypes []string    `json:"param_types"`
	TestCases []FuzzCase   `json:"test_cases"`
}

// FuzzCase is a single test case with inputs and expected behavior.
type FuzzCase struct {
	Name     string        `json:"name"`
	Inputs   []interface{} `json:"inputs"`
	Category string        `json:"category"` // "boundary", "negative", "overflow", "zero", "max", "special"
}

// FuzzResult holds the result of fuzzing analysis.
type FuzzResult struct {
	Inputs   []FuzzInput   `json:"inputs"`
	Findings []WASMFinding `json:"findings"`
}

// GenerateFuzzInputs creates type-appropriate test inputs for all exported functions.
// This is static analysis — generates inputs that SHOULD be tested, rather than executing them.
func (a *Analyzer) GenerateFuzzInputs(wasmBytes []byte) (*FuzzResult, error) {
	analysis, err := a.Analyze(wasmBytes)
	if err != nil {
		return nil, err
	}

	disasm, err := a.Disassemble(wasmBytes)
	if err != nil {
		return nil, err
	}

	result := &FuzzResult{}

	// For each exported function, infer parameter types and generate test cases
	for _, exp := range analysis.Exports {
		if exp.Kind != "function" {
			continue
		}

		// Find the function body in disassembly
		var fn *FunctionBody
		for idx := range disasm.Functions {
			if disasm.Functions[idx].Index == int(exp.Index) {
				fn = &disasm.Functions[idx]
				break
			}
		}

		// Infer parameter types from locals and instruction patterns
		paramTypes := inferParamTypes(fn)
		if len(paramTypes) == 0 {
			continue
		}

		input := FuzzInput{
			FuncName:   exp.Name,
			FuncIndex:  int(exp.Index),
			ParamTypes: paramTypes,
		}

		// Generate test cases per parameter type combination
		input.TestCases = generateTestCases(paramTypes)
		result.Inputs = append(result.Inputs, input)
	}

	// Generate findings from fuzz input analysis
	result.Findings = analyzeFuzzTargets(result.Inputs, disasm)

	return result, nil
}

func inferParamTypes(fn *FunctionBody) []string {
	if fn == nil {
		return nil
	}

	// Count local.get instructions to infer parameter count
	maxLocalIdx := -1
	for _, instr := range fn.Instructions {
		if instr.Mnemonic == "local.get" && instr.Operands != "" {
			var idx int
			fmt.Sscanf(instr.Operands, "$%d", &idx)
			if idx > maxLocalIdx {
				maxLocalIdx = idx
			}
		}
	}

	// Use declared locals to determine types
	var types []string
	for _, local := range fn.Locals {
		for j := uint32(0); j < local.Count; j++ {
			types = append(types, local.TypeName)
		}
	}

	// If we found local accesses beyond declared locals, those are parameters
	paramCount := maxLocalIdx + 1 - len(types)
	if paramCount < 0 {
		paramCount = 0
	}
	if paramCount > 8 {
		paramCount = 8 // sanity limit
	}

	// Infer param types from instruction patterns
	params := make([]string, paramCount)
	for i := range params {
		params[i] = "i32" // default assumption
	}

	// Refine based on usage patterns
	for _, instr := range fn.Instructions {
		if instr.Mnemonic == "local.get" {
			var idx int
			fmt.Sscanf(instr.Operands, "$%d", &idx)
			if idx < paramCount {
				// Check what operation follows
			}
		}
	}

	if len(params) == 0 && len(types) > 0 {
		// Use local types as proxy
		if len(types) > 4 {
			types = types[:4]
		}
		return types
	}

	return params
}

func generateTestCases(paramTypes []string) []FuzzCase {
	var cases []FuzzCase

	// Generate boundary values per type
	for _, category := range []string{"zero", "boundary", "negative", "overflow", "special"} {
		inputs := make([]interface{}, len(paramTypes))
		for i, t := range paramTypes {
			inputs[i] = fuzzValueForType(t, category)
		}
		cases = append(cases, FuzzCase{
			Name:     category,
			Inputs:   inputs,
			Category: category,
		})
	}

	// All-zeros
	zeroInputs := make([]interface{}, len(paramTypes))
	for i := range zeroInputs {
		zeroInputs[i] = 0
	}
	cases = append(cases, FuzzCase{Name: "all_zero", Inputs: zeroInputs, Category: "zero"})

	// All-max
	maxInputs := make([]interface{}, len(paramTypes))
	for i, t := range paramTypes {
		maxInputs[i] = maxValueForType(t)
	}
	cases = append(cases, FuzzCase{Name: "all_max", Inputs: maxInputs, Category: "max"})

	// Single-param variation (one at a time)
	for paramIdx := range paramTypes {
		for _, val := range []interface{}{0, -1, 1, math.MaxInt32, math.MinInt32} {
			testInputs := make([]interface{}, len(paramTypes))
			for i := range testInputs {
				testInputs[i] = 0
			}
			testInputs[paramIdx] = val
			cases = append(cases, FuzzCase{
				Name:     fmt.Sprintf("param%d_%v", paramIdx, val),
				Inputs:   testInputs,
				Category: "single_var",
			})
		}
	}

	return cases
}

func fuzzValueForType(typeName string, category string) interface{} {
	switch typeName {
	case "i32":
		switch category {
		case "zero":
			return int32(0)
		case "boundary":
			return int32(math.MaxInt32)
		case "negative":
			return int32(-1)
		case "overflow":
			return int32(math.MinInt32)
		case "special":
			return int32(0x7FFFFFFF) // max signed
		}
	case "i64":
		switch category {
		case "zero":
			return int64(0)
		case "boundary":
			return int64(math.MaxInt64)
		case "negative":
			return int64(-1)
		case "overflow":
			return int64(math.MinInt64)
		case "special":
			return int64(0x7FFFFFFFFFFFFFFF)
		}
	case "f32":
		switch category {
		case "zero":
			return float32(0)
		case "boundary":
			return float32(math.MaxFloat32)
		case "negative":
			return float32(-1)
		case "overflow":
			return float32(math.Inf(1))
		case "special":
			return float32(math.NaN())
		}
	case "f64":
		switch category {
		case "zero":
			return float64(0)
		case "boundary":
			return math.MaxFloat64
		case "negative":
			return float64(-1)
		case "overflow":
			return math.Inf(1)
		case "special":
			return math.NaN()
		}
	}
	return 0
}

func maxValueForType(typeName string) interface{} {
	switch typeName {
	case "i32":
		return int32(math.MaxInt32)
	case "i64":
		return int64(math.MaxInt64)
	case "f32":
		return float32(math.MaxFloat32)
	case "f64":
		return math.MaxFloat64
	default:
		return 0
	}
}

func analyzeFuzzTargets(inputs []FuzzInput, disasm *DisassemblyResult) []WASMFinding {
	var findings []WASMFinding

	for _, input := range inputs {
		// Check for functions that take pointer-like parameters (i32) and do memory operations
		hasMemoryOps := false
		if disasm != nil {
			for _, fn := range disasm.Functions {
				if fn.Index == input.FuncIndex {
					for _, instr := range fn.Instructions {
						if strings.HasSuffix(instr.Mnemonic, ".load") || strings.HasSuffix(instr.Mnemonic, ".store") {
							hasMemoryOps = true
							break
						}
					}
				}
			}
		}

		if hasMemoryOps {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Memory-Accessing Export: %s", input.FuncName),
				Severity:    "medium",
				Description: fmt.Sprintf("Exported function '%s' takes %d params (%s) and performs memory load/store operations. Fuzz with boundary values to test for out-of-bounds access.", input.FuncName, len(input.ParamTypes), strings.Join(input.ParamTypes, ", ")),
				Evidence:    fmt.Sprintf("%d test cases generated", len(input.TestCases)),
			})
		}

		// Check for functions with many parameters (complex, higher bug potential)
		if len(input.ParamTypes) >= 4 {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Complex Export: %s (%d params)", input.FuncName, len(input.ParamTypes)),
				Severity:    "info",
				Description: "Function with many parameters — higher probability of edge-case bugs",
				Evidence:    fmt.Sprintf("Types: %s", strings.Join(input.ParamTypes, ", ")),
			})
		}
	}

	return findings
}

// JSBridgeAnalysis describes the JS↔WASM interaction surface.
type JSBridgeAnalysis struct {
	WASMExports    []string      `json:"wasm_exports"`     // Functions WASM exports to JS
	JSCalls        []JSWASMCall  `json:"js_calls"`         // JS code that calls WASM exports
	DataFlows      []DataFlow    `json:"data_flows"`       // User input → WASM paths
	Findings       []WASMFinding `json:"findings"`
}

// JSWASMCall represents a JS call into WASM.
type JSWASMCall struct {
	JSFunction    string `json:"js_function"`
	WASMExport    string `json:"wasm_export"`
	LineContext    string `json:"line_context"`
}

// DataFlow represents a potential user-input → WASM data path.
type DataFlow struct {
	Source string `json:"source"` // e.g., "document.getElementById", "fetch response"
	Sink   string `json:"sink"`   // e.g., "wasm.exports.process"
	Path   string `json:"path"`
}

// AnalyzeJSBridge parses JavaScript glue code to identify JS↔WASM interactions.
func (a *Analyzer) AnalyzeJSBridge(jsCode string, wasmExports []WASMExport) *JSBridgeAnalysis {
	result := &JSBridgeAnalysis{}

	// Collect export names
	for _, exp := range wasmExports {
		if exp.Kind == "function" {
			result.WASMExports = append(result.WASMExports, exp.Name)
		}
	}

	// Search JS code for calls to WASM exports
	lines := strings.Split(jsCode, "\n")
	for lineNum, line := range lines {
		for _, exportName := range result.WASMExports {
			// Common patterns: instance.exports.funcName, wasm.exports.funcName, exports.funcName
			patterns := []string{
				"exports." + exportName,
				"instance." + exportName,
				"wasm." + exportName,
				"module." + exportName,
			}
			for _, pattern := range patterns {
				if strings.Contains(line, pattern) {
					result.JSCalls = append(result.JSCalls, JSWASMCall{
						JSFunction: fmt.Sprintf("line_%d", lineNum+1),
						WASMExport: exportName,
						LineContext: strings.TrimSpace(line),
					})
				}
			}
		}

		// Detect user input sources
		inputSources := []string{
			"document.getElementById", "document.querySelector",
			"event.target.value", "location.hash", "location.search",
			"URLSearchParams", "FormData", "FileReader",
			"fetch(", "XMLHttpRequest", "WebSocket",
		}
		for _, src := range inputSources {
			if strings.Contains(line, src) {
				// Check if any WASM export is called nearby (within 10 lines)
				for _, call := range result.JSCalls {
					callLine := 0
					fmt.Sscanf(call.JSFunction, "line_%d", &callLine)
					if callLine > 0 && abs(lineNum+1-callLine) < 10 {
						result.DataFlows = append(result.DataFlows, DataFlow{
							Source: src,
							Sink:   "wasm.exports." + call.WASMExport,
							Path:   fmt.Sprintf("line %d → line %d", lineNum+1, callLine),
						})
					}
				}
			}
		}
	}

	// Generate findings
	if len(result.JSCalls) > 0 {
		result.Findings = append(result.Findings, WASMFinding{
			Title:       fmt.Sprintf("JS↔WASM Bridge: %d export calls found", len(result.JSCalls)),
			Severity:    "info",
			Description: "JavaScript code calls WASM exported functions — potential attack surface for input-driven bugs",
			Evidence:    fmt.Sprintf("Exports called: %s", strings.Join(uniqueExports(result.JSCalls), ", ")),
		})
	}

	for _, flow := range result.DataFlows {
		result.Findings = append(result.Findings, WASMFinding{
			Title:       fmt.Sprintf("User Input → WASM: %s → %s", flow.Source, flow.Sink),
			Severity:    "medium",
			Description: "User-controlled input flows from JS into WASM export — test with boundary values and malformed input",
			Evidence:    flow.Path,
		})
	}

	return result
}

func uniqueExports(calls []JSWASMCall) []string {
	seen := make(map[string]bool)
	var result []string
	for _, c := range calls {
		if !seen[c.WASMExport] {
			seen[c.WASMExport] = true
			result = append(result, c.WASMExport)
		}
	}
	return result
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
