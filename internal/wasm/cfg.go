package wasm

import (
	"fmt"
)

// ControlFlowGraph represents the control flow of a single WASM function.
type ControlFlowGraph struct {
	FuncIndex  int          `json:"func_index"`
	FuncName   string       `json:"func_name,omitempty"`
	Blocks     []BasicBlock `json:"blocks"`
	Edges      []CFGEdge    `json:"edges"`
	EntryBlock int          `json:"entry_block"`
}

// BasicBlock is a sequence of instructions with a single entry and single exit.
type BasicBlock struct {
	ID            int           `json:"id"`
	StartOffset   uint32        `json:"start_offset"`
	EndOffset     uint32        `json:"end_offset"`
	Instructions  []Instruction `json:"instructions"`
	IsEntry       bool          `json:"is_entry,omitempty"`
	IsExit        bool          `json:"is_exit,omitempty"`
	IsLoop        bool          `json:"is_loop,omitempty"`
	IsUnreachable bool          `json:"is_unreachable,omitempty"`
}

// CFGEdge represents a control flow edge between two basic blocks.
type CFGEdge struct {
	From      int    `json:"from"`
	To        int    `json:"to"`
	Condition string `json:"condition,omitempty"` // "true", "false", "unconditional", "fallthrough"
}

// CFGAnalysis contains the results of control flow analysis for all functions.
type CFGAnalysis struct {
	Functions []ControlFlowGraph `json:"functions"`
	Findings  []WASMFinding      `json:"findings,omitempty"`
}

// BuildControlFlow builds a control flow graph for a disassembled function.
func BuildControlFlow(fn FunctionBody) ControlFlowGraph {
	cfg := ControlFlowGraph{
		FuncIndex: fn.Index,
		FuncName:  fn.Name,
	}

	if len(fn.Instructions) == 0 {
		return cfg
	}

	// Identify block boundaries — instructions that start or end basic blocks:
	// block, loop, if, else, end, br, br_if, br_table, return, unreachable
	leaders := make(map[int]bool)
	leaders[0] = true // first instruction is always a leader

	for i, instr := range fn.Instructions {
		switch instr.Mnemonic {
		case "block", "loop", "if":
			// The next instruction starts a new block
			if i+1 < len(fn.Instructions) {
				leaders[i+1] = true
			}
		case "else", "end":
			leaders[i] = true
			if i+1 < len(fn.Instructions) {
				leaders[i+1] = true
			}
		case "br", "br_if", "br_table", "return", "unreachable":
			if i+1 < len(fn.Instructions) {
				leaders[i+1] = true
			}
		}
	}

	// Build basic blocks from leader positions
	var sortedLeaders []int
	for idx := range leaders {
		sortedLeaders = append(sortedLeaders, idx)
	}
	// Simple sort
	for i := 0; i < len(sortedLeaders); i++ {
		for j := i + 1; j < len(sortedLeaders); j++ {
			if sortedLeaders[j] < sortedLeaders[i] {
				sortedLeaders[i], sortedLeaders[j] = sortedLeaders[j], sortedLeaders[i]
			}
		}
	}

	instrToBlock := make(map[int]int) // instruction index → block ID
	for bi, leaderIdx := range sortedLeaders {
		endIdx := len(fn.Instructions)
		if bi+1 < len(sortedLeaders) {
			endIdx = sortedLeaders[bi+1]
		}

		block := BasicBlock{
			ID:           bi,
			IsEntry:      bi == 0,
			Instructions: fn.Instructions[leaderIdx:endIdx],
		}
		if len(block.Instructions) > 0 {
			block.StartOffset = block.Instructions[0].Offset
			block.EndOffset = block.Instructions[len(block.Instructions)-1].Offset
		}

		// Check for unreachable code
		if len(block.Instructions) > 0 && block.Instructions[0].Mnemonic == "unreachable" {
			block.IsUnreachable = true
		}

		// Check for loop header
		if leaderIdx > 0 && leaderIdx-1 < len(fn.Instructions) {
			if fn.Instructions[leaderIdx-1].Mnemonic == "loop" {
				block.IsLoop = true
			}
		}

		// Check if this is an exit block
		if len(block.Instructions) > 0 {
			lastInstr := block.Instructions[len(block.Instructions)-1]
			if lastInstr.Mnemonic == "return" || lastInstr.Mnemonic == "unreachable" {
				block.IsExit = true
			}
		}

		for instrIdx := leaderIdx; instrIdx < endIdx; instrIdx++ {
			instrToBlock[instrIdx] = bi
		}

		cfg.Blocks = append(cfg.Blocks, block)
	}

	cfg.EntryBlock = 0

	// Build edges
	for bi, block := range cfg.Blocks {
		if len(block.Instructions) == 0 {
			continue
		}
		lastInstr := block.Instructions[len(block.Instructions)-1]

		switch lastInstr.Mnemonic {
		case "br":
			// Unconditional branch — no fallthrough
			// Target is relative to structured blocks, hard to resolve without full block stack
			// For now, mark as unconditional to "somewhere"
		case "br_if":
			// Conditional: fallthrough (false) + branch (true)
			if bi+1 < len(cfg.Blocks) {
				cfg.Edges = append(cfg.Edges, CFGEdge{From: bi, To: bi + 1, Condition: "false"})
			}
		case "return", "unreachable":
			// No successors
		case "end":
			// Falls through to next block
			if bi+1 < len(cfg.Blocks) {
				cfg.Edges = append(cfg.Edges, CFGEdge{From: bi, To: bi + 1, Condition: "fallthrough"})
			}
		default:
			// Default: falls through to next block
			if bi+1 < len(cfg.Blocks) {
				cfg.Edges = append(cfg.Edges, CFGEdge{From: bi, To: bi + 1, Condition: "fallthrough"})
			}
		}
	}

	return cfg
}

// BuildAllCFGs builds control flow graphs for all functions in a disassembly.
func (a *Analyzer) BuildAllCFGs(disasm *DisassemblyResult) *CFGAnalysis {
	if disasm == nil {
		return &CFGAnalysis{}
	}

	result := &CFGAnalysis{}
	for _, fn := range disasm.Functions {
		cfg := BuildControlFlow(fn)
		result.Functions = append(result.Functions, cfg)
	}

	// Analyze CFGs for security issues
	result.Findings = analyzeCFGs(result.Functions)
	return result
}

func analyzeCFGs(cfgs []ControlFlowGraph) []WASMFinding {
	var findings []WASMFinding

	for _, cfg := range cfgs {
		name := cfg.FuncName
		if name == "" {
			name = fmt.Sprintf("func_%d", cfg.FuncIndex)
		}

		unreachableCount := 0
		loopCount := 0
		for _, block := range cfg.Blocks {
			if block.IsUnreachable {
				unreachableCount++
			}
			if block.IsLoop {
				loopCount++
			}
		}

		if unreachableCount > 0 {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Unreachable Code in %s", name),
				Severity:    "info",
				Description: fmt.Sprintf("%d unreachable block(s) — may indicate dead code or intentional traps", unreachableCount),
				Evidence:    fmt.Sprintf("Function %s: %d blocks, %d unreachable", name, len(cfg.Blocks), unreachableCount),
			})
		}

		// Detect deeply nested loops (potential DoS)
		if loopCount > 3 {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("Deeply Nested Loops in %s", name),
				Severity:    "low",
				Description: fmt.Sprintf("%d loop blocks — potential algorithmic complexity DoS", loopCount),
				Evidence:    fmt.Sprintf("Function %s has %d loop headers", name, loopCount),
			})
		}

		// Check for functions with no exit (infinite loop risk)
		hasExit := false
		for _, block := range cfg.Blocks {
			if block.IsExit {
				hasExit = true
				break
			}
		}
		// Also check for 'end' as last instruction (implicit return)
		if !hasExit && len(cfg.Blocks) > 0 {
			lastBlock := cfg.Blocks[len(cfg.Blocks)-1]
			if len(lastBlock.Instructions) > 0 {
				last := lastBlock.Instructions[len(lastBlock.Instructions)-1]
				if last.Mnemonic == "end" {
					hasExit = true // implicit return via end
				}
			}
		}

		if !hasExit && len(cfg.Blocks) > 0 {
			findings = append(findings, WASMFinding{
				Title:       fmt.Sprintf("No Explicit Return in %s", name),
				Severity:    "low",
				Description: "Function has no explicit return or unreachable instruction — may rely on implicit return",
				Evidence:    fmt.Sprintf("Function %s (%d blocks, %d edges)", name, len(cfg.Blocks), len(cfg.Edges)),
			})
		}
	}

	return findings
}

// FormatDOT outputs the CFG in Graphviz DOT format for visualization.
func (cfg *ControlFlowGraph) FormatDOT() string {
	name := cfg.FuncName
	if name == "" {
		name = fmt.Sprintf("func_%d", cfg.FuncIndex)
	}
	var buf []byte
	buf = append(buf, []byte(fmt.Sprintf("digraph %s {\n", name))...)
	buf = append(buf, []byte("  rankdir=TB;\n")...)
	buf = append(buf, []byte("  node [shape=box, fontname=monospace, fontsize=10];\n")...)

	for _, block := range cfg.Blocks {
		label := fmt.Sprintf("B%d", block.ID)
		if block.IsEntry {
			label += " [ENTRY]"
		}
		if block.IsExit {
			label += " [EXIT]"
		}
		if block.IsLoop {
			label += " [LOOP]"
		}
		if len(block.Instructions) > 0 {
			label += fmt.Sprintf("\\n%s", block.Instructions[0].Mnemonic)
			if len(block.Instructions) > 1 {
				label += fmt.Sprintf("\\n...(%d instrs)", len(block.Instructions))
			}
		}
		style := ""
		if block.IsUnreachable {
			style = ", style=dashed, color=red"
		} else if block.IsLoop {
			style = ", color=blue"
		}
		buf = append(buf, []byte(fmt.Sprintf("  B%d [label=\"%s\"%s];\n", block.ID, label, style))...)
	}

	for _, edge := range cfg.Edges {
		style := ""
		if edge.Condition == "true" {
			style = " [color=green, label=T]"
		} else if edge.Condition == "false" {
			style = " [color=red, label=F]"
		}
		buf = append(buf, []byte(fmt.Sprintf("  B%d -> B%d%s;\n", edge.From, edge.To, style))...)
	}

	buf = append(buf, []byte("}\n")...)
	return string(buf)
}
