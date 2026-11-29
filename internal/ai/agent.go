package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// InvestigationStatus represents the current state of an AI investigation.
type InvestigationStatus string

const (
	InvestigationRunning InvestigationStatus = "running"
	InvestigationDone    InvestigationStatus = "done"
	InvestigationStopped InvestigationStatus = "stopped"
	InvestigationError   InvestigationStatus = "error"
)

// InvestigationStep records one step the agent took.
type InvestigationStep struct {
	StepNum int    `json:"step_num"`
	Action  string `json:"action"`
	Input   string `json:"input,omitempty"`
	Output  string `json:"output,omitempty"`
	Error   string `json:"error,omitempty"`
}

// InvestigationResult is the final report from an investigation.
type InvestigationResult struct {
	Status  InvestigationStatus `json:"status"`
	Steps   []InvestigationStep `json:"steps"`
	Summary string              `json:"summary,omitempty"`
	Error   string              `json:"error,omitempty"`
}

// AgentAction is what the AI returns — a tool call or final report.
type AgentAction struct {
	Action string          `json:"action"`
	Params json.RawMessage `json:"params"`
}

// ToolExecutor runs a tool and returns the result as a string.
type ToolExecutor func(ctx context.Context, params json.RawMessage) (string, error)

// StepCallback is called after each agent step for real-time UI updates.
type StepCallback func(step InvestigationStep)

// Agent runs an autonomous investigation loop.
type Agent struct {
	registry *Registry
	tools    map[string]ToolExecutor
	maxSteps int
	tracer   *TraceLogger

	mu     sync.Mutex
	cancel context.CancelFunc
	status InvestigationStatus
	steps  []InvestigationStep
}

// NewAgent creates a new investigation agent.
// If tracer is nil, no traces are recorded.
func NewAgent(registry *Registry, tools map[string]ToolExecutor, maxSteps int, tracer ...*TraceLogger) *Agent {
	if maxSteps < 1 {
		maxSteps = 15
	}
	a := &Agent{
		registry: registry,
		tools:    tools,
		maxSteps: maxSteps,
		status:   InvestigationDone,
	}
	if len(tracer) > 0 && tracer[0] != nil {
		a.tracer = tracer[0]
	}
	return a
}

// Status returns the current investigation status.
func (a *Agent) Status() InvestigationStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

// Stop cancels a running investigation.
func (a *Agent) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
	a.status = InvestigationStopped
}

const agentSystemPrompt = `You are pry AI Agent — an autonomous security investigator. You have been given a vulnerability finding and must investigate it further using the tools available to you.

## How to Respond

You MUST respond with valid JSON in this exact format:

{"action": "TOOL_NAME", "params": {TOOL_PARAMS}}

## Available Tools

### send_request
Send an HTTP request and get the response. Use this to probe the target, test payload variations, verify findings.
Params: {"method": "GET|POST|PUT|DELETE", "url": "https://...", "headers": {"key": "value"}, "body": "..."}

### try_payloads
Send multiple payload variations against a parameter. Use this to test bypass techniques, encoding variations, WAF evasion.
Params: {"method": "GET|POST", "url": "https://...", "parameter": "param_name", "payloads": ["payload1", "payload2", ...], "inject_in": "query|body|header"}

### analyze_headers
Analyze HTTP response headers for security misconfigurations, version disclosures, missing protections.
Params: {"url": "https://..."}

### scan_endpoint
Run the pry scanner against a specific URL to find additional vulnerabilities.
Params: {"url": "https://..."}

### search_history
Search proxy history for related requests to the same host/path.
Params: {"host": "example.com", "path_contains": "/api/"}

### run_extension
Run pry extension scanner checks against a URL. Extensions are community/custom JS security checks.
If extension_id is empty, all enabled extensions run. Use list_extensions first to see what's available.
Params: {"extension_id": "ext-id-or-empty", "url": "https://..."}

### list_extensions
List all available pry extensions with their ID, name, and enabled status.
Params: {}

### run_external_tools
Run external security tools (sqlmap, ghauri, commix, trufflehog, arjun) against a URL.
These are heavyweight tools — use when you need deep SQL injection testing, secret scanning, or parameter discovery.
Params: {"url": "https://..."}

### spawn_subagent
Spawn a focused sub-investigation agent with a specific goal. The subagent gets its own tool loop
and returns a summary. Use this to parallelize investigation — e.g., "test all XSS bypass techniques
on parameter X" while you continue analyzing other aspects.
Params: {"goal": "Detailed description of what to investigate", "provider": "optional-provider", "model": "optional-model"}

### athena_search
Search the Athena offensive wiki for attack techniques, exploitation methods, and security knowledge matching a query.
Use this to look up technique details, find bypass methods, or research vulnerability classes.
Params: {"query": "search query for techniques"}

### sidekick_query
Query the Sidekick knowledge base for existing vulnerabilities and findings for a specific host IP.
Use this to check what has already been found for a target before duplicating effort.
Params: {"host_ip": "target IP address"}

### report
End the investigation and provide your final analysis. Use this when you have gathered enough information.
Params: {"summary": "Your detailed analysis with exploitation guidance, impact assessment, and remediation recommendations"}

## Investigation Strategy

1. Start by understanding the finding — what was detected, where, and how
2. Verify the finding by sending a targeted request with the known payload
3. Escalate — try more dangerous payloads, test for deeper access (e.g., XSS → stored XSS → DOM XSS, SQLi → union-based → error-based → blind)
4. Explore laterally — test adjacent parameters, similar endpoints, related functionality
5. Check for defense weaknesses — analyze headers, test WAF bypasses, look for rate limiting gaps
6. Report with concrete exploitation steps, impact assessment (what an attacker can DO), and specific remediation

Be aggressive but methodical. Each tool call should have a clear purpose. Don't repeat the same test. Stop when you have a clear picture.`

// Investigate runs an autonomous investigation starting from the given context.
// It streams steps to onStep and the AI's thinking to onThinking.
func (a *Agent) Investigate(
	parentCtx context.Context,
	findingJSON string,
	providerName string,
	model string,
	onStep StepCallback,
	onThinking func(chunk StreamChunk),
) InvestigationResult {
	ctx, cancel := context.WithCancel(parentCtx)

	a.mu.Lock()
	a.cancel = cancel
	a.status = InvestigationRunning
	a.steps = nil
	a.mu.Unlock()

	defer func() {
		cancel()
		a.mu.Lock()
		if a.status == InvestigationRunning {
			a.status = InvestigationDone
		}
		a.mu.Unlock()
	}()

	// Start trace session
	if a.tracer != nil {
		a.tracer.StartSession(providerName, model, findingJSON)
	}

	provider := a.registry.Get(providerName)
	if provider == nil {
		provider = a.registry.Active()
	}
	if provider == nil {
		return InvestigationResult{Status: InvestigationError, Error: "no AI provider configured"}
	}

	// Resolve "auto" (or no model) to the provider's best model now, so the
	// trace and every step use the same concrete model.
	if rp, ok := provider.(*resolvingProvider); ok {
		resolved, err := rp.Resolve(ctx, model)
		if err != nil {
			if a.tracer != nil {
				a.tracer.EndSession("error", err.Error())
			}
			return InvestigationResult{Status: InvestigationError, Error: err.Error()}
		}
		model = resolved
	}

	// If provider supports native tool calling, use the native path for better reliability
	if tcp, ok := provider.(ToolCapableProvider); ok && tcp.SupportsTools() {
		return a.investigateNative(ctx, tcp, findingJSON, providerName, model, onStep, onThinking)
	}

	// Fallback: JSON action parsing for providers without native tool support
	// Build initial messages
	messages := []Message{
		{Role: "system", Content: agentSystemPrompt},
		{Role: "user", Content: fmt.Sprintf("Investigate this finding:\n\n%s\n\nBegin your investigation. Respond with a JSON tool call.", findingJSON)},
	}

	var allSteps []InvestigationStep

	for step := 1; step <= a.maxSteps; step++ {
		// Check cancellation
		select {
		case <-ctx.Done():
			if a.tracer != nil {
				a.tracer.EndSession("stopped", "")
			}
			return InvestigationResult{
				Status: InvestigationStopped,
				Steps:  allSteps,
			}
		default:
		}

		// Collect AI response
		var fullResponse strings.Builder
		err := provider.Chat(ctx, messages, model, func(chunk StreamChunk) {
			if chunk.Content != "" {
				fullResponse.WriteString(chunk.Content)
			}
			// Stream thinking to UI
			onThinking(chunk)
		})
		if err != nil {
			if ctx.Err() != nil {
				if a.tracer != nil {
					a.tracer.EndSession("stopped", "")
				}
				return InvestigationResult{Status: InvestigationStopped, Steps: allSteps}
			}
			errMsg := fmt.Sprintf("AI error at step %d: %v", step, err)
			if a.tracer != nil {
				a.tracer.EndSession("error", errMsg)
			}
			return InvestigationResult{
				Status: InvestigationError,
				Steps:  allSteps,
				Error:  errMsg,
			}
		}

		responseText := strings.TrimSpace(fullResponse.String())

		// Parse the JSON action from the response
		action, parseErr := parseAgentAction(responseText)
		if parseErr != nil {
			// If parsing fails, tell the AI and try again
			messages = append(messages,
				Message{Role: "assistant", Content: responseText},
				Message{Role: "user", Content: fmt.Sprintf("Error: your response was not valid JSON. Please respond with exactly: {\"action\": \"TOOL_NAME\", \"params\": {...}}\n\nParse error: %v", parseErr)},
			)
			continue
		}

		// Record the step
		stepRecord := InvestigationStep{
			StepNum: step,
			Action:  action.Action,
			Input:   string(action.Params),
		}

		// Handle report (terminal action)
		if action.Action == "report" {
			var reportParams struct {
				Summary string `json:"summary"`
			}
			json.Unmarshal(action.Params, &reportParams)
			stepRecord.Output = reportParams.Summary
			allSteps = append(allSteps, stepRecord)
			onStep(stepRecord)

			if a.tracer != nil {
				a.tracer.LogStep(step, messages, responseText, action, reportParams.Summary, "")
				a.tracer.EndSession("done", reportParams.Summary)
			}

			a.mu.Lock()
			a.steps = allSteps
			a.status = InvestigationDone
			a.mu.Unlock()

			return InvestigationResult{
				Status:  InvestigationDone,
				Steps:   allSteps,
				Summary: reportParams.Summary,
			}
		}

		// Execute the tool
		executor, ok := a.tools[action.Action]
		if !ok {
			stepRecord.Error = fmt.Sprintf("unknown tool: %s", action.Action)
			allSteps = append(allSteps, stepRecord)
			onStep(stepRecord)
			// Build dynamic tool list from registered tools
			var toolNames []string
			for name := range a.tools {
				toolNames = append(toolNames, name)
			}
			toolNames = append(toolNames, "report")
			messages = append(messages,
				Message{Role: "assistant", Content: responseText},
				Message{Role: "user", Content: fmt.Sprintf("Error: unknown tool '%s'. Available tools: %s", action.Action, strings.Join(toolNames, ", "))},
			)
			continue
		}

		result, execErr := executor(ctx, action.Params)
		if execErr != nil {
			stepRecord.Error = execErr.Error()
			stepRecord.Output = result
		} else {
			stepRecord.Output = truncateOutput(result, 4000)
		}

		allSteps = append(allSteps, stepRecord)
		onStep(stepRecord)

		// Log step to trace
		if a.tracer != nil {
			a.tracer.LogStep(step, messages, responseText, action, stepRecord.Output, stepRecord.Error)
		}

		a.mu.Lock()
		a.steps = allSteps
		a.mu.Unlock()

		// Feed result back to AI
		messages = append(messages,
			Message{Role: "assistant", Content: responseText},
			Message{Role: "user", Content: fmt.Sprintf("Tool result for %s:\n\n%s\n\nContinue investigating or use 'report' to provide your final analysis.", action.Action, stepRecord.Output)},
		)
	}

	// Max steps reached
	if a.tracer != nil {
		a.tracer.EndSession("done", "Investigation reached maximum steps.")
	}

	a.mu.Lock()
	a.status = InvestigationDone
	a.mu.Unlock()

	return InvestigationResult{
		Status:  InvestigationDone,
		Steps:   allSteps,
		Summary: "Investigation reached maximum steps. Review the steps above for findings.",
	}
}

// parseAgentAction extracts a JSON action from the AI's response.
// Handles cases where the AI wraps JSON in markdown code fences or adds prose.
func parseAgentAction(text string) (AgentAction, error) {
	var action AgentAction

	// Try direct parse first
	if err := json.Unmarshal([]byte(text), &action); err == nil && action.Action != "" {
		return action, nil
	}

	// Try extracting from code fence
	if idx := strings.Index(text, "```json"); idx >= 0 {
		start := idx + 7
		end := strings.Index(text[start:], "```")
		if end > 0 {
			jsonStr := strings.TrimSpace(text[start : start+end])
			if err := json.Unmarshal([]byte(jsonStr), &action); err == nil && action.Action != "" {
				return action, nil
			}
		}
	}
	if idx := strings.Index(text, "```"); idx >= 0 {
		start := idx + 3
		// Skip optional language tag on same line
		if nl := strings.Index(text[start:], "\n"); nl >= 0 {
			start += nl + 1
		}
		end := strings.Index(text[start:], "```")
		if end > 0 {
			jsonStr := strings.TrimSpace(text[start : start+end])
			if err := json.Unmarshal([]byte(jsonStr), &action); err == nil && action.Action != "" {
				return action, nil
			}
		}
	}

	// Try finding first { ... } block
	braceStart := strings.Index(text, "{")
	if braceStart >= 0 {
		depth := 0
		for i := braceStart; i < len(text); i++ {
			switch text[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					jsonStr := text[braceStart : i+1]
					if err := json.Unmarshal([]byte(jsonStr), &action); err == nil && action.Action != "" {
						return action, nil
					}
				}
			}
		}
	}

	return action, fmt.Errorf("no valid JSON action found in response")
}

func truncateOutput(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n... (truncated)"
}
