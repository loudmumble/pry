package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// nativeToolDefs converts ToolExecutor map to ToolDef slice for the provider API.
func nativeToolDefs(tools map[string]ToolExecutor) []ToolDef {
	var defs []ToolDef
	for name := range tools {
		def := toolDefFromName(name)
		defs = append(defs, def)
	}
	// Add the report tool (terminal action)
	defs = append(defs, ToolDef{
		Name:        "report",
		Description: "End the investigation and provide your final analysis with exploitation guidance, impact assessment, and remediation recommendations.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"summary": map[string]interface{}{
					"type":        "string",
					"description": "Detailed final analysis",
				},
			},
			"required": []string{"summary"},
		},
	})
	return defs
}

// toolDefFromName returns the JSON Schema definition for each known tool.
func toolDefFromName(name string) ToolDef {
	switch name {
	case "send_request":
		return ToolDef{
			Name:        "send_request",
			Description: "Send an HTTP request and get the response. Use to probe targets, test payloads, verify findings.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"method":  map[string]interface{}{"type": "string", "description": "HTTP method", "enum": []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}},
					"url":     map[string]interface{}{"type": "string", "description": "Target URL"},
					"headers": map[string]interface{}{"type": "object", "description": "Request headers"},
					"body":    map[string]interface{}{"type": "string", "description": "Request body"},
				},
				"required": []string{"url"},
			},
		}
	case "try_payloads":
		return ToolDef{
			Name:        "try_payloads",
			Description: "Send multiple payload variations against a parameter. Tests bypass techniques, encoding variations, WAF evasion.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"method":    map[string]interface{}{"type": "string", "description": "HTTP method"},
					"url":       map[string]interface{}{"type": "string", "description": "Target URL"},
					"parameter": map[string]interface{}{"type": "string", "description": "Parameter name to inject into"},
					"payloads":  map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "Payload strings to test"},
					"inject_in": map[string]interface{}{"type": "string", "description": "Where to inject: query, body, or header", "enum": []string{"query", "body", "header"}},
				},
				"required": []string{"url", "parameter", "payloads"},
			},
		}
	case "analyze_headers":
		return ToolDef{
			Name:        "analyze_headers",
			Description: "Analyze response headers for security misconfigs, version disclosures, missing protections.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"url": map[string]interface{}{"type": "string", "description": "URL to analyze"}},
				"required":   []string{"url"},
			},
		}
	case "scan_endpoint":
		return ToolDef{
			Name:        "scan_endpoint",
			Description: "Run the pry vulnerability scanner against a URL.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"url": map[string]interface{}{"type": "string", "description": "URL to scan"}},
				"required":   []string{"url"},
			},
		}
	case "search_history":
		return ToolDef{
			Name:        "search_history",
			Description: "Search proxy history for related requests to the same host/path.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"host":          map[string]interface{}{"type": "string", "description": "Hostname to filter"},
					"path_contains": map[string]interface{}{"type": "string", "description": "Path substring to match"},
				},
				"required": []string{"host"},
			},
		}
	case "run_extension":
		return ToolDef{
			Name:        "run_extension",
			Description: "Run pry extension scanner checks against a URL. Use list_extensions first to see available extensions.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"extension_id": map[string]interface{}{"type": "string", "description": "Extension ID (empty = all enabled)"},
					"url":          map[string]interface{}{"type": "string", "description": "URL to scan"},
				},
				"required": []string{"url"},
			},
		}
	case "list_extensions":
		return ToolDef{
			Name:        "list_extensions",
			Description: "List all available pry extensions with ID, name, and enabled status.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		}
	case "run_external_tools":
		return ToolDef{
			Name:        "run_external_tools",
			Description: "Run external security tools (sqlmap, ghauri, commix, trufflehog, arjun) against a URL.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"url": map[string]interface{}{"type": "string", "description": "URL to test"}},
				"required":   []string{"url"},
			},
		}
	case "spawn_subagent":
		return ToolDef{
			Name:        "spawn_subagent",
			Description: "Spawn a focused sub-investigation agent with a specific goal. Returns the subagent's summary.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"goal":     map[string]interface{}{"type": "string", "description": "Detailed description of what to investigate"},
					"provider": map[string]interface{}{"type": "string", "description": "Optional provider name"},
					"model":    map[string]interface{}{"type": "string", "description": "Optional model name"},
				},
				"required": []string{"goal"},
			},
		}
	case "athena_search":
		return ToolDef{
			Name:        "athena_search",
			Description: "Search the Athena offensive wiki for attack techniques, exploitation methods, and security knowledge.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"query": map[string]interface{}{"type": "string", "description": "Search query for techniques"}},
				"required":   []string{"query"},
			},
		}
	case "sidekick_query":
		return ToolDef{
			Name:        "sidekick_query",
			Description: "Query the Sidekick knowledge base for existing vulnerabilities and findings for a host IP.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{"host_ip": map[string]interface{}{"type": "string", "description": "Target IP address"}},
				"required":   []string{"host_ip"},
			},
		}
	default:
		return ToolDef{
			Name:        name,
			Description: fmt.Sprintf("Tool: %s", name),
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		}
	}
}

// investigateNative runs the agent loop using native tool calling (for ToolCapableProvider).
// This is used instead of the JSON-action-parsing path when the provider supports it.
func (a *Agent) investigateNative(
	ctx context.Context,
	tcp ToolCapableProvider,
	findingJSON string,
	providerName string,
	model string,
	onStep StepCallback,
	onThinking func(chunk StreamChunk),
) InvestigationResult {
	toolDefs := nativeToolDefs(a.tools)

	// System prompt for native tool calling — simpler since the model understands tool schemas
	systemPrompt := `You are pry AI Agent — an autonomous security investigator embedded in the pry security testing platform.

You have direct access to tools for sending HTTP requests, testing payloads, analyzing headers, scanning endpoints, searching proxy history, running extensions, spawning focused subagents, searching the Athena offensive wiki for attack techniques, and querying the Sidekick knowledge base for existing findings.

## Investigation Strategy
1. Verify the finding by sending a targeted request with the known payload
2. Escalate — try more dangerous payloads, test deeper access paths
3. Explore laterally — test adjacent parameters, similar endpoints
4. Check defenses — analyze headers, test WAF bypasses
5. Use the report tool when you have a clear picture

Be aggressive but methodical. Each tool call should have a clear purpose. Don't repeat the same test.`

	messages := []Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: fmt.Sprintf("Investigate this finding:\n\n%s", findingJSON)},
	}

	var allSteps []InvestigationStep
	var pendingToolResults []ToolResult

	if a.tracer != nil {
		a.tracer.StartSession(providerName, model, findingJSON)
	}

	for step := 1; step <= a.maxSteps; step++ {
		select {
		case <-ctx.Done():
			if a.tracer != nil {
				a.tracer.EndSession("stopped", "")
			}
			return InvestigationResult{Status: InvestigationStopped, Steps: allSteps}
		default:
		}

		// Call the model with tools
		resp, err := tcp.ChatWithTools(ctx, messages, model, toolDefs, pendingToolResults, func(text string) {
			onThinking(StreamChunk{Content: text})
		})
		pendingToolResults = nil // Clear after sending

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
			return InvestigationResult{Status: InvestigationError, Steps: allSteps, Error: errMsg}
		}

		// If model produced text but no tool calls, it's thinking out loud — add to messages
		if len(resp.ToolCalls) == 0 && resp.Text != "" {
			messages = append(messages, Message{Role: "assistant", Content: resp.Text})

			// Check if this is a report embedded in text (model declined to use report tool)
			if resp.StopReason == "end_turn" {
				if a.tracer != nil {
					a.tracer.EndSession("done", resp.Text)
				}
				stepRecord := InvestigationStep{
					StepNum: step,
					Action:  "report",
					Output:  resp.Text,
				}
				allSteps = append(allSteps, stepRecord)
				onStep(stepRecord)
				return InvestigationResult{Status: InvestigationDone, Steps: allSteps, Summary: resp.Text}
			}

			messages = append(messages, Message{Role: "user", Content: "Continue investigating. Use the available tools or call 'report' when done."})
			continue
		}

		// Process each tool call
		for _, tc := range resp.ToolCalls {
			stepRecord := InvestigationStep{
				StepNum: step,
				Action:  tc.Name,
			}
			argsJSON, _ := json.Marshal(tc.Arguments)
			stepRecord.Input = string(argsJSON)

			// Handle report tool (terminal)
			if tc.Name == "report" {
				summary := ""
				if s, ok := tc.Arguments["summary"]; ok {
					summary = fmt.Sprintf("%v", s)
				}
				stepRecord.Output = summary
				allSteps = append(allSteps, stepRecord)
				onStep(stepRecord)

				if a.tracer != nil {
					a.tracer.LogStep(step, messages, resp.Text, AgentAction{Action: "report", Params: argsJSON}, summary, "")
					a.tracer.EndSession("done", summary)
				}

				a.mu.Lock()
				a.steps = allSteps
				a.status = InvestigationDone
				a.mu.Unlock()

				return InvestigationResult{Status: InvestigationDone, Steps: allSteps, Summary: summary}
			}

			// Execute the tool
			executor, ok := a.tools[tc.Name]
			if !ok {
				stepRecord.Error = fmt.Sprintf("unknown tool: %s", tc.Name)
				allSteps = append(allSteps, stepRecord)
				onStep(stepRecord)
				pendingToolResults = append(pendingToolResults, ToolResult{
					ToolUseID: tc.ID,
					Content:   fmt.Sprintf("Error: unknown tool '%s'", tc.Name),
					IsError:   true,
				})
				continue
			}

			result, execErr := executor(ctx, argsJSON)
			if execErr != nil {
				stepRecord.Error = execErr.Error()
				stepRecord.Output = result
				allSteps = append(allSteps, stepRecord)
				onStep(stepRecord)
				pendingToolResults = append(pendingToolResults, ToolResult{
					ToolUseID: tc.ID,
					Content:   fmt.Sprintf("Error: %v\n%s", execErr, result),
					IsError:   true,
				})
			} else {
				truncated := truncateOutput(result, 4000)
				stepRecord.Output = truncated
				allSteps = append(allSteps, stepRecord)
				onStep(stepRecord)
				pendingToolResults = append(pendingToolResults, ToolResult{
					ToolUseID: tc.ID,
					Content:   truncated,
				})
			}

			if a.tracer != nil {
				a.tracer.LogStep(step, messages, resp.Text, AgentAction{Action: tc.Name, Params: argsJSON}, stepRecord.Output, stepRecord.Error)
			}

			a.mu.Lock()
			a.steps = allSteps
			a.mu.Unlock()
		}

		// Add assistant response to message history (with tool calls)
		if resp.Text != "" {
			messages = append(messages, Message{Role: "assistant", Content: resp.Text})
		} else {
			// Anthropic requires assistant content before tool results
			var toolNames []string
			for _, tc := range resp.ToolCalls {
				toolNames = append(toolNames, tc.Name)
			}
			messages = append(messages, Message{Role: "assistant", Content: fmt.Sprintf("[Calling tools: %s]", strings.Join(toolNames, ", "))})
		}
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
