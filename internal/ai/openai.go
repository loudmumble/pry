package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Ensure OpenAIProvider satisfies both interfaces at compile time.
var _ Provider = (*OpenAIProvider)(nil)
var _ ToolCapableProvider = (*OpenAIProvider)(nil)

type OpenAIProvider struct {
	name    string
	baseURL string
	apiKey  string
}

func NewOpenAIProvider(name, baseURL, apiKey string) *OpenAIProvider {
	return &OpenAIProvider{name: name, baseURL: baseURL, apiKey: apiKey}
}

func (p *OpenAIProvider) Name() string { return p.name }

func (p *OpenAIProvider) Chat(ctx context.Context, messages []Message, model string, onChunk func(StreamChunk)) error {
	chatMsgs := make([]map[string]string, len(messages))
	for i, m := range messages {
		chatMsgs[i] = map[string]string{"role": m.Role, "content": m.Content}
	}

	payload := map[string]interface{}{
		"model":    model,
		"messages": chatMsgs,
		"stream":   true,
	}
	body, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(p.baseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: status %d", p.name, resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		data := line[6:]
		if data == "[DONE]" {
			onChunk(StreamChunk{Done: true})
			break
		}
		var event struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			continue
		}
		if len(event.Choices) > 0 {
			onChunk(StreamChunk{Content: event.Choices[0].Delta.Content})
			if event.Choices[0].FinishReason != nil {
				onChunk(StreamChunk{Done: true})
			}
		}
	}
	return scanner.Err()
}

func (p *OpenAIProvider) SupportsTools() bool { return true }

// ChatWithTools implements ToolCapableProvider using OpenAI's native function calling API.
// It streams the response via SSE, accumulating both text deltas and tool_call deltas.
func (p *OpenAIProvider) ChatWithTools(
	ctx context.Context,
	messages []Message,
	model string,
	tools []ToolDef,
	toolResults []ToolResult,
	onText func(text string),
) (ChatWithToolsResponse, error) {
	// Build the messages array in OpenAI format.
	// OpenAI uses a flat message list; tool results are role="tool" messages.
	var chatMsgs []map[string]interface{}
	for _, m := range messages {
		switch m.Role {
		case "assistant":
			am := map[string]interface{}{
				"role":    "assistant",
				"content": m.Content,
			}
			// Reconstruct native tool_calls so the following role="tool" results
			// reference a matching tool_call_id.
			if len(m.ToolCalls) > 0 {
				tcs := make([]map[string]interface{}, len(m.ToolCalls))
				for i, tc := range m.ToolCalls {
					argsJSON, _ := json.Marshal(tc.Arguments)
					tcs[i] = map[string]interface{}{
						"id":   tc.ID,
						"type": "function",
						"function": map[string]interface{}{
							"name":      tc.Name,
							"arguments": string(argsJSON),
						},
					}
				}
				am["tool_calls"] = tcs
				if m.Content == "" {
					am["content"] = nil // OpenAI: content may be null when tool_calls present
				}
			}
			chatMsgs = append(chatMsgs, am)
		default:
			chatMsgs = append(chatMsgs, map[string]interface{}{
				"role":    m.Role,
				"content": m.Content,
			})
		}
	}

	// Append tool results as role="tool" messages after the last assistant message.
	for _, tr := range toolResults {
		chatMsgs = append(chatMsgs, map[string]interface{}{
			"role":         "tool",
			"tool_call_id": tr.ToolUseID,
			"content":      tr.Content,
		})
	}

	// Build the request payload.
	payload := map[string]interface{}{
		"model":    model,
		"messages": chatMsgs,
		"stream":   true,
	}

	// Add tools array if tools are provided.
	if len(tools) > 0 {
		openAITools := make([]map[string]interface{}, len(tools))
		for i, t := range tools {
			// InputSchema is already a map[string]interface{} — wrap it in the OpenAI function schema.
			schema := map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			}
			// If the caller provided a full schema (with "properties" key), use it directly.
			if _, hasProps := t.InputSchema["properties"]; hasProps {
				schema = t.InputSchema
			} else if len(t.InputSchema) > 0 {
				// Treat the whole InputSchema as the schema itself.
				schema = t.InputSchema
			}
			openAITools[i] = map[string]interface{}{
				"type": "function",
				"function": map[string]interface{}{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  schema,
				},
			}
		}
		payload["tools"] = openAITools
	}

	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(p.baseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return ChatWithToolsResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ChatWithToolsResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return ChatWithToolsResponse{}, fmt.Errorf("%s: status %d", p.name, resp.StatusCode)
	}

	// Accumulate tool call deltas per index.
	// Each index corresponds to one tool call; arguments arrive as incremental JSON fragments.
	type toolCallAccum struct {
		id        string
		name      string
		arguments strings.Builder
	}
	toolCalls := map[int]*toolCallAccum{}

	var result ChatWithToolsResponse

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		data := line[6:]
		if data == "[DONE]" {
			break
		}

		var event struct {
			Choices []struct {
				Delta struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			continue
		}
		if len(event.Choices) == 0 {
			continue
		}

		choice := event.Choices[0]

		// Text delta.
		if choice.Delta.Content != "" {
			result.Text += choice.Delta.Content
			if onText != nil {
				onText(choice.Delta.Content)
			}
		}

		// Tool call deltas — accumulate by index.
		for _, tc := range choice.Delta.ToolCalls {
			accum, exists := toolCalls[tc.Index]
			if !exists {
				accum = &toolCallAccum{}
				toolCalls[tc.Index] = accum
			}
			if tc.ID != "" {
				accum.id = tc.ID
			}
			if tc.Function.Name != "" {
				accum.name = tc.Function.Name
			}
			accum.arguments.WriteString(tc.Function.Arguments)
		}

		// Capture finish reason.
		if choice.FinishReason != nil {
			result.StopReason = *choice.FinishReason
		}
	}
	if err := scanner.Err(); err != nil {
		return result, err
	}

	// Convert accumulated tool calls to NativeToolCall structs.
	for i := 0; i < len(toolCalls); i++ {
		accum, ok := toolCalls[i]
		if !ok {
			continue
		}
		var args map[string]interface{}
		if s := accum.arguments.String(); s != "" {
			json.Unmarshal([]byte(s), &args) //nolint:errcheck
		}
		if args == nil {
			args = map[string]interface{}{}
		}
		result.ToolCalls = append(result.ToolCalls, NativeToolCall{
			ID:        accum.id,
			Name:      accum.name,
			Arguments: args,
		})
	}

	// Normalize stop reason to match Anthropic conventions used by callers.
	if result.StopReason == "" {
		result.StopReason = "end_turn"
	} else if result.StopReason == "tool_calls" {
		result.StopReason = "tool_use"
	} else if result.StopReason == "stop" {
		result.StopReason = "end_turn"
	}

	return result, nil
}

func (p *OpenAIProvider) ListModels(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(p.baseURL, "/")+"/models", nil)
	if err != nil {
		return nil, err
	}
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var result struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	names := make([]string, len(result.Data))
	for i, m := range result.Data {
		names[i] = m.ID
	}
	return names, nil
}
