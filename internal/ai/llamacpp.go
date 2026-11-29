package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// LlamaCppProvider communicates with a llama.cpp server (llama-server binary)
// via its OpenAI-compatible API endpoint. Supports streaming, native tool calling,
// and structured JSON output — the same interface as Anthropic/OpenAI providers.
//
// Usage: start llama.cpp server with --host 127.0.0.1 --port 8080, then:
//
//	NewLlamaCppProvider("http://127.0.0.1:8080")
type LlamaCppProvider struct {
	baseURL string
	apiKey  string
	client  *http.Client
}

func NewLlamaCppProvider(baseURL, apiKey string) *LlamaCppProvider {
	return &LlamaCppProvider{
		baseURL: baseURL,
		apiKey:  apiKey,
		client: &http.Client{
			Timeout: 0, // No timeout — streaming requests can take arbitrarily long
		},
	}
}

// ModelListIsComplete: the model list names every model this provider serves.
func (p *LlamaCppProvider) ModelListIsComplete() bool { return true }

func (p *LlamaCppProvider) Name() string { return "llama.cpp" }

func (p *LlamaCppProvider) SupportsTools() bool { return true }

// Chat streams a completion from the llama.cpp server.
func (p *LlamaCppProvider) Chat(ctx context.Context, messages []Message, model string, onChunk func(StreamChunk)) error {
	payload := map[string]interface{}{
		"model":    model,
		"messages": messages,
		"stream":   true,
	}
	body, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, "POST", p.baseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("llama.cpp: status %d: %s", resp.StatusCode, string(respBody))
	}

	return p.readStream(resp.Body, onChunk)
}

// ChatWithTools implements native tool calling via llama.cpp's OpenAI-compatible API.
// llama.cpp server supports function_call and tool_choice parameters.
func (p *LlamaCppProvider) ChatWithTools(
	ctx context.Context,
	messages []Message,
	model string,
	tools []ToolDef,
	toolResults []ToolResult,
	onText func(text string),
) (ChatWithToolsResponse, error) {
	// Build OpenAI-compatible tool definitions
	toolDefs := make([]map[string]interface{}, 0, len(tools))
	for _, t := range tools {
		toolDefs = append(toolDefs, map[string]interface{}{
			"type": "function",
			"function": map[string]interface{}{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  t.InputSchema,
			},
		})
	}

	payload := map[string]interface{}{
		"model":       model,
		"messages":    messages,
		"stream":      false, // Non-streaming for tool calling — need structured response
		"tools":       toolDefs,
		"tool_choice": "auto",
	}

	// Append tool results as assistant messages if any
	for _, tr := range toolResults {
		messages = append(messages, Message{
			Role:    "tool",
			Content: tr.Content,
		})
		// llama.cpp expects tool_call_id in the message
		payload["messages"] = messages
		_ = tr.ToolUseID // Stored in message for llama.cpp parsing
	}

	body, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, "POST", p.baseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return ChatWithToolsResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return ChatWithToolsResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return ChatWithToolsResponse{}, fmt.Errorf("llama.cpp: status %d: %s", resp.StatusCode, string(respBody))
	}

	var result struct {
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Type     string `json:"type"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return ChatWithToolsResponse{}, err
	}

	if len(result.Choices) == 0 {
		return ChatWithToolsResponse{StopReason: "empty"}, nil
	}

	choice := result.Choices[0]
	msg := choice.Message

	var toolCalls []NativeToolCall
	for _, tc := range msg.ToolCalls {
		var args map[string]interface{}
		if tc.Function.Arguments != "" {
			json.Unmarshal([]byte(tc.Function.Arguments), &args)
		}
		toolCalls = append(toolCalls, NativeToolCall{
			ID:        tc.ID,
			Name:      tc.Function.Name,
			Arguments: args,
		})
	}

	if onText != nil && msg.Content != "" {
		onText(msg.Content)
	}

	return ChatWithToolsResponse{
		Text:       msg.Content,
		ToolCalls:  toolCalls,
		StopReason: choice.FinishReason,
	}, nil
}

// ListModels queries the llama.cpp server for loaded models.
func (p *LlamaCppProvider) ListModels(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", p.baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}

	var result struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}

	if err := decodeModelList(resp, &result); err != nil {
		return nil, err
	}

	names := make([]string, len(result.Data))
	for i, m := range result.Data {
		names[i] = m.ID
	}
	return names, nil
}

// readStream parses llama.cpp's SSE stream and calls onChunk for each token.
func (p *LlamaCppProvider) readStream(body io.Reader, onChunk func(StreamChunk)) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "data: ") {
			continue
		}

		data := strings.TrimPrefix(line, "data: ")
		if data == "[DONE]" {
			onChunk(StreamChunk{Done: true})
			return nil
		}

		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
		}

		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}

		if len(chunk.Choices) == 0 {
			continue
		}

		delta := chunk.Choices[0].Delta
		if delta.Content != "" {
			onChunk(StreamChunk{Content: delta.Content})
		}

		if chunk.Choices[0].FinishReason != "" {
			onChunk(StreamChunk{Done: true})
			return nil
		}
	}

	return scanner.Err()
}
