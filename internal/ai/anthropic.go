package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

type AnthropicProvider struct {
	baseURL string
	apiKey  string
	client  anthropic.Client
}

func NewAnthropicProvider(baseURL, apiKey string) *AnthropicProvider {
	// Only set an explicit API key when one was configured. Passing
	// WithAPIKey("") would overwrite the key the SDK reads from the
	// ANTHROPIC_API_KEY environment variable, breaking the standard env-based
	// auth workflow with a 401.
	opts := []option.RequestOption{}
	if apiKey != "" {
		opts = append(opts, option.WithAPIKey(apiKey))
	}
	if baseURL != "" && baseURL != "https://api.anthropic.com" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}

	return &AnthropicProvider{
		baseURL: baseURL,
		apiKey:  apiKey,
		client:  anthropic.NewClient(opts...),
	}
}

// ModelListIsComplete: the model list names every model this provider serves.
func (p *AnthropicProvider) ModelListIsComplete() bool { return true }

func (p *AnthropicProvider) Name() string { return "anthropic" }

func (p *AnthropicProvider) SupportsTools() bool { return true }

// Chat implements the basic Provider interface — streaming text only (no tools).
func (p *AnthropicProvider) Chat(ctx context.Context, messages []Message, model string, onChunk func(StreamChunk)) error {
	system, msgs := buildAnthropicMessages(messages)

	params := anthropic.MessageNewParams{
		Model:     model,
		MaxTokens: 8192,
		Messages:  msgs,
	}
	if system != "" {
		params.System = []anthropic.TextBlockParam{{Text: system}}
	}

	stream := p.client.Messages.NewStreaming(ctx, params)
	for stream.Next() {
		event := stream.Current()
		switch event.Type {
		case "content_block_delta":
			if event.Delta.Type == "text_delta" {
				onChunk(StreamChunk{Content: event.Delta.Text})
			}
		case "message_stop":
			onChunk(StreamChunk{Done: true})
		}
	}
	if err := stream.Err(); err != nil {
		return fmt.Errorf("anthropic stream: %w", err)
	}
	return nil
}

// ChatWithTools implements the ToolCapableProvider interface — native tool calling.
func (p *AnthropicProvider) ChatWithTools(
	ctx context.Context,
	messages []Message,
	model string,
	tools []ToolDef,
	toolResults []ToolResult,
	onText func(text string),
) (ChatWithToolsResponse, error) {
	system, msgs := buildAnthropicMessages(messages)

	// Append tool results as user messages with tool_result content blocks
	if len(toolResults) > 0 {
		var resultBlocks []anthropic.ContentBlockParamUnion
		for _, tr := range toolResults {
			resultBlocks = append(resultBlocks, anthropic.NewToolResultBlock(
				tr.ToolUseID,
				tr.Content,
				tr.IsError,
			))
		}
		msgs = append(msgs, anthropic.NewUserMessage(resultBlocks...))
	}

	// Convert tool definitions to Anthropic format
	var anthropicTools []anthropic.ToolUnionParam
	for _, t := range tools {
		schemaJSON, _ := json.Marshal(t.InputSchema)
		anthropicTools = append(anthropicTools, anthropic.ToolUnionParam{
			OfTool: &anthropic.ToolParam{
				Name:        t.Name,
				Description: anthropic.String(t.Description),
				InputSchema: anthropic.ToolInputSchemaParam{
					Properties: json.RawMessage(schemaJSON),
				},
			},
		})
	}

	params := anthropic.MessageNewParams{
		Model:     model,
		MaxTokens: 8192,
		Messages:  msgs,
		Tools:     anthropicTools,
	}
	if system != "" {
		params.System = []anthropic.TextBlockParam{{Text: system}}
	}

	// Stream the response
	stream := p.client.Messages.NewStreaming(ctx, params)

	var result ChatWithToolsResponse
	type activeBlock struct {
		id   string
		name string
		json string
	}
	activeBlocks := map[int64]*activeBlock{}

	for stream.Next() {
		event := stream.Current()
		switch event.Type {
		case "content_block_start":
			if event.ContentBlock.Type == "tool_use" {
				activeBlocks[event.Index] = &activeBlock{
					id:   event.ContentBlock.ID,
					name: event.ContentBlock.Name,
				}
			}
		case "content_block_delta":
			switch event.Delta.Type {
			case "text_delta":
				result.Text += event.Delta.Text
				if onText != nil {
					onText(event.Delta.Text)
				}
			case "input_json_delta":
				if ab, ok := activeBlocks[event.Index]; ok {
					ab.json += event.Delta.PartialJSON
				}
			}
		case "content_block_stop":
			if ab, ok := activeBlocks[event.Index]; ok {
				var args map[string]interface{}
				if ab.json != "" {
					json.Unmarshal([]byte(ab.json), &args)
				}
				if args == nil {
					args = map[string]interface{}{}
				}
				result.ToolCalls = append(result.ToolCalls, NativeToolCall{
					ID:        ab.id,
					Name:      ab.name,
					Arguments: args,
				})
				delete(activeBlocks, event.Index)
			}
		case "message_delta":
			result.StopReason = string(event.Delta.StopReason)
		}
	}
	if err := stream.Err(); err != nil {
		return result, fmt.Errorf("anthropic tool stream: %w", err)
	}

	if result.StopReason == "" {
		result.StopReason = "end_turn"
	}

	return result, nil
}

// ListModels asks the Anthropic API which models the key can use, so new
// Claude releases appear without a pry update.
func (p *AnthropicProvider) ListModels(ctx context.Context) ([]string, error) {
	key := p.apiKey
	if key == "" {
		key = os.Getenv("ANTHROPIC_API_KEY")
	}
	if key == "" {
		return nil, fmt.Errorf("no Anthropic API key: set one in AI settings or ANTHROPIC_API_KEY")
	}
	base := strings.TrimSuffix(p.baseURL, "/")
	if base == "" {
		base = "https://api.anthropic.com"
	}
	base = strings.TrimSuffix(base, "/v1")

	var names []string
	after := ""
	for page := 0; page < 20; page++ {
		u := base + "/v1/models?limit=1000"
		if after != "" {
			u += "&after_id=" + url.QueryEscape(after)
		}
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		var result struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			HasMore bool   `json:"has_more"`
			LastID  string `json:"last_id"`
		}
		err = decodeModelList(resp, &result)
		if err != nil {
			return nil, err
		}
		for _, m := range result.Data {
			names = append(names, m.ID)
		}
		if !result.HasMore || result.LastID == "" {
			break
		}
		after = result.LastID
	}
	return names, nil
}

// buildAnthropicMessages converts our Message type to Anthropic SDK format.
func buildAnthropicMessages(messages []Message) (string, []anthropic.MessageParam) {
	var system string
	var msgs []anthropic.MessageParam

	for _, m := range messages {
		switch m.Role {
		case "system":
			system = m.Content
		case "user":
			msgs = append(msgs, anthropic.NewUserMessage(
				anthropic.NewTextBlock(m.Content),
			))
		case "assistant":
			if len(m.ToolCalls) > 0 {
				// Reconstruct the assistant turn as text (optional) + tool_use
				// blocks so the following tool_result blocks reference a real
				// tool_use ID.
				var blocks []anthropic.ContentBlockParamUnion
				if m.Content != "" {
					blocks = append(blocks, anthropic.NewTextBlock(m.Content))
				}
				for _, tc := range m.ToolCalls {
					blocks = append(blocks, anthropic.NewToolUseBlock(tc.ID, tc.Arguments, tc.Name))
				}
				msgs = append(msgs, anthropic.NewAssistantMessage(blocks...))
			} else {
				msgs = append(msgs, anthropic.NewAssistantMessage(
					anthropic.NewTextBlock(m.Content),
				))
			}
		}
	}

	return system, msgs
}

// Ensure AnthropicProvider satisfies both interfaces at compile time.
var _ Provider = (*AnthropicProvider)(nil)
var _ ToolCapableProvider = (*AnthropicProvider)(nil)
