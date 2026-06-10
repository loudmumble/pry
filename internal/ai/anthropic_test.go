package ai

import "testing"

// An assistant turn that emitted tool calls must be rebuilt with tool_use
// content blocks, so the tool_result blocks sent next iteration pair with a
// matching tool_use (otherwise the Anthropic API rejects the request).
func TestBuildAnthropicMessages_ReconstructsToolUse(t *testing.T) {
	messages := []Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "find bugs"},
		{Role: "assistant", Content: "checking", ToolCalls: []NativeToolCall{
			{ID: "toolu_1", Name: "scan_url", Arguments: map[string]interface{}{"url": "http://x"}},
		}},
	}

	system, msgs := buildAnthropicMessages(messages)
	if system != "sys" {
		t.Fatalf("system = %q", system)
	}
	if len(msgs) != 2 { // system is hoisted out, user + assistant remain
		t.Fatalf("expected 2 messages, got %d", len(msgs))
	}

	var foundToolUse bool
	for _, b := range msgs[1].Content {
		if b.OfToolUse != nil {
			foundToolUse = true
			if b.OfToolUse.ID != "toolu_1" {
				t.Errorf("tool_use id = %q, want toolu_1", b.OfToolUse.ID)
			}
			if b.OfToolUse.Name != "scan_url" {
				t.Errorf("tool_use name = %q, want scan_url", b.OfToolUse.Name)
			}
		}
	}
	if !foundToolUse {
		t.Fatal("assistant message is missing a tool_use block")
	}
}

// An assistant turn with no tool calls stays a plain text message.
func TestBuildAnthropicMessages_PlainAssistant(t *testing.T) {
	_, msgs := buildAnthropicMessages([]Message{
		{Role: "assistant", Content: "just text"},
	})
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	for _, b := range msgs[0].Content {
		if b.OfToolUse != nil {
			t.Fatal("plain assistant message should not contain a tool_use block")
		}
	}
}
