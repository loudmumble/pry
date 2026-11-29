package ai

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// TraceEntry is one turn in a training conversation: the context the model saw
// and the action it chose. These get collected into JSONL files for SFT.
type TraceEntry struct {
	Timestamp  int64     `json:"timestamp"`
	Provider   string    `json:"provider"`
	Model      string    `json:"model"`
	StepNum    int       `json:"step_num"`
	Messages   []Message `json:"messages"`    // Full message history up to this point
	Response   string    `json:"response"`    // Raw model response
	Action     string    `json:"action"`      // Parsed action name
	ActionJSON string    `json:"action_json"` // Full parsed action JSON
	ToolResult string    `json:"tool_result"` // What the tool returned
	ToolError  string    `json:"tool_error,omitempty"`
	IsSubagent bool      `json:"is_subagent,omitempty"`
}

// TraceSession collects all entries for one investigation run.
type TraceSession struct {
	ID        string       `json:"id"`
	StartTime int64        `json:"start_time"`
	EndTime   int64        `json:"end_time,omitempty"`
	Provider  string       `json:"provider"`
	Model     string       `json:"model"`
	Finding   string       `json:"finding"` // Input finding JSON
	Summary   string       `json:"summary,omitempty"`
	Status    string       `json:"status"`
	StepCount int          `json:"step_count"`
	Entries   []TraceEntry `json:"entries"`
}

// SFTExample is a single training example in the format most SFT frameworks expect.
type SFTExample struct {
	System string `json:"system"`
	Input  string `json:"input"`
	Output string `json:"output"`
}

// TraceLogger records investigation traces for SFT training data generation.
type TraceLogger struct {
	mu      sync.Mutex
	dir     string
	enabled bool
	current *TraceSession
}

// NewTraceLogger creates a trace logger that writes to the given directory.
func NewTraceLogger(dir string, enabled bool) *TraceLogger {
	return &TraceLogger{
		dir:     dir,
		enabled: enabled,
	}
}

// SetEnabled toggles trace logging on/off.
func (t *TraceLogger) SetEnabled(enabled bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.enabled = enabled
}

// IsEnabled returns whether tracing is active.
func (t *TraceLogger) IsEnabled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.enabled
}

// StartSession begins a new trace session for an investigation.
func (t *TraceLogger) StartSession(provider, model, finding string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled {
		return
	}
	t.current = &TraceSession{
		ID:        fmt.Sprintf("trace-%d", time.Now().UnixMilli()),
		StartTime: time.Now().UnixMilli(),
		Provider:  provider,
		Model:     model,
		Finding:   finding,
		Status:    "running",
	}
}

// LogStep records one agent step (model response + tool execution).
func (t *TraceLogger) LogStep(stepNum int, messages []Message, response string, action AgentAction, toolResult string, toolError string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.current == nil {
		return
	}

	// Copy messages to avoid mutation
	msgCopy := make([]Message, len(messages))
	copy(msgCopy, messages)

	t.current.Entries = append(t.current.Entries, TraceEntry{
		Timestamp:  time.Now().UnixMilli(),
		Provider:   t.current.Provider,
		Model:      t.current.Model,
		StepNum:    stepNum,
		Messages:   msgCopy,
		Response:   response,
		Action:     action.Action,
		ActionJSON: string(action.Params),
		ToolResult: toolResult,
		ToolError:  toolError,
	})
	t.current.StepCount = len(t.current.Entries)
}

// EndSession finalizes and persists the current trace session.
func (t *TraceLogger) EndSession(status string, summary string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.current == nil {
		return nil
	}

	t.current.EndTime = time.Now().UnixMilli()
	t.current.Status = status
	t.current.Summary = summary

	// Persist the session
	if err := os.MkdirAll(t.dir, 0700); err != nil {
		return fmt.Errorf("create trace dir: %w", err)
	}

	// Write raw session trace (for inspection/replay)
	sessionPath := filepath.Join(t.dir, t.current.ID+".json")
	sessionData, err := json.MarshalIndent(t.current, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	if err := os.WriteFile(sessionPath, sessionData, 0600); err != nil {
		return fmt.Errorf("write session: %w", err)
	}

	// Append SFT examples to the training JSONL file
	sftPath := filepath.Join(t.dir, "sft_training_data.jsonl")
	f, err := os.OpenFile(sftPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open sft file: %w", err)
	}
	defer f.Close()

	examples := t.current.toSFTExamples()
	for _, ex := range examples {
		ex.Input = redactSecrets(ex.Input)
		ex.Output = redactSecrets(ex.Output)
		line, err := json.Marshal(ex)
		if err != nil {
			continue
		}
		f.Write(line)
		f.Write([]byte("\n"))
	}

	t.current = nil
	return nil
}

var secretLineRe = regexp.MustCompile(`(?im)^(\s*(?:authorization|cookie|set-cookie|proxy-authorization|x-api-key|x-auth-token)\s*:\s*).*$`)
var secretJSONRe = regexp.MustCompile(`(?i)("(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|password|secret|token)"\s*:\s*)"[^"]*"`)

func redactSecrets(s string) string {
	s = secretLineRe.ReplaceAllString(s, `${1}<REDACTED>`)
	s = secretJSONRe.ReplaceAllString(s, `${1}"<REDACTED>"`)
	return s
}

// toSFTExamples converts a trace session into SFT training examples.
// Each step becomes one example: system prompt + conversation history → correct tool call.
// Only successful steps are included (no errors, no parse failures).
func (s *TraceSession) toSFTExamples() []SFTExample {
	var examples []SFTExample

	for _, entry := range s.Entries {
		// Skip steps that had errors
		if entry.ToolError != "" {
			continue
		}
		// Skip if action couldn't be parsed (response was garbage)
		if entry.Action == "" {
			continue
		}

		// Build the input: everything the model saw before responding
		var inputParts []string
		for _, msg := range entry.Messages {
			if msg.Role == "system" {
				continue // System prompt goes in the system field
			}
			inputParts = append(inputParts, fmt.Sprintf("[%s]: %s", msg.Role, msg.Content))
		}

		// Extract system prompt
		systemPrompt := ""
		for _, msg := range entry.Messages {
			if msg.Role == "system" {
				systemPrompt = msg.Content
				break
			}
		}

		// The output is the clean JSON action (what we want the model to produce)
		actionJSON := fmt.Sprintf(`{"action": "%s", "params": %s}`, entry.Action, entry.ActionJSON)

		examples = append(examples, SFTExample{
			System: systemPrompt,
			Input:  strings.Join(inputParts, "\n\n"),
			Output: actionJSON,
		})
	}

	return examples
}

// ListTraces returns the IDs and metadata of all saved trace sessions.
func (t *TraceLogger) ListTraces() ([]TraceSessionMeta, error) {
	t.mu.Lock()
	dir := t.dir
	t.mu.Unlock()

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var metas []TraceSessionMeta
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || entry.Name() == "sft_training_data.jsonl" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var session TraceSession
		if err := json.Unmarshal(data, &session); err != nil {
			continue
		}
		metas = append(metas, TraceSessionMeta{
			ID:        session.ID,
			StartTime: session.StartTime,
			Provider:  session.Provider,
			Model:     session.Model,
			Status:    session.Status,
			StepCount: session.StepCount,
			Finding:   truncateOutput(session.Finding, 100),
		})
	}
	return metas, nil
}

// TraceSessionMeta is a lightweight summary of a trace session.
type TraceSessionMeta struct {
	ID        string `json:"id"`
	StartTime int64  `json:"start_time"`
	Provider  string `json:"provider"`
	Model     string `json:"model"`
	Status    string `json:"status"`
	StepCount int    `json:"step_count"`
	Finding   string `json:"finding"`
}

// GetTrainingDataPath returns the path to the JSONL training data file.
func (t *TraceLogger) GetTrainingDataPath() string {
	return filepath.Join(t.dir, "sft_training_data.jsonl")
}

// TrainingDataStats returns stats about the accumulated training data.
func (t *TraceLogger) TrainingDataStats() (examples int, sizeBytes int64, err error) {
	path := t.GetTrainingDataPath()
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	sizeBytes = info.Size()

	data, err := os.ReadFile(path)
	if err != nil {
		return 0, sizeBytes, nil
	}
	examples = len(strings.Split(strings.TrimSpace(string(data)), "\n"))
	return examples, sizeBytes, nil
}
