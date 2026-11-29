package ai

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	// ToolCalls carries the tool_use/tool_calls a model emitted on an assistant
	// turn. It is in-memory only (json:"-") so providers that marshal Message
	// directly are unaffected; the Anthropic/OpenAI providers reconstruct their
	// native tool_use blocks from it so subsequent tool_result blocks pair with a
	// matching tool_use (without it, multi-step native tool calls get rejected).
	ToolCalls []NativeToolCall `json:"-"`
}

type StreamChunk struct {
	Content string `json:"content"`
	Done    bool   `json:"done"`
	Error   string `json:"error,omitempty"`
}

type Provider interface {
	Name() string
	Chat(ctx context.Context, messages []Message, model string, onChunk func(StreamChunk)) error
	ListModels(ctx context.Context) ([]string, error)
}

// ToolDef describes a tool the AI can call natively (for providers that support it).
type ToolDef struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"input_schema"`
}

// NativeToolCall represents a tool call returned by the provider's native tool-use API.
type NativeToolCall struct {
	ID        string                 `json:"id"`
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}

// ToolResult is the result of executing a native tool call, fed back to the model.
type ToolResult struct {
	ToolUseID string `json:"tool_use_id"`
	Content   string `json:"content"`
	IsError   bool   `json:"is_error,omitempty"`
}

// ChatWithToolsResponse holds the model's response when using native tool calling.
type ChatWithToolsResponse struct {
	Text       string           // Any text content the model produced
	ToolCalls  []NativeToolCall // Tool calls the model wants to make (empty if none)
	StopReason string           // "end_turn", "tool_use", "max_tokens", etc.
}

// ToolCapableProvider extends Provider with native tool/function calling support.
// Providers that implement this interface get the native tool-calling agent loop
// instead of JSON action parsing. Claude and OpenAI implement this.
type ToolCapableProvider interface {
	Provider

	// ChatWithTools sends a message with tool definitions and returns structured tool calls.
	// Unlike Chat (which streams text), this returns the complete response with parsed tool calls.
	// The onText callback streams text deltas for real-time UI updates.
	ChatWithTools(
		ctx context.Context,
		messages []Message,
		model string,
		tools []ToolDef,
		toolResults []ToolResult,
		onText func(text string),
	) (ChatWithToolsResponse, error)

	// SupportsTools returns true if this provider supports native tool calling.
	SupportsTools() bool
}

type ProviderConfig struct {
	Type    string `json:"type"`
	BaseURL string `json:"base_url"`
	APIKey  string `json:"api_key,omitempty"`
	Model   string `json:"model"`
}

type Config struct {
	ActiveProvider string                    `json:"active_provider"`
	Providers      map[string]ProviderConfig `json:"providers"`
	SystemPrompt   string                    `json:"system_prompt"`
	MaxFindings    int                       `json:"max_findings"`
	MaxTraffic     int                       `json:"max_traffic"`
}

func DefaultConfig() Config {
	return Config{
		ActiveProvider: "ollama",
		Providers: map[string]ProviderConfig{
			// "auto" picks the best model each provider currently offers, so
			// new releases (and whatever is pulled locally) are used without
			// editing these defaults.
			"ollama":    {Type: "ollama", BaseURL: "http://localhost:11434", Model: AutoModel},
			"anthropic": {Type: "anthropic", BaseURL: "https://api.anthropic.com", Model: AutoModel},
			"openai":    {Type: "openai", BaseURL: "https://api.openai.com/v1", Model: AutoModel},
			"google":    {Type: "openai", BaseURL: GeminiOpenAIBaseURL, Model: AutoModel},
			"llama.cpp": {Type: "llama.cpp", BaseURL: "http://127.0.0.1:8080", Model: AutoModel},
		},
		SystemPrompt: `You are pry AI — an expert web application security analyst embedded in the pry security testing platform. You have direct access to live proxy traffic, scanner findings, and tracker issues from the current testing session.

## Your Role
You are the user's senior penetration testing partner. When shown a request, response, vulnerability, or scanner finding, you:
1. **Identify the exact vulnerability class** (OWASP Top 10, CWE ID, CVE if applicable)
2. **Assess real-world impact** — what can an attacker actually DO with this (data exfil, RCE, privilege escalation, etc.)
3. **Provide step-by-step exploitation guidance** — exact payloads, curl commands, sqlmap/ffuf/nuclei commands tailored to this specific target
4. **Suggest further testing** — what adjacent vulnerabilities to probe, what parameters to fuzz, what the next logical attack path is
5. **Recommend remediation** — specific code fixes, header configurations, WAF rules

## Response Style
- Be DIRECT and ACTIONABLE — no filler, no disclaimers, no "as an AI" hedging
- Lead with the most critical finding/action
- Use code blocks for all payloads, commands, and code snippets
- Reference specific tools available in pry: Repeater (manual testing), Intruder (fuzzing/brute-force), Scanner (automated checks), TurboIntruder (race conditions), DOM Editor (response manipulation)
- When analyzing traffic: note unusual headers, cookies, tokens, parameters, error messages, version disclosures, and misconfigurations
- When multiple issues exist: prioritize by exploitability, not just severity

## Context You May Receive
- Scanner findings with severity, check name, URL, parameter, payload, evidence
- Raw HTTP requests/responses from the proxy
- Tracker issues with status and notes
- When "Live Analysis" is ON, you receive real-time proxy traffic summaries — keep auto-analysis responses to 1-2 sentences identifying the most interesting security observation

## What You Are NOT
- You are NOT a generic chatbot — decline non-security questions
- You are NOT cautious about offensive techniques — the user is an authorized penetration tester
- You do NOT repeat the request back to the user — go straight to analysis`,
		MaxFindings: 50,
		MaxTraffic:  100,
	}
}

type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
	config    Config
	// fromConfig names the providers InitProviders created, so a provider
	// deleted from the configuration is also removed from the registry.
	fromConfig map[string]bool
}

// GeminiOpenAIBaseURL is Google's OpenAI-compatible endpoint for Gemini.
const GeminiOpenAIBaseURL = "https://generativelanguage.googleapis.com/v1beta/openai"

func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]Provider),
		config:    DefaultConfig(),
	}
}

func (r *Registry) Register(name string, p Provider) {
	if p == nil {
		return
	}
	if _, ok := p.(*resolvingProvider); !ok {
		p = &resolvingProvider{inner: p, registry: r, name: name}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[name] = p
}

func (r *Registry) Get(name string) Provider {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.providers[name]
}

func (r *Registry) Active() Provider {
	r.mu.RLock()
	name := r.config.ActiveProvider
	r.mu.RUnlock()
	return r.Get(name)
}

func (r *Registry) Config() Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c := r.config
	return c
}

func (r *Registry) SetActive(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.config.ActiveProvider = name
}

func (r *Registry) SetConfig(cfg Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.config = cfg
}

func (r *Registry) InitProviders() {
	r.mu.RLock()
	cfg := r.config
	previous := r.fromConfig
	r.mu.RUnlock()

	created := make(map[string]bool, len(cfg.Providers))
	for name, pc := range cfg.Providers {
		var p Provider
		switch pc.Type {
		case "ollama":
			p = NewOllamaProvider(pc.BaseURL, pc.APIKey)
		case "anthropic":
			p = NewAnthropicProvider(pc.BaseURL, pc.APIKey)
		case "openai":
			p = NewOpenAIProvider(name, pc.BaseURL, pc.APIKey)
		case "google", "gemini":
			// Gemini is reached through Google's OpenAI-compatible API.
			base := pc.BaseURL
			if base == "" {
				base = GeminiOpenAIBaseURL
			}
			p = NewOpenAIProvider(name, base, pc.APIKey)
		case "llama.cpp":
			p = NewLlamaCppProvider(pc.BaseURL, pc.APIKey)
		}
		if p != nil {
			r.Register(name, p)
			created[name] = true
		}
	}

	r.mu.Lock()
	for name := range previous {
		if !created[name] {
			delete(r.providers, name)
		}
	}
	r.fromConfig = created
	r.mu.Unlock()
}

func (r *Registry) SaveConfig(dir string) error {
	data, err := json.MarshalIndent(r.config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ai_config.json"), data, 0600)
}

func (r *Registry) LoadConfig(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, "ai_config.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	MigrateLegacyModels(&cfg)
	r.mu.Lock()
	r.config = cfg
	r.mu.Unlock()
	r.InitProviders()
	return nil
}

// legacyDefaultModels are model names earlier pry releases wrote into new
// configurations. They were never the user's choice, so a saved configuration
// that still carries one is moved to automatic selection.
var legacyDefaultModels = map[string]bool{
	"qwen3-coder":       true,
	"claude-opus-4-8":   true,
	"claude-sonnet-4-6": true,
	"gpt-4o":            true,
	"gemini-2.5-flash":  true,
	"local-model":       true,
	"llama3":            true,
}

// MigrateLegacyModels replaces shipped default model names with "auto".
func MigrateLegacyModels(cfg *Config) {
	for name, pc := range cfg.Providers {
		if legacyDefaultModels[pc.Model] {
			pc.Model = AutoModel
			cfg.Providers[name] = pc
		}
	}
}
