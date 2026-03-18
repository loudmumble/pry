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
}

func DefaultConfig() Config {
	return Config{
		ActiveProvider: "ollama",
		Providers: map[string]ProviderConfig{
			"ollama":    {Type: "ollama", BaseURL: "http://localhost:11434", Model: "qwen3-coder"},
			"anthropic": {Type: "anthropic", BaseURL: "https://api.anthropic.com", Model: "claude-sonnet-4-20250514"},
			"openai":    {Type: "openai", BaseURL: "https://api.openai.com/v1", Model: "gpt-4o"},
			"google":    {Type: "openai", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai", Model: "gemini-2.5-flash"},
		},
		SystemPrompt: "You are Proteus AI, a security analysis assistant integrated into the Proteus web security testing platform. Analyze HTTP traffic, identify vulnerabilities, suggest exploitation techniques, and provide remediation guidance. Be precise, technical, and actionable. Reference specific CVEs, OWASP categories, and tool commands when relevant.",
	}
}

type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
	config    Config
}

func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]Provider),
		config:    DefaultConfig(),
	}
}

func (r *Registry) Register(name string, p Provider) {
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
	for name, pc := range r.config.Providers {
		switch pc.Type {
		case "ollama":
			r.Register(name, NewOllamaProvider(pc.BaseURL))
		case "anthropic":
			r.Register(name, NewAnthropicProvider(pc.BaseURL, pc.APIKey))
		case "openai":
			r.Register(name, NewOpenAIProvider(name, pc.BaseURL, pc.APIKey))
		}
	}
}

func (r *Registry) SaveConfig(dir string) error {
	data, err := json.MarshalIndent(r.config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ai_config.json"), data, 0644)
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
	r.mu.Lock()
	r.config = cfg
	r.mu.Unlock()
	r.InitProviders()
	return nil
}
