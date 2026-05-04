package bountyagent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type ProviderType string

const (
	ProviderOllama   ProviderType = "ollama"
	ProviderLlamaCpp ProviderType = "llama.cpp"
)

type ProviderEndpoint struct {
	Type      ProviderType `json:"type"`
	BaseURL   string       `json:"base_url"`
	APIToken  string       `json:"api_token,omitempty"`
	Timeout   int          `json:"timeout"`
	MaxTokens int          `json:"max_tokens,omitempty"`
	Enabled   bool         `json:"enabled"`
}

func DefaultProviderEndpoints() map[string]ProviderEndpoint {
	return map[string]ProviderEndpoint{
		"ollama": {
			Type:      ProviderOllama,
			BaseURL:   "http://127.0.0.1:11434",
			Timeout:   120,
			MaxTokens: 8192,
			Enabled:   true,
		},
		"llama.cpp": {
			Type:      ProviderLlamaCpp,
			BaseURL:   "http://127.0.0.1:8080",
			Timeout:   300,
			MaxTokens: 32768,
			Enabled:   false,
		},
	}
}

type TierConfig struct {
	Orchestrator int `json:"orchestrator"`
	Coder        int `json:"coder"`
	Oracle       int `json:"oracle"`
	Security     int `json:"security"`
	Critique     int `json:"critique"`
}

func DefaultTierConfig() TierConfig {
	return TierConfig{
		Orchestrator: 1,
		Coder:        1,
		Oracle:       2,
		Security:     1,
		Critique:     2,
	}
}

func (t *TierConfig) RoleTier(role string) int {
	switch role {
	case "orchestrator":
		return t.Orchestrator
	case "coder":
		return t.Coder
	case "oracle":
		return t.Oracle
	case "security":
		return t.Security
	case "critique":
		return t.Critique
	default:
		return 2
	}
}

type RoleConfig struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	BaseURL  string `json:"base_url,omitempty"`
}

type ModelRoles struct {
	Orchestrator RoleConfig `json:"orchestrator"`
	Coder        RoleConfig `json:"coder"`
	Oracle       RoleConfig `json:"oracle"`
	Security     RoleConfig `json:"security"`
	Critique     RoleConfig `json:"critique"`
}

func LoadModelRoles() ModelRoles {
	roles := DefaultModelRoles()

	home, err := os.UserHomeDir()
	if err == nil {
		data, readErr := os.ReadFile(filepath.Join(home, ".pry", "bounty_models.json"))
		if readErr == nil {
			json.Unmarshal(data, &roles)
		}
	}

	globalProvider := os.Getenv("PRY_BOUNTY_PROVIDER")

	envOverrides := []struct {
		envModel    string
		envProvider string
		envBaseURL  string
		role        *RoleConfig
	}{
		{"PRY_BOUNTY_ORCHESTRATOR_MODEL", "PRY_BOUNTY_ORCHESTRATOR_PROVIDER", "PRY_BOUNTY_ORCHESTRATOR_URL", &roles.Orchestrator},
		{"PRY_BOUNTY_CODER_MODEL", "PRY_BOUNTY_CODER_PROVIDER", "PRY_BOUNTY_CODER_URL", &roles.Coder},
		{"PRY_BOUNTY_ORACLE_MODEL", "PRY_BOUNTY_ORACLE_PROVIDER", "PRY_BOUNTY_ORACLE_URL", &roles.Oracle},
		{"PRY_BOUNTY_SECURITY_MODEL", "PRY_BOUNTY_SECURITY_PROVIDER", "PRY_BOUNTY_SECURITY_URL", &roles.Security},
		{"PRY_BOUNTY_CRITIQUE_MODEL", "PRY_BOUNTY_CRITIQUE_PROVIDER", "PRY_BOUNTY_CRITIQUE_URL", &roles.Critique},
	}

	for _, eo := range envOverrides {
		if v := os.Getenv(eo.envModel); v != "" {
			eo.role.Model = v
		}
		if v := os.Getenv(eo.envProvider); v != "" {
			eo.role.Provider = v
		} else if globalProvider != "" {
			eo.role.Provider = globalProvider
		}
		if v := os.Getenv(eo.envBaseURL); v != "" {
			eo.role.BaseURL = v
		}
	}

	return roles
}

func SaveModelRoles(roles ModelRoles) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".pry")
	os.MkdirAll(dir, 0755)
	data, err := json.MarshalIndent(roles, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "bounty_models.json"), data, 0600)
}

type ProviderEndpointsConfig struct {
	Endpoints map[string]ProviderEndpoint `json:"endpoints"`
	Tier      TierConfig                  `json:"tier"`
}

func LoadProviderEndpoints() *ProviderEndpointsConfig {
	cfg := &ProviderEndpointsConfig{
		Endpoints: DefaultProviderEndpoints(),
		Tier:      DefaultTierConfig(),
	}

	home, err := os.UserHomeDir()
	if err == nil {
		data, readErr := os.ReadFile(filepath.Join(home, ".pry", "bounty_providers.json"))
		if readErr == nil {
			json.Unmarshal(data, cfg)
		}
	}

	if v := os.Getenv("PRY_OLLAMA_URL"); v != "" {
		if ep, ok := cfg.Endpoints["ollama"]; ok {
			ep.BaseURL = v
			ep.Enabled = true
			cfg.Endpoints["ollama"] = ep
		}
	}
	if v := os.Getenv("PRY_LLAMACPP_URL"); v != "" {
		if ep, ok := cfg.Endpoints["llama.cpp"]; ok {
			ep.BaseURL = v
			ep.Enabled = true
			cfg.Endpoints["llama.cpp"] = ep
		}
	}

	return cfg
}

func SaveProviderEndpoints(cfg *ProviderEndpointsConfig) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".pry")
	os.MkdirAll(dir, 0755)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "bounty_providers.json"), data, 0600)
}

func ResolveRoleProviderURL(role RoleConfig, endpoints map[string]ProviderEndpoint) (string, bool) {
	if role.BaseURL != "" {
		return role.BaseURL, true
	}
	if ep, ok := endpoints[role.Provider]; ok && ep.Enabled {
		return ep.BaseURL, true
	}
	return "", false
}

func DefaultModelRoles() ModelRoles {
	return ModelRoles{
		Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
		Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
		Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
		Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
		Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
	}
}

type EngagementPreset struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Roles       ModelRoles `json:"roles"`
	ScanProfile string     `json:"scan_profile"`
}

func DefaultPresets() []EngagementPreset {
	return []EngagementPreset{
		{
			ID:          "webapp",
			Name:        "Web App (General)",
			Description: "Full-depth scan against standard web applications — covers OWASP Top 10, auth, injection, logic flaws",
			ScanProfile: "deep",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
				Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
			},
		},
		{
			ID:          "api",
			Name:        "API / REST / GraphQL",
			Description: "API-focused scan — injection, IDOR, auth bypass, mass assignment, GraphQL introspection",
			ScanProfile: "api",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
				Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
			},
		},
		{
			ID:          "spa",
			Name:        "SPA / JavaScript",
			Description: "Single-page app focus — DOM XSS, client-side prototype pollution, JS secret leaks, source maps",
			ScanProfile: "deep",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
				Critique:     RoleConfig{Provider: "ollama", Model: "devstral:latest"},
			},
		},
		{
			ID:          "mobile",
			Name:        "Mobile Backend",
			Description: "Mobile app backend testing — API keys, certificate pinning bypass, IDOR, auth token replay",
			ScanProfile: "api",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
				Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
			},
		},
		{
			ID:          "source",
			Name:        "Source Code Audit",
			Description: "Source code analysis via Phantom — SAST + AI-driven vuln hunting in source files",
			ScanProfile: "passive",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
				Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
			},
		},
		{
			ID:          "wasm",
			Name:        "WASM Binary",
			Description: "WebAssembly binary analysis — disassembly, CFG, memory bugs, JS bridge, function fuzzing",
			ScanProfile: "deep",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "glm-4.7-flash:latest"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b"},
				Critique:     RoleConfig{Provider: "ollama", Model: "mistral-small3.2:latest"},
			},
		},
		{
			ID:          "speedrun",
			Name:        "Bug Bounty Speed Run",
			Description: "Maximum speed, minimum depth — quick wins across many targets. Critique disabled for throughput.",
			ScanProfile: "quick",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3.5:9b"},
				Critique:     RoleConfig{Provider: "", Model: ""},
			},
		},
		{
			ID:          "dual",
			Name:        "Dual-Provider (Tiered)",
			Description: "Two-server config: llama.cpp (turbo quant) for heavy roles, ollama for fast validation. Maximizes VRAM utilization.",
			ScanProfile: "deep",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "llama.cpp", Model: "qwen3.5-35b-turbo", BaseURL: "http://127.0.0.1:8080"},
				Coder:        RoleConfig{Provider: "llama.cpp", Model: "qwen3-coder-30b-turbo", BaseURL: "http://127.0.0.1:8080"},
				Oracle:       RoleConfig{Provider: "ollama", Model: "qwen3.5:9b", BaseURL: "http://127.0.0.1:11434"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3.5:14b", BaseURL: "http://127.0.0.1:11434"},
				Critique:     RoleConfig{Provider: "ollama", Model: "devstral:latest", BaseURL: "http://127.0.0.1:11434"},
			},
		},
		{
			ID:          "dual-reverse",
			Name:        "Dual-Provider (Ollama Heavy, llama.cpp Light)",
			Description: "Ollama on dedicated GPU for heavy models, llama.cpp for fast CPU-bound tasks",
			ScanProfile: "deep",
			Roles: ModelRoles{
				Orchestrator: RoleConfig{Provider: "ollama", Model: "qwen3.5:35b", BaseURL: "http://127.0.0.1:11434"},
				Coder:        RoleConfig{Provider: "ollama", Model: "qwen3-coder:latest", BaseURL: "http://127.0.0.1:11434"},
				Oracle:       RoleConfig{Provider: "llama.cpp", Model: "qwen3.5-9b-turbo", BaseURL: "http://127.0.0.1:8080"},
				Security:     RoleConfig{Provider: "ollama", Model: "qwen3:14b", BaseURL: "http://127.0.0.1:11434"},
				Critique:     RoleConfig{Provider: "llama.cpp", Model: "mistral-small-24b-turbo", BaseURL: "http://127.0.0.1:8080"},
			},
		},
	}
}

func GetPreset(id string) *EngagementPreset {
	for _, p := range DefaultPresets() {
		if p.ID == id {
			return &p
		}
	}
	return nil
}

func ExampleModelRolesJSON() string {
	return `{
  "orchestrator": {
    "provider": "ollama",
    "model": "qwen3.5:35b",
    "base_url": ""
  },
  "coder": {
    "provider": "ollama",
    "model": "qwen3-coder:latest",
    "base_url": ""
  },
  "oracle": {
    "provider": "ollama",
    "model": "qwen3.5:9b",
    "base_url": ""
  },
  "security": {
    "provider": "ollama",
    "model": "qwen3:14b",
    "base_url": ""
  },
  "critique": {
    "provider": "ollama",
    "model": "mistral-small3.2:latest",
    "base_url": ""
  }
}

Roles:
  orchestrator — Plans attacks, generates hypotheses, drives the hunt loop.
                 Needs strong reasoning. Best: qwen3.5:35b or larger.
  coder        — Writes payloads, generates exploit code, crafts HTTP requests.
                 Needs code generation. Best: qwen3-coder or devstral.
  oracle       — Fast yes/no validation decisions, structured JSON output.
                 Needs speed over depth. Best: qwen3.5:9b or glm-4.7-flash.
  security     — Vulnerability analysis, attack chain reasoning.
                 Fine-tune candidate. Best: qwen3:14b or custom fine-tune.
  critique     — Independent reproduction on clean session.
                 MUST differ from orchestrator (Carlini: correlated errors).
                 Best: mistral-small3.2 or devstral (different family).

Per-role base_url:
  Set base_url to override the provider default for each role.
  Leave empty ("") to use the provider's default endpoint from bounty_providers.json.
  Example (two-server config):
    orchestrator → llama.cpp:8080 (turbo quant, large model)
    oracle       → ollama:11434  (fast, small model)

Two-Tier Routing (bounty_providers.json):
  {
    "endpoints": {
      "ollama":  { "type": "ollama",    "base_url": "http://127.0.0.1:11434", "timeout": 120, "enabled": true },
      "llama.cpp": { "type": "llama.cpp", "base_url": "http://127.0.0.1:8080",  "timeout": 300, "enabled": true }
    },
    "tier": {
      "orchestrator": 1,  // Tier 1 = heavy (llama.cpp)
      "coder":        1,
      "oracle":       2,  // Tier 2 = light (ollama)
      "security":     1,
      "critique":     2
    }
  }
  Tier 1 uses llama.cpp (turbo quants), Tier 2 uses ollama (fast models).

Engagement presets: webapp, api, spa, mobile, source, wasm, speedrun, dual, dual-reverse
  Use: pry bounty hunt <target-id> --preset dual

Environment variables (override file + per-role):
  PRY_BOUNTY_PROVIDER=ollama              (global provider for all roles)
  PRY_BOUNTY_ORCHESTRATOR_MODEL=qwen3.5:35b
  PRY_BOUNTY_ORCHESTRATOR_PROVIDER=llama.cpp
  PRY_BOUNTY_ORCHESTRATOR_URL=http://127.0.0.1:8080
  PRY_BOUNTY_CODER_MODEL=qwen3-coder:latest
  PRY_BOUNTY_ORACLE_MODEL=qwen3.5:9b
  PRY_BOUNTY_SECURITY_MODEL=qwen3:14b
  PRY_BOUNTY_CRITIQUE_MODEL=mistral-small3.2:latest
  PRY_OLLAMA_URL=http://127.0.0.1:11434   (provider-level base URL override)
  PRY_LLAMACPP_URL=http://127.0.0.1:8080  (provider-level base URL override)
`
}

func ExampleProvidersJSON() string {
	return `{
  "endpoints": {
    "ollama": {
      "type": "ollama",
      "base_url": "http://127.0.0.1:11434",
      "timeout": 120,
      "max_tokens": 8192,
      "enabled": true
    },
    "llama.cpp": {
      "type": "llama.cpp",
      "base_url": "http://127.0.0.1:8080",
      "timeout": 300,
      "max_tokens": 32768,
      "enabled": false
    }
  },
  "tier": {
    "orchestrator": 1,
    "coder": 1,
    "oracle": 2,
    "security": 1,
    "critique": 2
  }
}

endpoints: Defines the model servers you want to use.
  ollama    -> Default: http://127.0.0.1:11434 (fast model serving)
  llama.cpp -> Default: http://127.0.0.1:8080  (turbo quants, large context)

tier: Maps each role to tier 1 (heavy) or tier 2 (light).
  Roles assigned to tier 1 use the first enabled provider's model.
  Roles assigned to tier 2 use the second enabled provider.
  Enable both for a true dual-server setup:

  Example dual-server:
    "llama.cpp": { ... "enabled": true }
    Tier 1 -> llama.cpp:8080 (heavy: orchestrator, coder, security)
    Tier 2 -> ollama:11434  (light: oracle, critique)

Environment overrides:
  PRY_OLLAMA_URL=http://192.168.1.100:11434    # override ollama URL
  PRY_LLAMACPP_URL=http://192.168.1.101:8080   # override llama.cpp URL
`
}

type ModelSettings struct {
	Roles     ModelRoles              `json:"roles"`
	Providers *ProviderEndpointsConfig `json:"providers"`
}

func LoadModelSettings() *ModelSettings {
	return &ModelSettings{
		Roles:     LoadModelRoles(),
		Providers: LoadProviderEndpoints(),
	}
}

func init() {
	_ = fmt.Sprintf("registered presets: webapp, api, spa, mobile, source, wasm, speedrun, dual, dual-reverse")
}
