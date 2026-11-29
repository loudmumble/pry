package bountyagent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/loudmumble/pry/internal/ai"
)

type ProviderType string

const (
	ProviderOllama   ProviderType = "ollama"
	ProviderLlamaCpp ProviderType = "llama.cpp"
	// ProviderOpenAI is any OpenAI-compatible server: LM Studio, vLLM, Jan,
	// LocalAI, text-generation-webui, OpenRouter and similar.
	ProviderOpenAI ProviderType = "openai"
)

// OpenAICompatEndpoint is the endpoint name for a local OpenAI-compatible
// server (LM Studio listens on port 1234 by default).
const OpenAICompatEndpoint = "openai-compatible"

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
		OpenAICompatEndpoint: {
			Type:      ProviderOpenAI,
			BaseURL:   "http://127.0.0.1:1234/v1",
			Timeout:   300,
			MaxTokens: 32768,
			Enabled:   false,
		},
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
			migrateLegacyRoles(&roles)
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

// legacyRoleModels are the model names earlier releases shipped as role
// defaults. A saved role still on one of them is moved to automatic selection
// so it follows the provider's current models instead of a frozen pick.
var legacyRoleModels = map[string]bool{
	"qwen3.5:35b": true, "qwen3-coder:latest": true, "qwen3.5:9b": true,
	"qwen3:14b": true, "qwen3.5:14b": true, "mistral-small3.2:latest": true,
	"devstral:latest": true, "glm-4.7-flash:latest": true,
	"qwen3.5-35b-turbo": true, "qwen3-coder-30b-turbo": true,
	"qwen3.5-9b-turbo": true, "mistral-small-24b-turbo": true,
}

func migrateLegacyRoles(roles *ModelRoles) {
	for _, r := range []struct {
		rc   *RoleConfig
		role string
	}{
		{&roles.Orchestrator, ai.RoleOrchestrator},
		{&roles.Coder, ai.RoleCoder},
		{&roles.Oracle, ai.RoleOracle},
		{&roles.Security, ai.RoleSecurity},
		{&roles.Critique, ai.RoleCritique},
	} {
		if legacyRoleModels[r.rc.Model] || r.rc.Model == "" {
			r.rc.Model = ai.AutoModelFor(r.role)
		}
	}
}

// IsLegacyRoleModel reports whether model is a role default shipped by an
// earlier release.
func IsLegacyRoleModel(model string) bool { return legacyRoleModels[model] }

func SaveModelRoles(roles ModelRoles) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".pry")
	os.MkdirAll(dir, 0700)
	data, err := json.MarshalIndent(roles, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "bounty_models.json"), data, 0600)
}

type ProviderEndpointsConfig struct {
	Endpoints map[string]ProviderEndpoint `json:"endpoints"`
}

func LoadProviderEndpoints() *ProviderEndpointsConfig {
	cfg := &ProviderEndpointsConfig{
		Endpoints: DefaultProviderEndpoints(),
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
	if v := os.Getenv("PRY_OPENAI_COMPAT_URL"); v != "" {
		ep, ok := cfg.Endpoints[OpenAICompatEndpoint]
		if !ok {
			ep = DefaultProviderEndpoints()[OpenAICompatEndpoint]
		}
		ep.BaseURL = v
		ep.Enabled = true
		cfg.Endpoints[OpenAICompatEndpoint] = ep
	}

	return cfg
}

func SaveProviderEndpoints(cfg *ProviderEndpointsConfig) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".pry")
	os.MkdirAll(dir, 0700)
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

// DefaultModelRoles leaves every role on automatic selection: the provider
// is the active one from AI settings and each model is the best that provider
// currently offers for the role (see ai.RankModels). Nothing here names a
// model, so new releases and locally pulled models are used as they appear.
func DefaultModelRoles() ModelRoles {
	return autoRoles("", "")
}

// autoRoles assigns automatic models for each role. heavy is the provider for
// the planning and coding roles, light the one for fast validation; "" means
// the active AI provider.
func autoRoles(heavy, light string) ModelRoles {
	return ModelRoles{
		Orchestrator: RoleConfig{Provider: heavy, Model: ai.AutoModelFor(ai.RoleOrchestrator)},
		Coder:        RoleConfig{Provider: heavy, Model: ai.AutoModelFor(ai.RoleCoder)},
		Oracle:       RoleConfig{Provider: light, Model: ai.AutoModelFor(ai.RoleOracle)},
		Security:     RoleConfig{Provider: heavy, Model: ai.AutoModelFor(ai.RoleSecurity)},
		Critique:     RoleConfig{Provider: light, Model: ai.AutoModelFor(ai.RoleCritique)},
	}
}

type EngagementPreset struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Roles       ModelRoles `json:"roles"`
	ScanProfile string     `json:"scan_profile"`
	// Critique turns the independent critique pass on or off.
	Critique bool `json:"critique"`
}

func DefaultPresets() []EngagementPreset {
	fast := autoRoles("", "")
	// Speed run: the orchestrator plans with the fast model too.
	fast.Orchestrator.Model = ai.AutoModelFor(ai.RoleOracle)
	fast.Security.Model = ai.AutoModelFor(ai.RoleOracle)

	return []EngagementPreset{
		{
			ID:          "webapp",
			Name:        "Web App (General)",
			Description: "Full-depth scan against standard web applications — covers OWASP Top 10, auth, injection, logic flaws",
			ScanProfile: "deep",
			Critique:    true,
			Roles:       autoRoles("", ""),
		},
		{
			ID:          "api",
			Name:        "API / REST / GraphQL",
			Description: "API-focused scan — injection, IDOR, auth bypass, mass assignment, GraphQL introspection",
			ScanProfile: "api",
			Critique:    true,
			Roles:       autoRoles("", ""),
		},
		{
			ID:          "spa",
			Name:        "SPA / JavaScript",
			Description: "Single-page app focus — DOM XSS, client-side prototype pollution, JS secret leaks, source maps",
			ScanProfile: "deep",
			Critique:    true,
			Roles:       autoRoles("", ""),
		},
		{
			ID:          "mobile",
			Name:        "Mobile Backend",
			Description: "Mobile app backend testing — API keys, certificate pinning bypass, IDOR, auth token replay",
			ScanProfile: "api",
			Critique:    true,
			Roles:       autoRoles("", ""),
		},
		{
			ID:          "source",
			Name:        "Source Code Audit",
			Description: "Source code analysis via Phantom — SAST + AI-driven vuln hunting in source files",
			ScanProfile: "passive",
			Critique:    true,
			Roles:       autoRoles("", ""),
		},
		{
			ID:          "wasm",
			Name:        "WASM Binary",
			Description: "WebAssembly binary analysis — disassembly, CFG, memory bugs, JS bridge, function fuzzing",
			ScanProfile: "deep",
			Critique:    true,
			Roles:       autoRoles("", ""),
		},
		{
			ID:          "speedrun",
			Name:        "Bug Bounty Speed Run",
			Description: "Maximum speed, minimum depth — quick wins across many targets. Fast models everywhere; critique disabled for throughput.",
			ScanProfile: "quick",
			Critique:    false,
			Roles:       fast,
		},
		{
			ID:          "dual",
			Name:        "Dual-Provider (Tiered)",
			Description: "Two local servers: llama.cpp for the heavy roles, Ollama for fast validation and critique. Models are picked from what each server has loaded.",
			ScanProfile: "deep",
			Critique:    true,
			Roles:       autoRoles(string(ProviderLlamaCpp), string(ProviderOllama)),
		},
		{
			ID:          "dual-reverse",
			Name:        "Dual-Provider (Ollama Heavy, llama.cpp Light)",
			Description: "Ollama on the big GPU for heavy roles, llama.cpp for fast validation and critique",
			ScanProfile: "deep",
			Critique:    true,
			Roles:       autoRoles(string(ProviderOllama), string(ProviderLlamaCpp)),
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
  "orchestrator": { "provider": "", "model": "auto:orchestrator" },
  "coder":        { "provider": "", "model": "auto:coder" },
  "oracle":       { "provider": "", "model": "auto:oracle" },
  "security":     { "provider": "", "model": "auto:security" },
  "critique":     { "provider": "", "model": "auto:critique" }
}

Providers:
  ""            — the active provider from AI settings (pry ai / the AI tab).
  any name      — a provider configured in AI settings (ollama, anthropic,
                  openai, google, llama.cpp, or one you added, e.g. lmstudio).
  an endpoint   — a name from bounty_providers.json (ollama, llama.cpp, or an
                  OpenAI-compatible local server such as LM Studio or vLLM).

Models:
  "auto:<role>" — pick the best model the provider offers for the role, from
                  its live model list. New releases and newly pulled local
                  models are used automatically. "" or "auto" also work.
  a model name  — used as given while the provider offers it; if it is
                  withdrawn or not pulled, the best available model is used.

Roles:
  orchestrator — Plans attacks, generates hypotheses, drives the hunt loop.
                 Auto picks the strongest (newest, largest, flagship) model.
  coder        — Writes payloads, generates exploit code, crafts HTTP requests.
                 Auto prefers code-tuned models (coder, codestral, devstral...).
  oracle       — Fast yes/no validation decisions, structured JSON output.
                 Auto prefers fast tiers (mini, flash, haiku) and models <=14B.
  security     — Vulnerability analysis, attack chain reasoning, PoC reports.
  critique     — Independent reproduction on clean session.
                 Auto picks a model from a different family than the
                 orchestrator when one is available (uncorrelated errors).

Per-role base_url:
  Set base_url to send one role to a specific server, e.g. a second llama.cpp
  or LM Studio instance. Leave empty to use the provider's endpoint.

Engagement presets: webapp, api, spa, mobile, source, wasm, speedrun, dual, dual-reverse
  Use: pry bounty hunt <target-id> --preset dual

Environment variables (override file + per-role):
  PRY_BOUNTY_PROVIDER=ollama              (global provider for all roles)
  PRY_BOUNTY_ORCHESTRATOR_MODEL=auto:orchestrator
  PRY_BOUNTY_ORCHESTRATOR_PROVIDER=llama.cpp
  PRY_BOUNTY_ORCHESTRATOR_URL=http://127.0.0.1:8080
  PRY_BOUNTY_CODER_MODEL=<model name>
  PRY_BOUNTY_ORACLE_MODEL=<model name>
  PRY_BOUNTY_SECURITY_MODEL=<model name>
  PRY_BOUNTY_CRITIQUE_MODEL=<model name>
  PRY_OLLAMA_URL=http://127.0.0.1:11434   (provider-level base URL override)
  PRY_LLAMACPP_URL=http://127.0.0.1:8080  (provider-level base URL override)
  PRY_OPENAI_COMPAT_URL=http://127.0.0.1:1234/v1  (LM Studio, vLLM, Jan, LocalAI...)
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
    },
    "openai-compatible": {
      "type": "openai",
      "base_url": "http://127.0.0.1:1234/v1",
      "timeout": 300,
      "enabled": false
    }
  }
}

endpoints: Defines the model servers you want to use.
  ollama            -> Default: http://127.0.0.1:11434 (fast model serving)
  llama.cpp         -> Default: http://127.0.0.1:8080  (turbo quants, large context)
  openai-compatible -> Default: http://127.0.0.1:1234/v1 (LM Studio; vLLM uses
                       :8000/v1, Jan :1337/v1). Any server with /v1/models works.
  Add more entries with any name and type ollama, llama.cpp or openai, then use
  that name as a role's provider.

Dual-server routing:
  Enable both endpoints, then assign each role to a provider via its base_url
  in bounty_models.json (heavy roles -> llama.cpp, light roles -> ollama).
  Example: "llama.cpp": { ... "enabled": true } and set orchestrator/coder/
  security base_url to the llama.cpp endpoint, oracle/critique to ollama.

Environment overrides:
  PRY_OLLAMA_URL=http://192.168.1.100:11434    # override ollama URL
  PRY_LLAMACPP_URL=http://192.168.1.101:8080   # override llama.cpp URL
  PRY_OPENAI_COMPAT_URL=http://127.0.0.1:1234/v1 # enable an OpenAI-compatible server
`
}

type ModelSettings struct {
	Roles     ModelRoles               `json:"roles"`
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
