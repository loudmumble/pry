package bountyagent

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// LoadModelRoles reads role-specific model assignments from ~/.pry/bounty_models.json.
// Falls back to DefaultModelRoles() if the file doesn't exist.
// Environment variables override file config:
//   PRY_BOUNTY_ORCHESTRATOR_MODEL, PRY_BOUNTY_CODER_MODEL,
//   PRY_BOUNTY_ORACLE_MODEL, PRY_BOUNTY_SECURITY_MODEL, PRY_BOUNTY_CRITIQUE_MODEL
//   PRY_BOUNTY_PROVIDER (applies to all roles unless overridden per-role)
func LoadModelRoles() ModelRoles {
	roles := DefaultModelRoles()

	home, err := os.UserHomeDir()
	if err == nil {
		data, readErr := os.ReadFile(filepath.Join(home, ".pry", "bounty_models.json"))
		if readErr == nil {
			json.Unmarshal(data, &roles)
		}
	}

	// Global provider override
	globalProvider := os.Getenv("PRY_BOUNTY_PROVIDER")

	// Per-role env var overrides
	envOverrides := []struct {
		envModel    string
		envProvider string
		role        *RoleConfig
	}{
		{"PRY_BOUNTY_ORCHESTRATOR_MODEL", "PRY_BOUNTY_ORCHESTRATOR_PROVIDER", &roles.Orchestrator},
		{"PRY_BOUNTY_CODER_MODEL", "PRY_BOUNTY_CODER_PROVIDER", &roles.Coder},
		{"PRY_BOUNTY_ORACLE_MODEL", "PRY_BOUNTY_ORACLE_PROVIDER", &roles.Oracle},
		{"PRY_BOUNTY_SECURITY_MODEL", "PRY_BOUNTY_SECURITY_PROVIDER", &roles.Security},
		{"PRY_BOUNTY_CRITIQUE_MODEL", "PRY_BOUNTY_CRITIQUE_PROVIDER", &roles.Critique},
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
	}

	return roles
}

// SaveModelRoles writes role assignments to ~/.pry/bounty_models.json.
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

// EngagementPreset is a pre-configured set of model roles + scan settings
// optimized for a specific target type. Users select a preset and go —
// no per-engagement tuning needed.
type EngagementPreset struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Roles       ModelRoles `json:"roles"`
	ScanProfile string     `json:"scan_profile"`
}

// DefaultPresets returns built-in engagement presets covering all common target types.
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
	}
}

// GetPreset returns a preset by ID.
func GetPreset(id string) *EngagementPreset {
	for _, p := range DefaultPresets() {
		if p.ID == id {
			return &p
		}
	}
	return nil
}

// ExampleModelRolesJSON returns a documented example config for the user.
func ExampleModelRolesJSON() string {
	return `{
  "orchestrator": {
    "provider": "ollama",
    "model": "qwen3.5:35b"
  },
  "coder": {
    "provider": "ollama",
    "model": "qwen3-coder:latest"
  },
  "oracle": {
    "provider": "ollama",
    "model": "qwen3.5:9b"
  },
  "security": {
    "provider": "ollama",
    "model": "qwen3:14b"
  },
  "critique": {
    "provider": "ollama",
    "model": "mistral-small3.2:latest"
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

Environment variables (override file):
  PRY_BOUNTY_PROVIDER=ollama              (global provider for all roles)
  PRY_BOUNTY_ORCHESTRATOR_MODEL=qwen3.5:35b
  PRY_BOUNTY_CODER_MODEL=qwen3-coder:latest
  PRY_BOUNTY_ORACLE_MODEL=qwen3.5:9b
  PRY_BOUNTY_SECURITY_MODEL=qwen3:14b
  PRY_BOUNTY_CRITIQUE_MODEL=mistral-small3.2:latest
`
}
