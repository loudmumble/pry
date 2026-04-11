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
