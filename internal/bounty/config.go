package bounty

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Config holds all bounty platform configuration.
type Config struct {
	Platforms           map[string]PlatformConfig `json:"platforms"`
	DefaultPlatform     string                    `json:"default_platform"`
	AutoSubmit          bool                      `json:"auto_submit"`
	ReviewBeforeSubmit  bool                      `json:"review_before_submit"`
	MinConfidence       float64                   `json:"min_confidence_to_submit"`
	MinSeverity         string                    `json:"min_severity_to_submit"`
}

// PlatformConfig holds per-platform credentials and settings.
type PlatformConfig struct {
	Enabled        bool              `json:"enabled"`
	APIKey         string            `json:"api_key"`
	Username       string            `json:"username,omitempty"`
	Email          string            `json:"email,omitempty"`
	DefaultProgram string            `json:"default_program,omitempty"`
	// CustomHeaders are injected into ALL requests when hunting targets on this platform.
	// Most bug bounty programs require identification headers like:
	//   "X-Bug-Bounty-Hunter": "username"
	//   "X-HackerOne-Research": "username@email.com"
	//   "User-Agent-Suffix": "BugBounty/username"
	CustomHeaders  map[string]string `json:"custom_headers,omitempty"`
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		Platforms: map[string]PlatformConfig{
			"hackerone":    {Enabled: false},
			"bugcrowd":    {Enabled: false},
			"hackenproof": {Enabled: false},
		},
		DefaultPlatform:    "hackerone",
		AutoSubmit:         false,
		ReviewBeforeSubmit: true,
		MinConfidence:      0.95,
		MinSeverity:        "medium",
	}
}

// LoadConfig reads bounty config from ~/.pry/bounty.json with env var overrides.
// Env vars ALWAYS apply, even if the JSON file doesn't exist.
func LoadConfig() Config {
	cfg := DefaultConfig()

	home, err := os.UserHomeDir()
	if err == nil {
		data, readErr := os.ReadFile(filepath.Join(home, ".pry", "bounty.json"))
		if readErr == nil {
			json.Unmarshal(data, &cfg)
		}
	}

	// Environment variable overrides (always run, even without config file)
	envOverrides := map[string]struct {
		platform string
		field    string
	}{
		"PRY_HACKERONE_API_KEY":     {"hackerone", "api_key"},
		"PRY_HACKERONE_USERNAME":    {"hackerone", "username"},
		"PRY_BUGCROWD_API_KEY":     {"bugcrowd", "api_key"},
		"PRY_BUGCROWD_EMAIL":       {"bugcrowd", "email"},
		"PRY_HACKENPROOF_API_KEY":   {"hackenproof", "api_key"},
	}

	for envVar, target := range envOverrides {
		if val := os.Getenv(envVar); val != "" {
			pc := cfg.Platforms[target.platform]
			switch target.field {
			case "api_key":
				pc.APIKey = val
			case "username":
				pc.Username = val
			case "email":
				pc.Email = val
			}
			pc.Enabled = true
			cfg.Platforms[target.platform] = pc
		}
	}

	return cfg
}

// SaveConfig writes the config to ~/.pry/bounty.json.
func SaveConfig(cfg Config) error {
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
	return os.WriteFile(filepath.Join(dir, "bounty.json"), data, 0600)
}
