package recon

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// ReconAPIConfig holds API keys for subdomain enumeration services.
// Loaded from ~/.pry/recon.json + environment variables.
// These keys are passed to subfinder via -provider-config or used directly
// for built-in DNS enumeration.
type ReconAPIConfig struct {
	SecurityTrails string `json:"securitytrails,omitempty"`
	Censys         string `json:"censys,omitempty"`
	Shodan         string `json:"shodan,omitempty"`
	VirusTotal     string `json:"virustotal,omitempty"`
	Chaos          string `json:"chaos,omitempty"`
	PassiveTotal   string `json:"passivetotal,omitempty"`
	GitHub         string `json:"github,omitempty"`
	BinaryEdge     string `json:"binaryedge,omitempty"`
}

// LoadReconConfig reads API keys from ~/.pry/recon.json with env var overrides.
func LoadReconConfig() ReconAPIConfig {
	var cfg ReconAPIConfig

	home, err := os.UserHomeDir()
	if err == nil {
		data, readErr := os.ReadFile(filepath.Join(home, ".pry", "recon.json"))
		if readErr == nil {
			json.Unmarshal(data, &cfg)
		}
	}

	// Environment variable overrides
	envMap := map[string]*string{
		"PRY_SECURITYTRAILS_KEY": &cfg.SecurityTrails,
		"PRY_CENSYS_KEY":         &cfg.Censys,
		"PRY_SHODAN_KEY":         &cfg.Shodan,
		"PRY_VIRUSTOTAL_KEY":     &cfg.VirusTotal,
		"PRY_CHAOS_KEY":          &cfg.Chaos,
		"PRY_PASSIVETOTAL_KEY":   &cfg.PassiveTotal,
		"PRY_GITHUB_TOKEN":       &cfg.GitHub,
		"PRY_BINARYEDGE_KEY":     &cfg.BinaryEdge,
	}
	for env, ptr := range envMap {
		if v := os.Getenv(env); v != "" {
			*ptr = v
		}
	}

	return cfg
}

// SaveReconConfig writes API keys to ~/.pry/recon.json.
func SaveReconConfig(cfg ReconAPIConfig) error {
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
	return os.WriteFile(filepath.Join(dir, "recon.json"), data, 0600)
}

// HasAnyKeys returns true if any API keys are configured.
func (c *ReconAPIConfig) HasAnyKeys() bool {
	return c.SecurityTrails != "" || c.Censys != "" || c.Shodan != "" ||
		c.VirusTotal != "" || c.Chaos != "" || c.PassiveTotal != "" ||
		c.GitHub != "" || c.BinaryEdge != ""
}

// WriteSubfinderProviderConfig writes a temporary subfinder provider config file
// for passing API keys to subfinder via -provider-config flag.
func (c *ReconAPIConfig) WriteSubfinderProviderConfig() (string, error) {
	config := make(map[string][]string)
	if c.SecurityTrails != "" {
		config["securitytrails"] = []string{c.SecurityTrails}
	}
	if c.Censys != "" {
		config["censys"] = []string{c.Censys}
	}
	if c.Shodan != "" {
		config["shodan"] = []string{c.Shodan}
	}
	if c.VirusTotal != "" {
		config["virustotal"] = []string{c.VirusTotal}
	}
	if c.Chaos != "" {
		config["chaos"] = []string{c.Chaos}
	}
	if c.PassiveTotal != "" {
		config["passivetotal"] = []string{c.PassiveTotal}
	}
	if c.GitHub != "" {
		config["github"] = []string{c.GitHub}
	}
	if c.BinaryEdge != "" {
		config["binaryedge"] = []string{c.BinaryEdge}
	}

	if len(config) == 0 {
		return "", nil
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return "", err
	}

	tmpFile := filepath.Join(os.TempDir(), "pry-subfinder-providers.json")
	if err := os.WriteFile(tmpFile, data, 0600); err != nil {
		return "", err
	}
	return tmpFile, nil
}
