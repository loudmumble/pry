package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"

	"gopkg.in/yaml.v3"
)

// FileConfig represents user configuration loaded from ~/.pry/config.yaml
// (preferred) or ~/.pry/config.json (backward compatibility).
type FileConfig struct {
	ProxyPort        int    `json:"proxy_port" yaml:"proxy_port"`
	ProxyAddr        string `json:"proxy_addr" yaml:"proxy_addr"`
	Timeout          int    `json:"timeout" yaml:"timeout"`
	HistoryLimit     int    `json:"history_limit" yaml:"history_limit"`
	Concurrency      int    `json:"concurrency" yaml:"concurrency"`
	InteractshServer string `json:"interactsh_server" yaml:"interactsh_server"`
	LogLevel         string `json:"log_level" yaml:"log_level"`
	MaxBodySize      int64  `json:"max_body_size" yaml:"max_body_size"`
	ScanRateLimit    int    `json:"scan_rate_limit" yaml:"scan_rate_limit"`
}

// LoadConfig loads configuration from ~/.pry/config.yaml (preferred) or
// ~/.pry/config.json (backward compatibility), applies defaults from
// package constants, then overrides with environment variables.
func LoadConfig() (*FileConfig, error) {
	cfg := &FileConfig{
		ProxyPort:        DefaultProxyPort,
		ProxyAddr:        DefaultProxyAddr,
		Timeout:          DefaultTimeout,
		HistoryLimit:     DefaultHistoryLimit,
		Concurrency:      DefaultConcurrency,
		InteractshServer: InteractshDefaultServer,
		LogLevel:         "info",
		MaxBodySize:      MaxBodyCaptureSize,
		ScanRateLimit:    0,
	}

	home, err := os.UserHomeDir()
	if err == nil {
		// Prefer YAML config, fall back to JSON for backward compatibility.
		yamlPath := filepath.Join(home, ".pry", "config.yaml")
		jsonPath := filepath.Join(home, ".pry", "config.json")

		if data, err := os.ReadFile(yamlPath); err == nil {
			_ = yaml.Unmarshal(data, cfg)
		} else if data, err := os.ReadFile(jsonPath); err == nil {
			_ = json.Unmarshal(data, cfg)
		}
	}

	// Environment variable overrides
	if v := os.Getenv("PRY_PROXY_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.ProxyPort = n
		}
	}
	if v := os.Getenv("PRY_PROXY_ADDR"); v != "" {
		cfg.ProxyAddr = v
	}
	if v := os.Getenv("PRY_TIMEOUT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Timeout = n
		}
	}
	if v := os.Getenv("PRY_LOG_LEVEL"); v != "" {
		cfg.LogLevel = v
	}
	if v := os.Getenv("PRY_INTERACTSH_SERVER"); v != "" {
		cfg.InteractshServer = v
	}

	return cfg, nil
}
