package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
)

// FileConfig represents user configuration loaded from ~/.pry/config.json.
type FileConfig struct {
	ProxyPort        int    `json:"proxy_port"`
	ProxyAddr        string `json:"proxy_addr"`
	Timeout          int    `json:"timeout"`
	HistoryLimit     int    `json:"history_limit"`
	Concurrency      int    `json:"concurrency"`
	InteractshServer string `json:"interactsh_server"`
	LogLevel         string `json:"log_level"`
	MaxBodySize      int64  `json:"max_body_size"`
	ScanRateLimit    int    `json:"scan_rate_limit"`
}

// LoadConfig loads configuration from ~/.pry/config.json, applies defaults
// from package constants, then overrides with environment variables.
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

	// Try ~/.pry/config.json
	home, err := os.UserHomeDir()
	if err == nil {
		path := filepath.Join(home, ".pry", "config.json")
		if data, err := os.ReadFile(path); err == nil {
			// Decode over defaults — only set fields present in the file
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
