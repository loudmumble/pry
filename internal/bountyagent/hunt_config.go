package bountyagent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type HuntConfig struct {
	TargetID string `json:"target_id"`

	OrchestratorProvider string `json:"orchestrator_provider,omitempty"`
	OrchestratorModel    string `json:"orchestrator_model,omitempty"`
	OrchestratorURL      string `json:"orchestrator_base_url,omitempty"`
	CoderProvider        string `json:"coder_provider,omitempty"`
	CoderModel           string `json:"coder_model,omitempty"`
	CoderURL             string `json:"coder_base_url,omitempty"`
	OracleProvider       string `json:"oracle_provider,omitempty"`
	OracleModel          string `json:"oracle_model,omitempty"`
	OracleURL            string `json:"oracle_base_url,omitempty"`
	SecurityProvider     string `json:"security_provider,omitempty"`
	SecurityModel        string `json:"security_model,omitempty"`
	SecurityURL          string `json:"security_base_url,omitempty"`
	CritiqueProvider     string `json:"critique_provider,omitempty"`
	CritiqueModel        string `json:"critique_model,omitempty"`
	CritiqueURL          string `json:"critique_base_url,omitempty"`

	ScanProfile           string   `json:"scan_profile,omitempty"`
	CrawlDepth            int      `json:"crawl_depth"`
	MaxCrawlPages         int      `json:"max_crawl_pages"`
	ScanLimit             int      `json:"scan_limit"`
	NucleiLimit           int      `json:"nuclei_limit"`
	AuthLimit             int      `json:"auth_limit"`
	RateLimit             int      `json:"rate_limit"`
	ExternalToolRateLimit int      `json:"external_tool_rate_limit"`
	HuntTimeoutMinutes    int      `json:"hunt_timeout_minutes"`
	MinSeverity           string   `json:"min_severity,omitempty"`
	ExcludeChecks         []string `json:"exclude_checks,omitempty"`
	WebhookURL            string   `json:"webhook_url,omitempty"`
	ProviderTimeout       int      `json:"provider_timeout"`

	JSDicovery     bool `json:"js_discovery"`
	ParamDiscovery bool `json:"param_discovery"`
	SubdomainEnum  bool `json:"subdomain_enum"`
	Critique       bool `json:"critique"`
	AutoSubmit     bool `json:"auto_submit"`
	TieredModels   bool `json:"tiered_models"`

	AuthProfileName string `json:"auth_profile_name,omitempty"`

	LastHuntDuration  float64 `json:"last_hunt_duration_seconds"`
	TotalFindings     int     `json:"total_findings"`
	ValidatedFindings int     `json:"validated_findings"`
	HuntCount         int     `json:"hunt_count"`

	Notes string `json:"notes,omitempty"`
}

// DefaultHuntConfig returns a HuntConfig with sensible defaults.
func DefaultHuntConfig(targetID string) HuntConfig {
	return HuntConfig{
		TargetID:              targetID,
		ScanProfile:           "deep",
		CrawlDepth:            5,
		MaxCrawlPages:         500,
		ScanLimit:             100,
		NucleiLimit:           25,
		AuthLimit:             50,
		RateLimit:             1,
		ExternalToolRateLimit: 3,
		HuntTimeoutMinutes:    180,
		JSDicovery:            true,
		ParamDiscovery:        true,
		SubdomainEnum:         true,
		Critique:              true,
		AutoSubmit:            false,
		TieredModels:          false,
	}
}

// HuntConfigStore manages persistent per-target hunt configurations.
type HuntConfigStore struct {
	dir   string
	mu    sync.RWMutex
	cache map[string]*HuntConfig
}

// OpenHuntConfigStore opens (or creates) the hunt config store.
func OpenHuntConfigStore() (*HuntConfigStore, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("get home dir: %w", err)
	}
	dir := filepath.Join(home, ".pry", "hunt_configs")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	return &HuntConfigStore{
		dir:   dir,
		cache: make(map[string]*HuntConfig),
	}, nil
}

func (s *HuntConfigStore) path(targetID string) string {
	return filepath.Join(s.dir, sanitizeFilename(targetID)+".json")
}

// Get returns the HuntConfig for a target, creating defaults if none exists.
func (s *HuntConfigStore) Get(targetID string) (*HuntConfig, error) {
	s.mu.RLock()
	if cached, ok := s.cache[targetID]; ok {
		s.mu.RUnlock()
		return cached, nil
	}
	s.mu.RUnlock()

	path := s.path(targetID)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			cfg := DefaultHuntConfig(targetID)
			s.mu.Lock()
			s.cache[targetID] = &cfg
			s.mu.Unlock()
			return &cfg, nil
		}
		return nil, fmt.Errorf("read config: %w", err)
	}

	var cfg HuntConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.TargetID == "" {
		cfg.TargetID = targetID
	}

	s.mu.Lock()
	s.cache[targetID] = &cfg
	s.mu.Unlock()
	return &cfg, nil
}

// Save persists a HuntConfig to disk.
func (s *HuntConfigStore) Save(cfg *HuntConfig) error {
	if cfg.TargetID == "" {
		return fmt.Errorf("target_id is required")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	path := s.path(cfg.TargetID)
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	s.mu.Lock()
	s.cache[cfg.TargetID] = cfg
	s.mu.Unlock()
	return nil
}

// List returns all stored HuntConfigs.
func (s *HuntConfigStore) List() ([]HuntConfig, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}

	var configs []HuntConfig
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var cfg HuntConfig
		if json.Unmarshal(data, &cfg) == nil {
			configs = append(configs, cfg)
		}
	}
	return configs, nil
}

// Delete removes a HuntConfig.
func (s *HuntConfigStore) Delete(targetID string) error {
	path := s.path(targetID)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	s.mu.Lock()
	delete(s.cache, targetID)
	s.mu.Unlock()
	return nil
}

// RecordHuntResult updates the config with results from a completed hunt.
func (s *HuntConfigStore) RecordHuntResult(targetID string, durationSeconds float64, totalFindings, validated int) error {
	cfg, err := s.Get(targetID)
	if err != nil {
		return err
	}
	cfg.LastHuntDuration = durationSeconds
	cfg.TotalFindings = totalFindings
	cfg.ValidatedFindings = validated
	cfg.HuntCount++
	return s.Save(cfg)
}

func sanitizeFilename(name string) string {
	return strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_", "*", "_",
		"?", "_", "\"", "_", "<", "_", ">", "_", "|", "_",
	).Replace(name)
}
