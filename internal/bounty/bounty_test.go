package bounty

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.DefaultPlatform != "hackerone" {
		t.Errorf("expected default platform 'hackerone', got %q", cfg.DefaultPlatform)
	}
	if cfg.AutoSubmit {
		t.Error("auto_submit should default to false")
	}
	if !cfg.ReviewBeforeSubmit {
		t.Error("review_before_submit should default to true")
	}
	if cfg.MinConfidence != 0.95 {
		t.Errorf("expected min confidence 0.95, got %f", cfg.MinConfidence)
	}
	if len(cfg.Platforms) != 3 {
		t.Errorf("expected 3 platforms, got %d", len(cfg.Platforms))
	}
}

func TestConfigSaveLoad(t *testing.T) {
	dir := t.TempDir()
	// Override home for test
	origHome := os.Getenv("HOME")
	os.Setenv("HOME", dir)
	defer os.Setenv("HOME", origHome)
	os.MkdirAll(filepath.Join(dir, ".pry"), 0755)

	cfg := DefaultConfig()
	cfg.AutoSubmit = true
	cfg.DefaultPlatform = "bugcrowd"

	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded := LoadConfig()
	if loaded.DefaultPlatform != "bugcrowd" {
		t.Errorf("expected 'bugcrowd', got %q", loaded.DefaultPlatform)
	}
	if !loaded.AutoSubmit {
		t.Error("expected auto_submit=true after load")
	}
}

func TestRegistryAutoRegister(t *testing.T) {
	cfg := DefaultConfig()
	// All disabled, no keys — should register nothing
	registry := NewRegistry(cfg)
	names := registry.List()
	if len(names) != 0 {
		t.Errorf("expected 0 registered platforms (no API keys), got %d: %v", len(names), names)
	}

	// Enable one with a key
	h1 := cfg.Platforms["hackerone"]
	h1.Enabled = true
	h1.APIKey = "test-key"
	h1.Username = "testuser"
	cfg.Platforms["hackerone"] = h1

	registry2 := NewRegistry(cfg)
	names2 := registry2.List()
	if len(names2) != 1 {
		t.Errorf("expected 1 registered platform, got %d", len(names2))
	}

	p, err := registry2.Get("hackerone")
	if err != nil {
		t.Fatalf("get hackerone: %v", err)
	}
	if p.Name() != "hackerone" {
		t.Errorf("expected name 'hackerone', got %q", p.Name())
	}
}

func TestRegistryDefault(t *testing.T) {
	cfg := DefaultConfig()
	h1 := cfg.Platforms["hackerone"]
	h1.Enabled = true
	h1.APIKey = "key"
	h1.Username = "user"
	cfg.Platforms["hackerone"] = h1

	registry := NewRegistry(cfg)
	p, err := registry.Default()
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	if p.Name() != "hackerone" {
		t.Errorf("expected default 'hackerone', got %q", p.Name())
	}
}

func TestEnvVarOverrides(t *testing.T) {
	// Set env vars
	os.Setenv("PRY_HACKERONE_API_KEY", "env-key-123")
	os.Setenv("PRY_HACKERONE_USERNAME", "env-user")
	defer os.Unsetenv("PRY_HACKERONE_API_KEY")
	defer os.Unsetenv("PRY_HACKERONE_USERNAME")

	cfg := LoadConfig()
	h1 := cfg.Platforms["hackerone"]
	if h1.APIKey != "env-key-123" {
		t.Errorf("expected API key from env, got %q", h1.APIKey)
	}
	if h1.Username != "env-user" {
		t.Errorf("expected username from env, got %q", h1.Username)
	}
	if !h1.Enabled {
		t.Error("expected enabled=true when env var sets API key")
	}
}
