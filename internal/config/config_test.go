package config

import (
	"testing"
)

func TestVersionSet(t *testing.T) {
	if Version == "" {
		t.Error("expected non-empty version")
	}
}

func TestDefaultProxyPort(t *testing.T) {
	if DefaultProxyPort != 8888 {
		t.Errorf("expected 8888, got %d", DefaultProxyPort)
	}
}

func TestDefaultProxyAddr(t *testing.T) {
	if DefaultProxyAddr != "127.0.0.1" {
		t.Errorf("expected 127.0.0.1, got %s", DefaultProxyAddr)
	}
}

func TestDefaultTimeout(t *testing.T) {
	if DefaultTimeout != 30 {
		t.Errorf("expected 30, got %d", DefaultTimeout)
	}
}

func TestDefaultHistoryLimit(t *testing.T) {
	if DefaultHistoryLimit != 50 {
		t.Errorf("expected 50, got %d", DefaultHistoryLimit)
	}
}

func TestDefaultConcurrency(t *testing.T) {
	if DefaultConcurrency != 10 {
		t.Errorf("expected 10, got %d", DefaultConcurrency)
	}
}

func TestInteractshDefaultServer(t *testing.T) {
	if InteractshDefaultServer != "oast.pro" {
		t.Errorf("expected oast.pro, got %s", InteractshDefaultServer)
	}
}
