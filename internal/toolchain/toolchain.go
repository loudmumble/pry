// Package toolchain provides integrations with external security tools:
// Burrow (tunneling/pivoting), Jedi-Mindtricks (AI security testing),
// and Secret-Handshake (TLS/SSL assessment).
package toolchain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ToolchainConfig holds paths/URLs for external tool integrations.
type ToolchainConfig struct {
	BurrowBinary       string         `json:"burrow_binary"`        // path to burrow binary
	BurrowAPIURL       string         `json:"burrow_api_url"`       // e.g. "http://localhost:8080"
	JediMindtricksURL  string         `json:"jedi_mindtricks_url"`  // e.g. "http://localhost:3002"
	SecretHandshakeURL string         `json:"secret_handshake_url"` // e.g. "http://localhost:3003"
	Sidekick           SidekickConfig `json:"sidekick"`
	Athena             AthenaConfig   `json:"athena"`
	Agora              AgoraConfig    `json:"agora"`
}

// DefaultConfig returns a ToolchainConfig with sensible defaults.
func DefaultConfig() ToolchainConfig {
	return ToolchainConfig{
		BurrowBinary:       "burrow",
		BurrowAPIURL:       "http://localhost:8080",
		JediMindtricksURL:  "http://localhost:3002",
		SecretHandshakeURL: "http://localhost:3003",
	}
}

var httpClient = &http.Client{Timeout: 15 * time.Second}

// apiGet performs a GET request and JSON-decodes the response body.
func apiGet(url string, result interface{}) error {
	resp, err := httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	if err := json.Unmarshal(body, result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// apiPost performs a POST request with a JSON body and decodes the response.
func apiPost(url string, payload interface{}, result interface{}) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	resp, err := httpClient.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	if err := json.Unmarshal(body, result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// trimURL ensures a base URL has no trailing slash.
func trimURL(base string) string {
	return strings.TrimRight(base, "/")
}

// toJSON marshals a value to a JSON string for API consumer use.
func toJSON(v interface{}) string {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(data)
}
