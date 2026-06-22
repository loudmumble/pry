package toolchain

import (
	"fmt"
	"net/url"
)

// AthenaConfig for the offensive wiki connection.
type AthenaConfig struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"` // e.g. "http://localhost:8420"
}

// AthenaSearch searches the offensive wiki for techniques matching a query.
func AthenaSearch(cfg AthenaConfig, query string) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/search?q=%s", trimURL(cfg.BaseURL), url.QueryEscape(query))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AthenaGetTechnique gets details about a specific item/technique by ID.
func AthenaGetTechnique(cfg AthenaConfig, techniqueID string) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/items/%s", trimURL(cfg.BaseURL), url.PathEscape(techniqueID))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AthenaListSources lists all registered sources from Athena.
func AthenaListSources(cfg AthenaConfig) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/sources", trimURL(cfg.BaseURL))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AthenaGetStats returns statistics from the Athena knowledge base.
func AthenaGetStats(cfg AthenaConfig) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/stats", trimURL(cfg.BaseURL))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AthenaLoadPresets triggers loading preset sources via Athena's API.
func AthenaLoadPresets(cfg AthenaConfig) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/presets", trimURL(cfg.BaseURL))
	var result interface{}
	if err := fleetPost(endpoint, nil, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AthenaHealth checks if the Athena service is reachable and healthy.
func AthenaHealth(cfg AthenaConfig) error {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/health", trimURL(cfg.BaseURL))
	var result interface{}
	return fleetGet(endpoint, &result)
}
