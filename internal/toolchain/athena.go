package toolchain

import (
	"fmt"
	"net/url"
)

// AthenaConfig for the offensive wiki connection.
type AthenaConfig struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"` // e.g. "http://localhost:8080"
}

// AthenaSearch searches the offensive wiki for techniques matching a query.
func AthenaSearch(cfg AthenaConfig, query string) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/search?q=%s", trimURL(cfg.BaseURL), url.QueryEscape(query))
	var result interface{}
	if err := apiGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AthenaGetTechnique gets details about a specific technique by ID.
func AthenaGetTechnique(cfg AthenaConfig, techniqueID string) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("athena integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/techniques/%s", trimURL(cfg.BaseURL), url.PathEscape(techniqueID))
	var result interface{}
	if err := apiGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}
