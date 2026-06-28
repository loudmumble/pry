package toolchain

import (
	"fmt"
	"net/url"
	"strings"
)

// SidekickConfig for the knowledge base connection.
type SidekickConfig struct {
	Enabled      bool   `json:"enabled"`
	BaseURL      string `json:"base_url"`       // e.g. "http://localhost:9303"
	EngagementID string `json:"engagement_id"`
}

// SidekickPushFinding pushes a scanner finding to Sidekick as a vulnerability.
func SidekickPushFinding(cfg SidekickConfig, finding map[string]interface{}, aiAnalysis string) error {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil
	}

	// Map finding fields to Sidekick's vulnerability schema.
	title, _ := finding["check_name"].(string)
	severity, _ := finding["severity"].(string)
	desc, _ := finding["description"].(string)
	findingURL, _ := finding["url"].(string)
	parameter, _ := finding["parameter"].(string)
	evidence, _ := finding["evidence"].(string)

	if aiAnalysis != "" {
		desc = desc + "\n\n--- AI Analysis ---\n" + aiAnalysis
	}

	payload := map[string]interface{}{
		"title":         title,
		"severity":      strings.ToLower(severity),
		"description":   desc,
		"url":           findingURL,
		"parameter":     parameter,
		"evidence":      evidence,
		"discovered_by": "pry-scanner",
		"engagement_id": cfg.EngagementID,
	}

	var result map[string]interface{}
	endpoint := fmt.Sprintf("%s/api/vulnerabilities", trimURL(cfg.BaseURL))
	return fleetPost(endpoint, payload, &result)
}

// SidekickPushHost pushes a discovered host to Sidekick.
func SidekickPushHost(cfg SidekickConfig, ip, hostname string) error {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil
	}

	payload := map[string]interface{}{
		"ip":            ip,
		"hostname":      hostname,
		"discovered_by": "pry-scanner",
		"engagement_id": cfg.EngagementID,
	}

	var result map[string]interface{}
	endpoint := fmt.Sprintf("%s/api/hosts", trimURL(cfg.BaseURL))
	return fleetPost(endpoint, payload, &result)
}

// SidekickQueryVulns queries existing vulnerabilities for a host.
func SidekickQueryVulns(cfg SidekickConfig, hostIP string) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("sidekick integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/api/vulnerabilities?host=%s", trimURL(cfg.BaseURL), url.QueryEscape(hostIP))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}
