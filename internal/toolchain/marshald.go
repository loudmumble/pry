package toolchain

import (
	"fmt"
)

// MarshaldConfig for the multi-agent orchestration platform connection.
type MarshaldConfig struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"` // e.g. "http://localhost:8420"
}

// MarshaldRegisterAgent registers Pry as an agent in Marshald.
func MarshaldRegisterAgent(cfg MarshaldConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("marshald integration not enabled")
	}

	body := map[string]interface{}{
		"name":         "pry-security-proxy",
		"description":  "Web security testing proxy with active scanner (110+ checks), AI investigation agent, intruder/fuzzer, and MCP server",
		"capabilities": []string{"web-scanning", "vulnerability-detection", "traffic-analysis", "payload-testing", "ai-investigation", "http-repeater", "encoding-decoding"},
		"skills":       []string{"xss", "sqli", "cmdi", "ssrf", "ssti", "cors", "jwt", "header-injection", "path-traversal", "graphql"},
		"endpoint":     "mcp:pry",
		"protocols":    []string{"mcp"},
		"owner":        "loudmumble",
		"input_modes":  []string{"text/plain", "application/json"},
		"output_modes": []string{"text/plain", "application/json"},
	}

	endpoint := fmt.Sprintf("%s/agents", trimURL(cfg.BaseURL))
	var result map[string]interface{}
	if err := fleetPost(endpoint, body, &result); err != nil {
		return nil, fmt.Errorf("register pry agent: %w", err)
	}
	return result, nil
}

// MarshaldRegisterSentinel registers Sentinel as an agent in Marshald.
func MarshaldRegisterSentinel(cfg MarshaldConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("marshald integration not enabled")
	}

	body := map[string]interface{}{
		"name":         "sentinel-monitor",
		"description":  "Linux security monitoring agent — process tracking, syscall auditing, file integrity, network observability, behavioral correlation",
		"capabilities": []string{"process-monitoring", "syscall-auditing", "file-integrity", "network-monitoring", "behavioral-correlation", "llm-analysis"},
		"skills":       []string{"rootkit-detection", "privilege-escalation-detection", "lateral-movement-detection", "data-exfiltration-detection"},
		"endpoint":     "mcp:sentinel",
		"protocols":    []string{"mcp"},
		"owner":        "loudmumble",
		"input_modes":  []string{"text/plain", "application/json"},
		"output_modes": []string{"text/plain", "application/json"},
	}

	endpoint := fmt.Sprintf("%s/agents", trimURL(cfg.BaseURL))
	var result map[string]interface{}
	if err := fleetPost(endpoint, body, &result); err != nil {
		return nil, fmt.Errorf("register sentinel agent: %w", err)
	}
	return result, nil
}

// MarshaldRegisterAthena registers Athena as an agent in Marshald.
func MarshaldRegisterAthena(cfg MarshaldConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("marshald integration not enabled")
	}

	body := map[string]interface{}{
		"name":         "athena-wiki",
		"description":  "Offensive security knowledge base — technique lookup, attack chain mapping, payload reference, MITRE ATT&CK integration",
		"capabilities": []string{"technique-lookup", "attack-chain-mapping", "payload-reference", "mitre-mapping"},
		"skills":       []string{"exploit-research", "technique-chaining", "payload-generation", "attack-surface-analysis"},
		"endpoint":     "mcp:athena",
		"protocols":    []string{"mcp"},
		"owner":        "loudmumble",
		"input_modes":  []string{"text/plain", "application/json"},
		"output_modes": []string{"text/plain", "application/json"},
	}

	endpoint := fmt.Sprintf("%s/agents", trimURL(cfg.BaseURL))
	var result map[string]interface{}
	if err := fleetPost(endpoint, body, &result); err != nil {
		return nil, fmt.Errorf("register athena agent: %w", err)
	}
	return result, nil
}

// MarshaldRegisterAll registers all three agents (Pry, Sentinel, Athena) in Marshald.
// Returns a summary map with results for each registration.
func MarshaldRegisterAll(cfg MarshaldConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("marshald integration not enabled")
	}

	results := map[string]interface{}{}

	pryResult, err := MarshaldRegisterAgent(cfg)
	if err != nil {
		results["pry"] = map[string]interface{}{"error": err.Error()}
	} else {
		results["pry"] = pryResult
	}

	sentinelResult, err := MarshaldRegisterSentinel(cfg)
	if err != nil {
		results["sentinel"] = map[string]interface{}{"error": err.Error()}
	} else {
		results["sentinel"] = sentinelResult
	}

	athenaResult, err := MarshaldRegisterAthena(cfg)
	if err != nil {
		results["athena"] = map[string]interface{}{"error": err.Error()}
	} else {
		results["athena"] = athenaResult
	}

	return results, nil
}

// MarshaldSubmitTask submits a task to an agent via Marshald.
func MarshaldSubmitTask(cfg MarshaldConfig, agentName, description string) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("marshald integration not enabled")
	}

	body := map[string]interface{}{
		"agent_name":  agentName,
		"description": description,
	}

	endpoint := fmt.Sprintf("%s/tasks", trimURL(cfg.BaseURL))
	var result map[string]interface{}
	if err := fleetPost(endpoint, body, &result); err != nil {
		return nil, fmt.Errorf("submit marshald task: %w", err)
	}
	return result, nil
}

// MarshaldListAgents lists registered agents from Marshald.
func MarshaldListAgents(cfg MarshaldConfig) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("marshald integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/agents", trimURL(cfg.BaseURL))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// MarshaldGetTaskStatus gets the status of a task from Marshald.
func MarshaldGetTaskStatus(cfg MarshaldConfig, taskID string) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("marshald integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/tasks/%s", trimURL(cfg.BaseURL), taskID)
	var result map[string]interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return nil, err
	}
	return result, nil
}
