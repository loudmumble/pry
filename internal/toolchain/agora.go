package toolchain

import (
	"fmt"
)

// AgoraConfig for the multi-agent orchestration platform connection.
type AgoraConfig struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"base_url"` // e.g. "http://localhost:8420"
}

// AgoraRegisterAgent registers Pry as an agent in Agora.
func AgoraRegisterAgent(cfg AgoraConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("agora integration not enabled")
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

// AgoraRegisterSentinel registers Sentinel as an agent in Agora.
func AgoraRegisterSentinel(cfg AgoraConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("agora integration not enabled")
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

// AgoraRegisterAthena registers Athena as an agent in Agora.
func AgoraRegisterAthena(cfg AgoraConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("agora integration not enabled")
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

// AgoraRegisterAll registers all three agents (Pry, Sentinel, Athena) in Agora.
// Returns a summary map with results for each registration.
func AgoraRegisterAll(cfg AgoraConfig) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("agora integration not enabled")
	}

	results := map[string]interface{}{}

	pryResult, err := AgoraRegisterAgent(cfg)
	if err != nil {
		results["pry"] = map[string]interface{}{"error": err.Error()}
	} else {
		results["pry"] = pryResult
	}

	sentinelResult, err := AgoraRegisterSentinel(cfg)
	if err != nil {
		results["sentinel"] = map[string]interface{}{"error": err.Error()}
	} else {
		results["sentinel"] = sentinelResult
	}

	athenaResult, err := AgoraRegisterAthena(cfg)
	if err != nil {
		results["athena"] = map[string]interface{}{"error": err.Error()}
	} else {
		results["athena"] = athenaResult
	}

	return results, nil
}

// AgoraSubmitTask submits a task to an agent via Agora.
func AgoraSubmitTask(cfg AgoraConfig, agentName, description string) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("agora integration not enabled")
	}

	body := map[string]interface{}{
		"agent_name":  agentName,
		"description": description,
	}

	endpoint := fmt.Sprintf("%s/tasks", trimURL(cfg.BaseURL))
	var result map[string]interface{}
	if err := fleetPost(endpoint, body, &result); err != nil {
		return nil, fmt.Errorf("submit agora task: %w", err)
	}
	return result, nil
}

// AgoraListAgents lists registered agents from Agora.
func AgoraListAgents(cfg AgoraConfig) (string, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return "", fmt.Errorf("agora integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/agents", trimURL(cfg.BaseURL))
	var result interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return "", err
	}
	return toJSON(result), nil
}

// AgoraGetTaskStatus gets the status of a task from Agora.
func AgoraGetTaskStatus(cfg AgoraConfig, taskID string) (map[string]interface{}, error) {
	if !cfg.Enabled || cfg.BaseURL == "" {
		return nil, fmt.Errorf("agora integration not enabled")
	}

	endpoint := fmt.Sprintf("%s/tasks/%s", trimURL(cfg.BaseURL), taskID)
	var result map[string]interface{}
	if err := fleetGet(endpoint, &result); err != nil {
		return nil, err
	}
	return result, nil
}
