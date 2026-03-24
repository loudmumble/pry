package toolchain

import "fmt"

// JediStatus returns the current status of the Jedi-Mindtricks service.
func JediStatus(apiURL string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/status"
	var result map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("jedi-mindtricks status: %w (is Jedi-Mindtricks running at %s?)", err, apiURL)
	}
	return result, nil
}

// JediRunProbe triggers an AI security probe run against the specified model.
func JediRunProbe(apiURL, targetModel, probeType string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/ai-security/probes/run"
	payload := map[string]string{
		"target_model": targetModel,
		"probe_type":   probeType,
	}
	var result map[string]interface{}
	if err := apiPost(url, payload, &result); err != nil {
		return nil, fmt.Errorf("jedi-mindtricks run probe: %w", err)
	}
	return result, nil
}

// JediListProbes returns all available AI security probes.
func JediListProbes(apiURL string) ([]map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/ai-security/probes"
	var result []map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("jedi-mindtricks list probes: %w", err)
	}
	return result, nil
}

// JediATLASLookup retrieves ATLAS technique details by technique ID.
func JediATLASLookup(apiURL, techniqueID string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/ai-security/atlas/" + techniqueID
	var result map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("jedi-mindtricks ATLAS lookup %s: %w", techniqueID, err)
	}
	return result, nil
}
