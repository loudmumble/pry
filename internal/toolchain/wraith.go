package toolchain

import "fmt"

// WraithStatus returns the current status of the Wraith service.
func WraithStatus(apiURL string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/status"
	var result map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("wraith status: %w (is Wraith running at %s?)", err, apiURL)
	}
	return result, nil
}

// WraithRunProbe triggers an AI security probe run against the specified model.
func WraithRunProbe(apiURL, targetModel, probeType string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/ai-security/probes/run"
	payload := map[string]string{
		"target_model": targetModel,
		"probe_type":   probeType,
	}
	var result map[string]interface{}
	if err := apiPost(url, payload, &result); err != nil {
		return nil, fmt.Errorf("wraith run probe: %w", err)
	}
	return result, nil
}

// WraithListProbes returns all available AI security probes.
func WraithListProbes(apiURL string) ([]map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/ai-security/probes"
	var result []map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("wraith list probes: %w", err)
	}
	return result, nil
}

// WraithATLASLookup retrieves ATLAS technique details by technique ID.
func WraithATLASLookup(apiURL, techniqueID string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/ai-security/atlas/" + techniqueID
	var result map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("wraith ATLAS lookup %s: %w", techniqueID, err)
	}
	return result, nil
}
