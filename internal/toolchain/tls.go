package toolchain

import "fmt"

// TLSAssess triggers a TLS/SSL assessment scan against the target host
// via the Secret-Handshake service.
func TLSAssess(apiURL, targetHost string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/scans"
	payload := map[string]string{
		"target": targetHost,
	}
	var result map[string]interface{}
	if err := apiPost(url, payload, &result); err != nil {
		return nil, fmt.Errorf("secret-handshake TLS assess: %w", err)
	}
	return result, nil
}

// TLSStatus returns the current status of the Secret-Handshake service.
func TLSStatus(apiURL string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/status"
	var result map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("secret-handshake status: %w (is Secret-Handshake running at %s?)", err, apiURL)
	}
	return result, nil
}

// TLSGetReport retrieves the results of a completed TLS scan by scan ID.
func TLSGetReport(apiURL, scanID string) (map[string]interface{}, error) {
	url := trimURL(apiURL) + "/api/scans/" + scanID
	var result map[string]interface{}
	if err := apiGet(url, &result); err != nil {
		return nil, fmt.Errorf("secret-handshake get report %s: %w", scanID, err)
	}
	return result, nil
}
