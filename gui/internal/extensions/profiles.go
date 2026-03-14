package extensions

// ExtensionProfile defines a named group of extensions to enable/disable together.
type ExtensionProfile struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Extensions  []string `json:"extensions"`
}

// DefaultProfiles returns the built-in extension profiles.
func DefaultProfiles() []ExtensionProfile {
	return []ExtensionProfile{
		{
			ID:          "recon",
			Name:        "Recon & Discovery",
			Description: "Passive reconnaissance: parameter discovery, endpoint extraction, backup detection, sensitive data exposure",
			Extensions: []string{
				"gap_param_discovery.js",
				"js_miner.js",
				"link_finder.js",
				"backup_finder.js",
				"sensitive_discoverer.js",
				"param_classifier.js",
			},
		},
		{
			ID:          "passive-audit",
			Name:        "Passive Security Audit",
			Description: "Non-intrusive security analysis: header checks, content type issues, credential exposure, version detection",
			Extensions: []string{
				"security_headers.js",
				"retire_scanner.js",
				"highlighter_extractor.js",
				"sensitive_discoverer.js",
				"content_type_converter.js",
			},
		},
		{
			ID:          "active-pentest",
			Name:        "Active Penetration Testing",
			Description: "Offensive testing: header injection, OOB callbacks, authorization bypass, WAF detection",
			Extensions: []string{
				"collaborator_everywhere.js",
				"custom_header_injector.js",
				"403_bypasser.js",
				"waf_detect.js",
				"autorize.js",
				"auth_analyzer.js",
			},
		},
		{
			ID:          "api-testing",
			Name:        "API & Web Service Testing",
			Description: "API-focused: content type conversion, parameter mining, endpoint discovery, JWT analysis",
			Extensions: []string{
				"content_type_converter.js",
				"gap_param_discovery.js",
				"js_miner.js",
				"link_finder.js",
				"jwt_editor.js",
			},
		},
		{
			ID:          "auth-testing",
			Name:        "Authentication & Authorization",
			Description: "Auth-focused: session replay, role comparison, JWT manipulation, OAuth flow analysis",
			Extensions: []string{
				"autorize.js",
				"auth_analyzer.js",
				"jwt_editor.js",
				"oauth_scan.js",
				"saml_raider.js",
			},
		},
		{
			ID:          "full-scan",
			Name:        "Full Scan (All Extensions)",
			Description: "Enable all installed extensions — maximum coverage, higher resource usage",
			Extensions:  nil, // nil means "all extensions"
		},
		{
			ID:          "minimal",
			Name:        "Minimal (Performance)",
			Description: "Only essential passive checks — lowest resource usage",
			Extensions: []string{
				"security_headers.js",
				"param_classifier.js",
			},
		},
	}
}

// ApplyProfile enables only the extensions in the given profile,
// disabling all others. If the profile has nil Extensions, all are enabled.
func (r *ExtensionRegistry) ApplyProfile(profile ExtensionProfile) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if profile.Extensions == nil {
		for _, ext := range r.extensions {
			ext.Enabled = true
		}
		return
	}

	wanted := make(map[string]bool, len(profile.Extensions))
	for _, id := range profile.Extensions {
		wanted[id] = true
	}

	for _, ext := range r.extensions {
		ext.Enabled = wanted[ext.ID]
	}
}

// GetProfiles returns all available extension profiles.
func (r *ExtensionRegistry) GetProfiles() []ExtensionProfile {
	return DefaultProfiles()
}
