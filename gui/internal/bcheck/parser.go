// Package bcheck implements a BCheck YAML parser and runner for Burp-style checks.
package bcheck

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// BCheck represents a parsed BCheck YAML definition.
type BCheck struct {
	Metadata BCheckMetadata `yaml:"metadata" json:"metadata"`
	Given    []string       `yaml:"given" json:"given"`
	Then     []BCheckStep   `yaml:"then" json:"then"`
}

// BCheckMetadata holds the metadata section of a BCheck.
type BCheckMetadata struct {
	Language    string `yaml:"language" json:"language"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description" json:"description"`
	Author      string `yaml:"author" json:"author"`
	Tags        []string `yaml:"tags" json:"tags"`
}

// BCheckStep represents a single step in the BCheck 'then' block.
type BCheckStep struct {
	SendRequest *BCheckSendRequest `yaml:"send request,omitempty" json:"send_request,omitempty"`
	If          *BCheckCondition   `yaml:"if,omitempty" json:"if,omitempty"`
	ReportIssue *BCheckReportIssue `yaml:"report issue,omitempty" json:"report_issue,omitempty"`
}

// BCheckSendRequest describes an HTTP request to send.
type BCheckSendRequest struct {
	Method  string            `yaml:"method" json:"method"`
	Path    string            `yaml:"path" json:"path"`
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Body    string            `yaml:"body" json:"body"`
}

// BCheckCondition is a conditional check on the response.
type BCheckCondition struct {
	Expression string              `yaml:"expression" json:"expression"`
	Then       []BCheckReportIssue `yaml:"then,omitempty" json:"then,omitempty"`
}

// BCheckReportIssue describes an issue to report.
type BCheckReportIssue struct {
	Name       string `yaml:"name" json:"name"`
	Severity   string `yaml:"severity" json:"severity"`
	Confidence string `yaml:"confidence" json:"confidence"`
	Detail     string `yaml:"detail" json:"detail"`
}

// Issue represents a finding from a BCheck run.
type Issue struct {
	Name       string `json:"name"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Detail     string `json:"detail"`
	URL        string `json:"url"`
	CheckName  string `json:"check_name"`
}

// bcheckRaw is the internal structure for YAML parsing since BCheck format
// uses non-standard YAML keys.
type bcheckRaw struct {
	Metadata struct {
		Language    string `yaml:"language"`
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
		Author      string `yaml:"author"`
		Tags        interface{} `yaml:"tags"`
	} `yaml:"metadata"`
	Given    interface{}            `yaml:"given"`
	Then  []map[string]interface{} `yaml:"then"`
}

// ParseFile parses a BCheck YAML file from disk.
func ParseFile(path string) (*BCheck, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bcheck file: %w", err)
	}
	return Parse(data)
}

// Parse parses BCheck YAML content.
func Parse(data []byte) (*BCheck, error) {
	// Pre-process non-standard 'given host' to 'given: host' if necessary
	str := string(data)
	lines := strings.Split(str, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "given ") && !strings.Contains(trimmed, ":") {
			lines[i] = strings.Replace(line, "given ", "given: ", 1)
		}
	}
	data = []byte(strings.Join(lines, "\n"))

	var raw bcheckRaw
	if err := yaml.Unmarshal(data, &raw); err != nil {
		// If YAML fails, try simple extraction for name/description to at least allow import
		name := ""
		for _, line := range lines {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "name:") {
				name = strings.Trim(strings.TrimPrefix(l, "name:"), " \"'")
				break
			}
			if strings.HasPrefix(l, "name ") {
				name = strings.Trim(strings.TrimPrefix(l, "name "), " \"'")
				break
			}
		}
		if name == "" {
			return nil, fmt.Errorf("parse bcheck: invalid yaml and could not extract name")
		}
		return &BCheck{
			Metadata: BCheckMetadata{Name: name, Language: "script-or-invalid-yaml"},
		}, nil
	}

	// Parse tags: YAML may provide a string ("xss, sqli") or a list ["xss","sqli"]
	var parsedTags []string
	switch t := raw.Metadata.Tags.(type) {
	case string:
		for _, s := range strings.Split(t, ",") {
			trimmed := strings.TrimSpace(s)
			if trimmed != "" {
				parsedTags = append(parsedTags, trimmed)
			}
		}
	case []interface{}:
		for _, item := range t {
			if s, ok := item.(string); ok {
				trimmed := strings.TrimSpace(s)
				if trimmed != "" {
					parsedTags = append(parsedTags, trimmed)
				}
			}
		}
	}
	if parsedTags == nil {
		parsedTags = []string{}
	}

	bc := &BCheck{
		Metadata: BCheckMetadata{
			Language:    raw.Metadata.Language,
			Name:        raw.Metadata.Name,
			Description: raw.Metadata.Description,
			Author:      raw.Metadata.Author,
			Tags:        parsedTags,
		},
	}

	// Handle 'given' which can be a single string or array of strings
	switch g := raw.Given.(type) {
	case string:
		bc.Given = []string{g}
	case []interface{}:
		for _, item := range g {
			if s, ok := item.(string); ok {
				bc.Given = append(bc.Given, s)
			}
		}
	}

	for _, stepMap := range raw.Then {
		step := BCheckStep{}
		for key, val := range stepMap {
			switch {
			case key == "send request" || strings.HasPrefix(key, "send"):
				sr := &BCheckSendRequest{}
				if m, ok := val.(map[string]interface{}); ok {
					if v, ok := m["method"].(string); ok {
						sr.Method = v
					}
					if v, ok := m["path"].(string); ok {
						sr.Path = v
					}
					if v, ok := m["body"].(string); ok {
						sr.Body = v
					}
					if hdrs, ok := m["headers"].(map[string]interface{}); ok {
						sr.Headers = make(map[string]string)
						for hk, hv := range hdrs {
							if s, ok := hv.(string); ok {
								sr.Headers[hk] = s
							}
						}
					}
				}
				step.SendRequest = sr
			case key == "report issue" || strings.HasPrefix(key, "report"):
				ri := &BCheckReportIssue{}
				if m, ok := val.(map[string]interface{}); ok {
					if v, ok := m["name"].(string); ok {
						ri.Name = v
					}
					if v, ok := m["severity"].(string); ok {
						ri.Severity = v
					}
					if v, ok := m["confidence"].(string); ok {
						ri.Confidence = v
					}
					if v, ok := m["detail"].(string); ok {
						ri.Detail = v
					}
				}
				step.ReportIssue = ri
			case strings.HasPrefix(key, "if "):
				cond := &BCheckCondition{Expression: key[3:]}
				if items, ok := val.([]interface{}); ok {
					for _, item := range items {
						if m, ok := item.(map[string]interface{}); ok {
							for rk, rv := range m {
								if strings.HasPrefix(rk, "report") {
									ri := BCheckReportIssue{}
									if rm, ok := rv.(map[string]interface{}); ok {
										if v, ok := rm["name"].(string); ok {
											ri.Name = v
										}
										if v, ok := rm["severity"].(string); ok {
											ri.Severity = v
										}
										if v, ok := rm["confidence"].(string); ok {
											ri.Confidence = v
										}
										if v, ok := rm["detail"].(string); ok {
											ri.Detail = v
										}
									}
									cond.Then = append(cond.Then, ri)
								}
							}
						}
					}
				}
				step.If = cond
			}
		}
		bc.Then = append(bc.Then, step)
	}

	return bc, nil
}

// ParseDir parses all .yaml BCheck files in a directory.
func ParseDir(dir string) ([]*BCheck, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read bchecks dir: %w", err)
	}

	var checks []*BCheck
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(entry.Name())
		if !strings.HasSuffix(ext, ".bcheck") && !strings.HasSuffix(ext, ".yaml") && !strings.HasSuffix(ext, ".yml") {
			continue
		}
		bc, err := ParseFile(fmt.Sprintf("%s/%s", dir, entry.Name()))
		if err != nil {
			continue
		}
		checks = append(checks, bc)
	}
	return checks, nil
}
