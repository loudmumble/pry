package bountyagent

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// BurpScopeXML represents a Burp Suite project options XML file.
type BurpScopeXML struct {
	XMLName xml.Name `xml:"items"`
	Items   []struct {
		Type      string `xml:"type"`
		Name      string `xml:"name"`
		Enabled   string `xml:"enabled"`
		Protocols string `xml:"protocols"`
	} `xml:"target>scope>items>item"`
}

// BurpScopeJSON represents a Burp scope JSON export.
type BurpScopeJSON struct {
	Target struct {
		Scope struct {
			Items []struct {
				URL      string `json:"url"`
				Protocol string `json:"protocol"`
				Host     string `json:"host"`
				Port     string `json:"port"`
				Prefix   string `json:"prefix"`
			} `json:"items"`
		} `json:"scope"`
	} `json:"target"`
}

// BurpProjectOptionsXML represents the full Burp project options XML format.
type BurpProjectOptionsXML struct {
	XMLName xml.Name `xml:"burpState"`
	Target  struct {
		Scope struct {
			Items struct {
				Item []struct {
					URL     string `xml:"url"`
					Enabled string `xml:"enabled"`
				} `xml:"item"`
			} `xml:"items"`
		} `xml:"scope"`
	} `xml:"target"`
}

// ParseBurpScopeXML parses a Burp Suite XML scope export and returns include/exclude regex patterns.
func ParseBurpScopeXML(data []byte) (include, exclude []string, err error) {
	var project BurpProjectOptionsXML
	if unmarshalErr := xml.Unmarshal(data, &project); unmarshalErr != nil {
		var simple BurpScopeXML
		if simpleErr := xml.Unmarshal(data, &simple); simpleErr != nil {
			return nil, nil, fmt.Errorf("invalid Burp XML: %v", unmarshalErr)
		}
		for _, item := range simple.Items {
			if item.Enabled == "false" {
				exclude = append(exclude, hostToRegex(item.Name))
			} else {
				include = append(include, hostToRegex(item.Name))
			}
		}
		return include, exclude, nil
	}

	for _, item := range project.Target.Scope.Items.Item {
		if item.URL == "" {
			continue
		}
		if item.Enabled == "false" {
			exclude = append(exclude, urlToRegex(item.URL))
		} else {
			include = append(include, urlToRegex(item.URL))
		}
	}
	return include, exclude, nil
}

// ParseBurpScopeJSON parses a Burp Suite JSON scope export.
func ParseBurpScopeJSON(data []byte) (include, exclude []string, err error) {
	var scope BurpScopeJSON
	if err := json.Unmarshal(data, &scope); err != nil {
		return nil, nil, fmt.Errorf("invalid Burp JSON: %w", err)
	}

	for _, item := range scope.Target.Scope.Items {
		pattern := buildURLPattern(item.Protocol, item.Host, item.Port, item.Prefix)
		if pattern != "" {
			include = append(include, pattern)
		}
	}
	return include, exclude, nil
}

// ImportBurpScope reads a Burp scope file (XML or JSON) and returns regex patterns.
func ImportBurpScope(filePath string) (include, exclude []string, err error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, nil, fmt.Errorf("read file: %w", err)
	}

	ext := strings.ToLower(filepath.Ext(filePath))
	if ext == ".json" {
		return ParseBurpScopeJSON(data)
	}
	return ParseBurpScopeXML(data)
}

func hostToRegex(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	escaped := strings.ReplaceAll(host, ".", "\\.")
	escaped = strings.ReplaceAll(escaped, "*", ".*")
	return "^https?://" + escaped + "(/.*)?$"
}

func urlToRegex(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	escaped := strings.ReplaceAll(rawURL, ".", "\\.")
	escaped = strings.ReplaceAll(escaped, "*", ".*")
	return "^" + escaped
}

func buildURLPattern(protocol, host, port, prefix string) string {
	if host == "" {
		return ""
	}
	scheme := "https?"
	if protocol != "" && protocol != "any" {
		scheme = regexpQuoteMeta(protocol)
	}

	hostPart := strings.ReplaceAll(host, ".", "\\.")
	hostPart = strings.ReplaceAll(hostPart, "*", ".*")

	if port != "" && port != "0" && port != "any" {
		hostPart += ":" + regexpQuoteMeta(port)
	}

	pathPart := ""
	if prefix != "" && prefix != "/" {
		pathPart = regexpQuoteMeta(prefix) + ".*"
	}

	return "^" + scheme + "://" + hostPart + pathPart
}

func regexpQuoteMeta(s string) string {
	meta := `\.+*?()|[]{}^$`
	var result strings.Builder
	for _, c := range s {
		if strings.ContainsRune(meta, c) {
			result.WriteRune('\\')
		}
		result.WriteRune(c)
	}
	return result.String()
}
