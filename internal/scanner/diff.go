package scanner

import (
	"net/url"
	"strings"
)

// DiffFindings compares current findings against a baseline and returns
// only the newly added findings and the removed findings (present in
// baseline but not in current). Comparison uses the composite key:
// (host+path, check_name, parameter).
func DiffFindings(current, baseline []Finding) (added, removed []Finding) {
	type key struct {
		hostPath  string
		checkName string
		parameter string
	}

	makeKey := func(f Finding) key {
		return key{
			hostPath:  extractHostPath(f.URL),
			checkName: strings.ToLower(f.CheckName),
			parameter: strings.ToLower(f.Parameter),
		}
	}

	baselineSet := make(map[key]bool, len(baseline))
	for _, f := range baseline {
		baselineSet[makeKey(f)] = true
	}

	currentSet := make(map[key]bool, len(current))
	for _, f := range current {
		k := makeKey(f)
		currentSet[k] = true
		if !baselineSet[k] {
			added = append(added, f)
		}
	}

	for _, f := range baseline {
		if !currentSet[makeKey(f)] {
			removed = append(removed, f)
		}
	}

	return added, removed
}

// extractHostPath normalizes a URL to host+path for comparison.
func extractHostPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.ToLower(raw)
	}
	return strings.ToLower(u.Host + u.Path)
}
